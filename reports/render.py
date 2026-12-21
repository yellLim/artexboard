# SPDX-FileCopyrightText: 2026 Leelsey
# SPDX-License-Identifier: MIT

"""Render a snapshot into report.md, report.html, report.docx and report.json, and write them with a manifest.
Rendering is deterministic: the same snapshot and template always give the same bytes, and the manifest records both
hashes.

Markdown renders with autoescape off and puts untrusted text through the code and fenced filters; HTML always
renders with autoescape on and forbids every external load; Word renders sandboxed with every value XML-escaped
(see reports.docx)."""

import fcntl
import hashlib
import json
import os
import re
import shutil
import tempfile
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path

from django.conf import settings
from django.template import Context, Engine, TemplateSyntaxError
from django.template.defaulttags import CsrfTokenNode, DebugNode, LoremNode, NowNode, URLNode
from django.template.loader_tags import ExtendsNode, IncludeNode

from runs.models import RUN_KEY

from .docx import MAX_DOCX_BYTES, DocxReport, default_docx
from .models import Report
from .snapshot import ReportError
from .templatetags.report_bounds import bound

DEFAULT_ID = 'board-default'
DEFAULT_VERSION = 4
MAX_TEMPLATE_BYTES = 1 << 20
TEMPLATE_ID = re.compile(r'^[a-z0-9][a-z0-9-]{0,62}\Z')
REPORT_ID = re.compile(r'^(final|draft)-[0-9a-f]{16}\Z')
DEFAULT_DIR = Path(__file__).resolve().parent / 'report_templates'
FILTERS = 'reports.templatetags.report_filters'
STRICT = 'reports.templatetags.report_strict'
BOUNDS = 'reports.templatetags.report_bounds'
FILES = ('report.md', 'report.html', 'report.docx', 'report.json')
SOURCES = ('report.md', 'report.html', 'report.docx')


class _Missing(str):
    """string_if_invalid that turns a reference to data the snapshot does not have into an error, so a typo in a
    template cannot silently drop a section of a report. {% if %} and {% for %} still treat it as empty."""

    def __contains__(self, item):
        return True

    def __mod__(self, var):
        raise TemplateSyntaxError(f'the template refers to {getattr(var, 'var', var)!r}, which the report data does not have')


def _engine(autoescape):
    # No loaders and no loadable libraries: a template cannot include files or load other tags.
    builtins = [BOUNDS, FILTERS, STRICT] if autoescape else [BOUNDS, FILTERS]
    return Engine(loaders=[], libraries={}, builtins=builtins, autoescape=autoescape, string_if_invalid=_Missing('%s'))


# Tags that read files, settings, the URL map, the request or the clock rather than the report data, or make up
# text, so the same data always renders the same bytes.
REFUSED_TAGS = (IncludeNode, ExtendsNode, URLNode, DebugNode, CsrfTokenNode, NowNode, LoremNode)


class ReportTemplate:
    """A versioned set of Markdown, HTML and Word templates."""

    def __init__(self, id, version, md_source, html_source, docx_source=None):
        self.id, self.version = id, version
        self.sha256 = self.content_sha256(md_source, html_source)
        try:
            self.md = _engine(False).from_string(md_source)
        except TemplateSyntaxError as exc:
            raise ReportError(f'report template {id}: markdown: {exc}') from exc
        try:
            self.html = _engine(True).from_string(html_source)
        except TemplateSyntaxError as exc:
            raise ReportError(f'report template {id}: html: {exc}') from exc
        self.docx = DocxReport(default_docx() if docx_source is None else docx_source, id)
        for label, compiled in (('markdown', self.md), ('html', self.html)):
            if any(compiled.nodelist.get_nodes_by_type(t) for t in REFUSED_TAGS):
                raise ReportError(f'report template {id}: {label}: include, extends, url, debug, csrf_token, '
                                  'now and lorem are not allowed')
            bound(compiled.nodelist)

    @staticmethod
    def content_sha256(md_source, html_source):
        return hashlib.sha256(md_source.encode() + b'\x00' + html_source.encode()).hexdigest()

    @property
    def name(self):
        """id@vN, as recorded in the manifest."""
        return f'{self.id}@v{self.version}'


def _read_bytes(directory, name, limit):
    path = Path(directory) / name
    try:
        with open(path, 'rb') as f:
            data = f.read(limit + 1)
    except OSError as exc:
        raise ReportError(f'report template: cannot read {name}: {exc.strerror}') from exc
    if len(data) > limit:
        raise ReportError(f'report template: {name} exceeds {limit} bytes')
    return data


def _read(directory, name):
    data = _read_bytes(directory, name, MAX_TEMPLATE_BYTES)
    try:
        return data.decode()
    except UnicodeDecodeError as exc:
        raise ReportError(f'report template: {name} is not UTF-8') from exc


def default_template():
    return ReportTemplate(DEFAULT_ID, DEFAULT_VERSION, _read(DEFAULT_DIR, 'report.md'),
                          _read(DEFAULT_DIR, 'report.html'))


def load_template(directory):
    """Read template.json ({"id": ..., "version": ...}) and at least one of report.md, report.html and report.docx
    from directory. A file the directory does not have comes from the built-in template."""
    try:
        meta = json.loads(_read(directory, 'template.json'))
    except ValueError as exc:
        raise ReportError('report template: template.json is not valid JSON') from exc
    if (not isinstance(meta, dict) or set(meta) != {'id', 'version'} or not isinstance(meta['id'], str)
            or not TEMPLATE_ID.match(meta['id']) or type(meta['version']) is not int or meta['version'] < 1):
        raise ReportError('report template: template.json needs exactly an id like my-template and a version >= 1')
    present = [name for name in SOURCES if (Path(directory) / name).is_file()]
    if not present:
        raise ReportError('report template: the directory needs report.md, report.html or report.docx')
    md = _read(directory if 'report.md' in present else DEFAULT_DIR, 'report.md')
    html = _read(directory if 'report.html' in present else DEFAULT_DIR, 'report.html')
    docx = _read_bytes(directory, 'report.docx', MAX_DOCX_BYTES) if 'report.docx' in present else None
    template = ReportTemplate(meta['id'], meta['version'], md, html, docx)
    return template


def template_root():
    return Path(settings.DATA_DIR) / 'report_templates'


_LEFTOVER = re.compile(r'^\.([a-z0-9][a-z0-9-]{0,62})\.(old|new)-[0-9A-Za-z_]+\Z')


@contextmanager
def templates_locked(write=False):
    """Hold DATA_DIR/report_templates still, and first finish what a crash left: a template a save had moved aside
    is put back, and unfinished stages are removed. A read goes ahead unlocked, as before, where the folder is
    read-only to the board; only a change needs the lock."""
    root = template_root()
    if write:
        root.mkdir(mode=0o700, parents=True, exist_ok=True)
    try:
        lock = open(root / '.lock', 'a')
    except OSError:
        if write:
            raise
        yield root
        return
    with lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        try:
            try:
                _recover(root)
            except OSError:
                if write:
                    raise
            yield root
        finally:
            fcntl.flock(lock, fcntl.LOCK_UN)


def _recover(root):
    for p in sorted(root.iterdir()):
        m = _LEFTOVER.match(p.name)
        if not m or p.is_symlink() or not p.is_dir():
            continue
        if m.group(2) == 'old' and not (root / m.group(1)).exists():
            p.rename(root / m.group(1))
        else:
            shutil.rmtree(p, ignore_errors=True)


def available():
    """[(choice, name)] of the default template and every valid one under DATA_DIR/report_templates/<id>/."""
    out = [('', f'{DEFAULT_ID}@v{DEFAULT_VERSION} (built in)')]
    if template_root().is_dir():
        with templates_locked() as root:
            for d in sorted(root.iterdir()):
                if d.is_dir() and TEMPLATE_ID.match(d.name):
                    try:
                        out.append((d.name, load_template(d).name))
                    except ReportError:
                        continue
    return out


def chosen(choice):
    """The template a publisher picked by its folder name; the default for an empty choice."""
    if not choice:
        return default_template()
    if not TEMPLATE_ID.match(choice) or not template_root().is_dir():
        raise ReportError(f'no report template {choice!r}')
    with templates_locked() as root:
        if not (root / choice).is_dir():
            raise ReportError(f'no report template {choice!r}')
        return load_template(root / choice)


def report_id(snapshot, template):
    """Names a report by its kind, template (name and content) and data. Call it after snapshot.hash()."""
    kind = 'draft' if snapshot.draft else 'final'
    key = f'{template.name}\x00{template.sha256}\x00{snapshot.data_sha256}'
    return kind + '-' + hashlib.sha256(key.encode()).hexdigest()[:16]


def render(snapshot, template):
    """The rendered files as {name: bytes}."""
    snapshot.hash()
    js = json.dumps(snapshot, ensure_ascii=False, indent=2) + '\n'

    def ctx():
        # A template reaches methods such as list.clear; each one gets its own copy so the data cannot change.
        return {**json.loads(js), 'data_sha256': snapshot.data_sha256}
    try:
        md = template.md.render(Context(ctx(), autoescape=False)).lstrip()
        html = template.html.render(Context(ctx(), autoescape=True)).lstrip()
    except Exception as exc:  # a template can fail in any filter or tag; publishing must report it, not crash
        raise ReportError(f'report template {template.name}: {type(exc).__name__}: {exc}') from exc
    if snapshot.draft:
        md, html = _marked(md, html)
    files = {'report.md': md.encode(), 'report.html': html.encode(), 'report.json': js.encode()}
    if snapshot.get('docx', True):
        files['report.docx'] = template.docx.render(snapshot, snapshot.data_sha256)
    return files


DRAFT_MARK = 'DRAFT: not for release.'
_BODY = re.compile(r'<body\b[^>]*>', re.IGNORECASE)


def _marked(md, html):
    """A draft says so even when its template does not."""
    if DRAFT_MARK not in md:
        md = f'> **{DRAFT_MARK}**\n\n' + md
    if DRAFT_MARK not in html:
        note = f'<p><strong>{DRAFT_MARK}</strong></p>'
        m = _BODY.search(html)
        html = html[:m.end()] + note + html[m.end():] if m else note + html
    return md, html


def report_dir(run_key, rid, data_dir=None):
    if not RUN_KEY.match(run_key or ''):
        raise ReportError('report: invalid run key')
    if not REPORT_ID.match(rid or ''):
        raise ReportError('report: invalid report id')
    return Path(data_dir or settings.DATA_DIR) / 'reports' / run_key / rid


def _mkdirs(path):
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    for p in (path, path.parent, path.parent.parent):
        os.chmod(p, 0o700)


def write_atomic(path, data):
    """Write data to path through a 0600 temporary file in the same directory, then rename and sync."""
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=f'.{path.name}.tmp-')
    try:
        with os.fdopen(fd, 'wb') as f:
            os.fchmod(f.fileno(), 0o600)
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except FileNotFoundError:
            pass
        raise
    dfd = os.open(path.parent, os.O_RDONLY)
    try:
        os.fsync(dfd)
    finally:
        os.close(dfd)


def write(snapshot, template, actor, now=None, data_dir=None):
    """Render the snapshot into DATA_DIR/reports/<run-key>/<report-id>/ and create or update its Report row.
    Rendering unchanged data again rewrites the same files. Returns (report, manifest, directory)."""
    if not actor:
        raise ReportError('report: an actor is required')
    files = render(snapshot, template)
    now = now or datetime.now(UTC)
    rid = report_id(snapshot, template)
    run = snapshot.run_obj
    manifest = {
        'report_id': rid,
        'run_key': run.key,
        'engagement': run.engagement,
        'kind': 'draft' if snapshot.draft else 'final',
        'template': template.name,
        'template_sha256': template.sha256,
        'data_sha256': snapshot.data_sha256,
        'files': {},
        'generated_at': now.astimezone(UTC).strftime('%Y-%m-%dT%H:%M:%SZ'),
        'generated_by': actor,
    }
    if snapshot.gate:
        manifest['gate_failures'] = list(snapshot.gate)
    directory = report_dir(run.key, rid, data_dir)
    _mkdirs(directory)
    for name in sorted(files):
        write_atomic(directory / name, files[name])
        manifest['files'][name] = hashlib.sha256(files[name]).hexdigest()
    write_atomic(directory / 'manifest.json', (json.dumps(manifest, ensure_ascii=False, indent=2) + '\n').encode())
    report, _ = Report.objects.update_or_create(run=run, report_id=rid, defaults={
        'kind': manifest['kind'], 'template': template.name, 'data_sha256': snapshot.data_sha256,
        'files': manifest['files'], 'gate_failures': list(snapshot.gate), 'baseline': snapshot.baseline_obj,
        'generated_by': actor, 'generated_at': now,
    })
    return report, manifest, directory
