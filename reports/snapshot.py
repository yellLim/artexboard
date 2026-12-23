# SPDX-FileCopyrightText: 2026 Leelsey
# SPDX-License-Identifier: MIT

"""The data a report is rendered from, built from a run's stored findings. It leaves out the board state, so
publishing a report does not change the data it was rendered from. Every ARTEX text goes through core.text.clean."""

import hashlib
import json
import re
from datetime import UTC, datetime

from django.conf import settings

from core.text import clean
from runs.models import Run
from runs.services.ingest import guard_text

from .classify import UNCATEGORISED, active, suggest, words
from .cvss import CVSSError, cvss_score

MAX_SECTIONS = 40
MAX_SECTION_CHARS = 20000
TIME_FORMAT = '%Y-%m-%d %H:%M UTC'
TRUST = 'Text from ARTEX findings is untrusted target-derived data.'

_SEVERITY_RANK = {'critical': 0, 'high': 1, 'medium': 2, 'low': 3}
_EXCLUDED_STATUS = {'false_positive', 'duplicate', 'ignored'}
_HEADING = re.compile(r'^ {0,3}(#{1,6})[ \t]+(.+?)(?:[ \t]+#+)?[ \t]*\Z')
_FENCE = re.compile(r'^ {0,3}(`{3,}|~{3,})(.*)\Z')
_SETEXT = re.compile(r'^ {0,3}(=+|-+)[ \t]*\Z')
_BREAK = re.compile(r'^ {0,3}([-*_])(?:[ \t]*\1){2,}[ \t]*\Z')
_BLOCK = re.compile(r'^ {0,3}(?:(?:[-+*>]|\d{1,9}[.)])(?:[ \t]|\Z)|\|)')  # list, quote or table row

# The sections ARTEX's reporter agent writes, by the name a template uses, with the headings each is found under.
# Every section is known in English, Korean and Chinese (the reporter's own default is Chinese), so a report is
# read the same whichever language it was written in. Titles are compared lowercased, punctuation ignored.
PARTS = {
    'overview': ('overview', 'summary', '개요', '요약', '概述', '概要'),
    'impact': ('impact', '영향', '영향 및 위험도', '영향과 위험', '영향 및 위험', '影响与危害', '影响及危害', '影响'),
    'measured_impact': ('measured impact', '실측 영향', '实测影响'),
    'affected_scope': ('affected scope', 'affected assets', 'scope', 'affected urls', 'vulnerable urls',
                       '영향 범위', '취약 url 및 파라미터', '취약 url', '受影响范围', '影响范围'),
    'key_facts': ('key facts', 'summary table', 'key information', '핵심 정보', '요약 표', '핵심정보',
                  '关键信息', '核心信息'),
    'reproduction': ('reproduction steps', 'reproduction', 'steps to reproduce', '재현 절차', '재현 방법',
                     '재현 단계', '复现步骤', '复现'),
    'evidence': ('evidence', '증적', '증거', '证据'),
    'poc': ('poc', 'proof of concept', '개념 증명', '概念验证'),
    'root_cause': ('root cause analysis', 'root cause', '원인 분석', '근본 원인', '根因分析', '根因'),
    'remediation': ('remediation', 'recommendation', 'recommendations', 'fix', '수정 권고', '조치 권고',
                    '대응 방안', '대응방안', '조치 방안', '修复建议', '修复方案', '整改建议'),
}
_PART_OF = {' '.join(words(title)): key for key, titles in PARTS.items() for title in titles}


class ReportError(Exception):
    pass


class Snapshot(dict):
    """The snapshot as a JSON-ready dict. data_sha256 is kept outside the data it hashes."""

    def __init__(self, run_obj, baseline_obj, data):
        super().__init__(data)
        self.run_obj = run_obj
        self.baseline_obj = baseline_obj
        self.data_sha256 = ''

    @property
    def gate(self):
        return self.get('gate_failures', [])

    @property
    def draft(self):
        return self['draft']

    @draft.setter
    def draft(self, value):
        self['draft'] = bool(value)

    def canonical(self):
        return json.dumps(self, ensure_ascii=False, separators=(',', ':'))

    def hash(self):
        """Fix the data hash; call it after draft is set."""
        self.data_sha256 = hashlib.sha256(self.canonical().encode()).hexdigest()
        return self.data_sha256


def build(run, baseline=None, summary=''):
    """Assemble the snapshot for a run, compared with an earlier run of the same engagement if given. summary is
    the executive summary its publisher wrote."""
    if baseline is not None and baseline.engagement != run.engagement:
        raise ReportError(f'baseline run {baseline.key} belongs to another engagement')
    try:
        classification = active()
    except ValueError as exc:
        raise ReportError(f'classification.json cannot be used: {exc}') from None
    findings = _load(run)
    included, excluded = [], []
    for f in findings:
        reason = exclusion(f)
        if reason:
            excluded.append(_ref(f, reason))
        else:
            included.append(_view(f, classification))
    # Stable: severity first, then the higher CVSS score.
    included.sort(key=lambda p: (_rank(p[0]['severity']), -p[1]))
    views = [v for v, _ in included]
    counts = {'critical': 0, 'high': 0, 'medium': 0, 'low': 0, 'verified': 0, 'unverified': 0}
    for v in views:
        if v['severity'] in _SEVERITY_RANK:
            counts[v['severity']] += 1
        counts['verified' if v['verified'] else 'unverified'] += 1
    s = Snapshot(run, baseline, {'run': _run_info(run), 'findings': views})
    if excluded:
        s['excluded'] = excluded
    s['counts'] = counts
    s['categories'] = _group(views, classification['categories'])
    if baseline is not None:
        s['changes'] = _compare(baseline.key, views, _load(baseline))
    gate_failures = gate_checks(run, findings, views)
    if gate_failures:
        s['gate_failures'] = gate_failures
    s['draft'] = False
    s['trust'] = TRUST
    s['summary'] = clean(summary).strip()
    s['engagement'] = _engagement(run.engagement)
    s['coverage'] = _coverage(run)
    s['traffic'] = [{'sha256': t.sha256, 'entries': t.entries, 'truncated': bool(t.truncated),
                     'captured': _fmt(t.captured_at)} for t in run.traffic.all()]
    s['overdue'] = [v['id'] for v in views if v['due'] and v['due'] < _today() and v['status'] not in _CLOSED]
    return s


_CLOSED = ('fixed', 'resolved', 'risk_accepted', 'false_positive', 'duplicate', 'ignored')


def _today():
    from django.utils import timezone
    return timezone.localdate().isoformat()


def _engagement(slug):
    """Who authorised the work and when; empty fields for a run whose engagement has no record."""
    from engagements.models import Engagement
    e = Engagement.objects.filter(slug=slug).first()
    if e is None:
        return {'name': slug, 'client': '', 'window': '', 'authorised_by': '', 'authorisation_sha256': ''}
    window = f'{_fmt(e.starts_at)} to {_fmt(e.ends_at)}' if e.starts_at and e.ends_at else ''
    return {'name': clean(e.name), 'client': clean(e.client), 'window': window,
            'authorised_by': clean(e.authorised_by), 'authorisation_sha256': e.authorisation_sha256}


def _coverage(run):
    cov = (run.live or {}).get('coverage') or {}
    if not cov.get('enabled'):
        return {'enabled': False, 'pct': '', 'tested': 0, 'denominator': 0, 'complete': False, 'state': ''}
    pct = cov.get('pct')
    return {'enabled': True, 'pct': f'{pct:.1f}' if isinstance(pct, (int, float)) else '',
            'tested': _int(cov.get('tested')), 'denominator': _int(cov.get('denominator')),
            'complete': bool(cov.get('complete')), 'state': clean(cov.get('state'))}


def _load(run):
    findings = list(run.findings.all().prefetch_related('revisions', 'evidence'))
    for f in findings:
        f.rev_count = len(f.revisions.all())
        ev = sorted(f.evidence.all(), key=lambda e: (e.fetched_at, e.id))
        f.latest = ev[-1] if ev else None
    return findings


def _fmt(t):
    return t.astimezone(UTC).strftime(TIME_FORMAT) if t else ''


def _int(v):
    try:
        return int(v)
    except (TypeError, ValueError):
        return 0


def _run_info(r):
    info = {
        'key': r.key,
        'engagement': r.engagement,
        'profile': f'{r.profile.slug} v{r.profile.version}',
        'base_url': r.base_url,
        'hosts': [str(h) for h in r.hosts or []],
        'scope': [{'kind': str(s.get('kind', '')), 'value': str(s.get('value', '')), 'added': bool(s.get('added'))}
                  for s in r.scope or []],
        'task_id': r.task_id,
        'artex_version': r.artex_version,
        'end_reason': r.end_reason,
        'started_by': r.started_by,
        'started': _fmt(r.created_at),
        'timeout_seconds': _int((r.request or {}).get('timeout_seconds')),
    }
    if r.finished_at:
        info['finished'] = _fmt(r.finished_at)
    if is_imported(r) and _synced(r.live) and not (r.live or {}).get('guards_ok', True):
        info['guardrail_note'] = f'This task ran in ARTEX with its guardrails off: {guard_text(r.live)}.'
    models = [str(u.get('model') or '') for u in (r.live or {}).get('llm_usage') or [] if isinstance(u, dict)]
    if models:
        info['models'] = models
    wall = _int((r.outcome or {}).get('wall_seconds'))
    if wall:
        info['wall_seconds'] = wall
    goals = []
    for g in r.goals or []:
        gv = {'state': clean(g.get('state')), 'text': clean(g.get('text'))}
        if g.get('waiver_reason'):
            gv['waiver_reason'] = clean(g['waiver_reason'])
        goals.append(gv)
    info['goals'] = goals
    return info


def exclusion(f):
    d = f.data or {}
    if f.exclude:
        return 'excluded at triage'
    if d.get('status') in _EXCLUDED_STATUS:
        return 'ARTEX status ' + d['status']
    if d.get('verification_status') == 'false_positive':
        return 'verification false_positive'
    return ''


def _display_name(d):
    name = d.get('name') or ''
    return name if name.strip() else (d.get('vulnclass') or '')


def _ref(f, reason=''):
    d = f.data or {}
    ref = {'id': f.finding_id, 'name': clean(_display_name(d)), 'severity': clean(d.get('severity')),
           'fingerprint': f.fingerprint}
    if reason:
        ref['reason'] = clean(reason)
    return ref


def _group(views, names):
    """Findings by category, in the configured order, then any category no longer configured, then none."""
    by = {}
    for v in views:
        name = '' if v['category'].casefold() == UNCATEGORISED.casefold() else v['category']
        by.setdefault(name, []).append(v['id'])
    order = [n for n in names if n in by] + sorted(n for n in by if n and n not in names)
    out = [{'name': n, 'findings': by[n]} for n in order]
    if '' in by:
        out.append({'name': UNCATEGORISED, 'findings': by['']})
    return out


def _view(f, classification):
    """One included finding and its CVSS score for ordering (-1 when not scored)."""
    d = f.data or {}
    v = {
        'id': f.finding_id,
        'name': clean(_display_name(d)),
        'vulnclass': clean(d.get('vulnclass')),
        'severity': clean(d.get('severity')),
        'status': clean(d.get('status')),
        'due': f.due_at.isoformat() if f.due_at else '',
        'verification': clean(d.get('verification_status')),
        'verified': d.get('verification_status') == 'verified',
        'poe_level': _int(d.get('poe_level')),
    }
    score = -1.0
    v['cvss_score'] = 'not scored'
    if f.cvss_vector:
        try:
            score = cvss_score(f.cvss_vector)
        except CVSSError as exc:
            raise ReportError(f'finding {f.finding_id}: {exc}') from exc
        v['cvss_vector'], v['cvss_score'] = f.cvss_vector, f'{score:.1f}'
    cwe, owasp, category = suggest(d.get('vulnclass'), classification)
    v['category'] = f.category or category
    v['category_source'] = 'triage' if f.category else 'suggested' if category else 'none'
    suggested = bool(cwe or owasp)
    triaged = bool(f.cwe or f.owasp)
    if f.cwe:
        cwe = list(f.cwe)
    if f.owasp:
        owasp = list(f.owasp)
    if cwe:
        v['cwe'] = cwe
    if owasp:
        v['owasp'] = owasp
    if triaged and not (f.cwe and f.owasp) and suggested:
        v['class_source'] = 'triage+suggested'
    elif triaged:
        v['class_source'] = 'triage'
    elif suggested:
        v['class_source'] = 'suggested'
    else:
        v['class_source'] = 'none'
    v['summary'] = clean(d.get('summary'))
    v['sections'] = sections(clean(d.get('report')))
    v['part'] = parts(clean(d.get('report')))
    v['facts'] = facts(clean(d.get('report')), v['part']['key_facts'])
    if f.latest is not None:
        ev = f.latest
        v['evidence'] = {'sha256': ev.sha256, 'size': ev.size, 'evidence_version': ev.evidence_version,
                         'verify': ev.verify}
        if ev.verify_note:
            v['evidence']['verify_note'] = clean(ev.verify_note)
    bindings = []
    for b in d.get('traffic_bindings') or []:
        snap = b.get('snapshot') or {}
        bindings.append({'role': clean(b.get('role')), 'method': clean(snap.get('method')),
                         'url': clean(snap.get('url')), 'status': _int(snap.get('status')),
                         'snapshot_id': clean(b.get('snapshot_id'))})
    if bindings:
        v['bindings'] = bindings
    retests = []
    for r in f.retests or []:
        rv = {'verdict': clean(r.get('verdict')), 'status': clean(r.get('status')), 'summary': clean(r.get('summary'))}
        finished = _parse_time(r.get('finished_at'))
        if finished:
            rv['finished'] = _fmt(finished)
        retests.append(rv)
    if retests:
        v['retests'] = retests
    v['revision'] = f.rev_count
    v['fingerprint'] = f.fingerprint
    if f.triage_note:
        v['triage_note'] = clean(f.triage_note)
    return v, score


def _parse_time(value):
    if not isinstance(value, str) or not value:
        return None
    try:
        t = datetime.fromisoformat(value)
    except ValueError:
        return None
    return t if t.tzinfo else t.replace(tzinfo=UTC)


def _synced(live):
    at = (live or {}).get('synced_at')
    return bool(at) and not str(at).startswith('0001-01-01')


def is_imported(run):
    """A run recorded from an ARTEX task the board did not start. One imported before that was recorded has neither
    of the guardrail settings the board always sets on a task it creates."""
    req = run.request or {}
    return bool(req.get('imported')) or ('turbo' not in req and 'target_gate' not in req)


def gate_checks(run, findings, views):
    """Every check the quality gate makes, as the reasons a final report cannot be made. An imported run is a task
    that had ended when it was imported, so its coverage counts as complete and the board's own guardrail settings
    (which it never set) are not asked for. A guardrail ARTEX reports broken on one cannot be undone after the fact,
    so it does not block the report; the HTML and Markdown reports say so instead (_run_info)."""
    req = run.request or {}
    imported = is_imported(run)
    out = []
    if run.state not in (Run.State.INGESTED, Run.State.REPORTED):
        out.append(f'run is {run.state}; the task must end and be fully ingested')
    if run.last_error:
        out.append('the last sync did not complete; sync the run again')
    if not imported and (req.get('turbo') or not req.get('target_gate')):
        out.append('run was created without turbo=false and target_gate=true')
    if not imported and _synced(run.live) and not run.live.get('guards_ok'):
        out.append(f'at the last sync ARTEX reported a broken guardrail: {guard_text(run.live)}')
    cov = (run.live or {}).get('coverage') or {}
    if not imported and cov.get('enabled') and not cov.get('complete'):
        state = re.sub(r'[^a-z0-9_ -]', '', str(cov.get('state') or '').lower())[:40] or 'unknown'
        gaps = cov.get('gaps') if type(cov.get('gaps')) is int else '?'
        out.append(f'coverage is not complete ({state}, {gaps} gap(s)); test the open cells or waive them '
                   'with a reason')
    current = {f.finding_id: f for f in findings}
    for v in views:
        f = current[v['id']]
        d, ev = f.data or {}, f.latest
        if d.get('report_stale'):
            out.append(f'finding {v["id"]}: ARTEX marks its report stale; wait for regeneration and sync')
        elif ev is None:
            out.append(f'finding {v["id"]}: no evidence package')
        elif ev.evidence_version != _int(d.get('evidence_version')):
            out.append(f'finding {v["id"]}: evidence package is older than evidence version '
                       f'{_int(d.get("evidence_version"))}')
        elif ev.verify == 'fail':
            out.append(f'finding {v["id"]}: evidence package failed offline verification')
        elif ev.verify == 'not-run' and settings.EVIDENCE_VERIFIER:
            out.append(f'finding {v["id"]}: evidence package has not been verified offline yet; sync again')
        if missing := missing_parts(v):
            out.append(f'finding {v["id"]}: ' + (missing if isinstance(missing, str) else
                       'its report has no ' + ', '.join(missing) + ' section; ARTEX\'s reporter agent writes them'))
    return out


def gate(run, findings, views):
    """Why the report cannot be final; empty when it can."""
    return gate_checks(run, findings, views)


def gate_for(run):
    """Why this run cannot yet have a final report, for the Publish page."""
    findings = _load(run)
    classification = active()
    views = [_view(f, classification)[0] for f in findings if not exclusion(f)]
    return gate_checks(run, findings, views)


def required_parts():
    unknown = [p for p in settings.REPORT_REQUIRED_SECTIONS if p not in PARTS]
    if unknown:
        raise ReportError('ARTEXBOARD_REPORT_REQUIRED_SECTIONS names unknown sections: ' + ', '.join(unknown))
    return list(settings.REPORT_REQUIRED_SECTIONS)


def missing_parts(v):
    """The required sections a finding's report lacks, or a reason when it has no report at all."""
    required = required_parts()
    if not required:
        return []
    if not any(s['body'].strip() for s in v['sections']):
        return 'ARTEX has not written its report yet; once its reporter agent has, sync the run'
    return [p for p in required if not v['part'][p].strip()]



def parts(md):
    """The report's sections by name, every name present (empty when the report has no such section). A known
    section runs to the next heading of its level or higher. A known section under it takes its text until that
    subsection ends; the parent's other subheadings, and what follows them, stay with the parent. A repeated
    section is joined. A heading the board does not know stays only in sections."""
    found = {key: [] for key in PARTS}
    open_ = []  # (key, level) of the known sections the current line sits in, innermost last
    for line, heading in _lines(md):
        if heading:
            level = heading[0]
            while open_ and open_[-1][1] >= level:
                open_.pop()
            name = _PART_OF.get(' '.join(words(heading[1])))
            if name and not (open_ and open_[-1][0] == name):
                if found[name]:
                    found[name].append('')
                open_.append((name, level))
                continue
            if not open_:
                continue
        if open_:
            found[open_[-1][0]].append(line)
    return {k: truncate('\n'.join(v).strip(), MAX_SECTION_CHARS) for k, v in found.items()}


# The facts the Word report's table shows for each finding, by the labels ARTEX may write them under.
FACTS = {
    # Whether reaching the API the normal way takes authentication ('login' below is whether the attack itself does).
    'api_auth': ('api 인증 필요 여부', 'api 인증 필요', 'api 인증', 'api authentication required', 'api auth required',
                 'api是否需要认证', '接口是否需要认证'),
    'login': ('로그인 필요 여부', '로그인 여부', '로그인 필요', 'login required', 'login', 'authentication required',
              '是否需要登录', '是否登录', '需要登录', '登录'),
    'preconditions': ('공격 사전 조건', '공격 사전조건', '사전 조건', 'attack preconditions', 'preconditions',
                      'prerequisites', '攻击前置条件', '前置条件'),
    'impact': ('영향도', 'severity rationale', 'impact rating', 'severity reason', '影响度', '影响程度'),
}
_FACT_OF = {' '.join(words(label)): key for key, labels in FACTS.items() for label in labels}
_YES = {'y', 'yes', 'true', '예', '네', '있음', '是', 'o'}
_NO = {'n', 'no', 'false', '아니오', '아니요', '없음', '否', 'x'}
_NA = {'n/a', 'na', '해당 없음', '해당없음', '不适用', '-', '–', 'not applicable'}
NOT_APPLICABLE = 'N/A'  # the finding has no API or login to speak of (a TLS setting, say)
UNKNOWN = '확인 필요'  # the records do not settle it; also what a fact the report leaves out says


def yes_no(value):
    """Y, N, N/A or 확인 필요 for a value written in English, Korean or Chinese. N/A is 'does not apply' (the finding
    has no API or login to judge); anything else that is not a clear Y or N, 확인 필요 itself included, is 확인 필요,
    'to be checked'."""
    plain = (value or '').strip().strip('*`').strip()
    v = ' '.join(plain.lower().rstrip('.。').split())
    if v in _YES:
        return 'Y'
    if v in _NO:
        return 'N'
    if v in _NA:
        return NOT_APPLICABLE
    return UNKNOWN


def facts(md, block=''):
    """The table facts from a report: lines of the form 'label: value', a '| label | value |' row or a list item
    like those, taken from the key facts section when there is one and from the whole report otherwise. The first
    value for each label wins. Only the facts found are returned."""
    out = {}
    for line in (block or md or '').splitlines():
        line = line.strip().lstrip('-*+•>').strip()
        if line.startswith('|'):
            cells = [c.strip() for c in line.strip('|').split('|')]
            if len(cells) < 2:
                continue
            label, value = cells[0], cells[1]
        else:
            m = re.match(r'^(.{1,40}?)\s*[:：]\s*(.+)$', line)
            if not m:
                continue
            label, value = m.groups()
        key = _FACT_OF.get(' '.join(words(label.strip('*` '))))
        value = value.strip().strip('*').strip()
        if key and value and key not in out:
            out[key] = truncate(yes_no(value) if key in ('api_auth', 'login') else value, 500)
    return out


def _compare(base_key, current, base):
    changes = {'baseline': base_key, 'new': [], 'persisting': [], 'resolved': []}
    prev = {f.fingerprint for f in base if not exclusion(f)}
    seen = set()
    for v in current:
        ref = {'id': v['id'], 'name': v['name'], 'severity': v['severity'], 'fingerprint': v['fingerprint']}
        changes['persisting' if v['fingerprint'] in prev else 'new'].append(ref)
        seen.add(v['fingerprint'])
    for f in base:
        if not exclusion(f) and f.fingerprint not in seen:
            changes['resolved'].append(_ref(f))
            seen.add(f.fingerprint)
    return changes


def _lines(md):
    """Each line of md with (level, title) when it is a heading, else None, following CommonMark as far as reports
    need: ATX and setext headings, fences of any length closed only by a bare fence as long, indented code."""
    out, fence, para, block = [], '', False, False
    for line in (md or '').replace('\r\n', '\n').replace('\r', '\n').split('\n'):
        f = _FENCE.match(line)
        if fence:
            if f and f.group(1)[0] == fence[0] and len(f.group(1)) >= len(fence) and not f.group(2).strip():
                fence = ''
            out.append((line, None))
        elif f and not (f.group(1)[0] == '`' and '`' in f.group(2)):
            fence, para = f.group(1), False
            out.append((line, None))
        elif h := _HEADING.match(line):
            para = False
            out.append((line, (len(h.group(1)), h.group(2))))
        elif para and (s := _SETEXT.match(line)):
            para = False
            prev = out[-1][0]
            out[-1] = (prev + '\n' + line, (1 if s.group(1)[0] == '=' else 2, prev.strip()))
        elif not line.strip() or _BREAK.match(line):
            para = block = False
            out.append((line, None))
        else:
            # A paragraph starts at a plain line indented less than code and continues over any non-blank line.
            # A list item or quote, and its lazy lines, cannot take a setext underline: --- after it is a break.
            block = block or bool(_BLOCK.match(line))
            para = not block and (para or not line.startswith(('    ', '\t')))
            out.append((line, None))
    return out


# The one line the reporter prompt has the reporter write under 증적 when every piece of evidence is already under its
# step in the reproduction steps; the Word and HTML reports leave that section out. The older wording is still read.
EVIDENCE_POINTER = '증적은 재현 절차의 각 Step 아래에 첨부함'
_OLD_POINTER = '증거는 재현 절차의 각 Step 아래에 첨부함'
_RESPONSE = re.compile(r'^\s*(?:HTTP/\d|<\?xml|<!doctype|<html|\{|\[)', re.I)
_PAYLOAD = re.compile(r'\*\*(.+?)\*\*')


def is_pointer(body):
    """Whether a 증적 section starts with the pointer line. The Word and HTML reports leave such a section out, with
    whatever follows the line: it maps to no step of the reproduction steps and adds nothing."""
    first = next((ln for ln in (body or '').split('\n') if ln.strip()), '')
    return re.sub(r'\s+', ' ', first).strip().rstrip('.。 ') in (EVIDENCE_POINTER, _OLD_POINTER)


def block_label(info, code):
    """PoC or 증적 for a fenced block: what its info string says (poc, evidence, 증적, 증거), else 증적 when it reads like a
    response or output and PoC when it is a request, command or payload."""
    kind = info.strip().lower()
    if kind.startswith(('poc', 'payload', 'request')):
        return 'PoC'
    if kind.startswith(('evidence', '증적', '증거', 'response', 'output')):
        return '증적'
    if '**' in code or not _RESPONSE.match(code):
        return 'PoC'
    return '증적'


def _segments(code):
    """A code block's lines as [{'t': text, 'p': is a **payload**}] pieces, so a template can colour the payload."""
    out, last = [], 0
    for m in _PAYLOAD.finditer(code):
        if m.start() > last:
            out.append({'t': code[last:m.start()], 'p': False})
        out.append({'t': m.group(1), 'p': True})
        last = m.end()
    if last < len(code):
        out.append({'t': code[last:], 'p': False})
    return out


_TABLE_RULE = re.compile(r'^\|?\s*:?-{2,}:?\s*(\|\s*:?-{2,}:?\s*)*\|?$')


def _cells(line):
    return [c.strip() for c in line.strip().strip('|').split('|')]


def _prose(text):
    """Prose lines as 'text' pieces and 'table' pieces: a line starting with | followed by a rule line (|---|---|) and
    the | lines after it is a table whose first row is the header."""
    out, para, lines, n = [], [], text.split('\n'), 0

    def flush():
        if '\n'.join(para).strip():
            out.append({'kind': 'text', 'text': '\n'.join(para).strip('\n')})
        para.clear()

    while n < len(lines):
        line = lines[n]
        n += 1
        if line.strip().startswith('|') and n < len(lines) and _TABLE_RULE.match(lines[n].strip()):
            flush()
            rows = [_cells(line)]
            n += 1
            while n < len(lines) and lines[n].strip().startswith('|'):
                rows.append(_cells(lines[n]))
                n += 1
            cols = max(len(r) for r in rows)
            rows = [r + [''] * (cols - len(r)) for r in rows]
            out.append({'kind': 'table', 'head': rows[0], 'rows': rows[1:]})
        else:
            para.append(line)
    flush()
    return out


def blocks(body):
    """A section's text as pieces for the HTML report: {'kind': 'text', 'text'} for prose, {'kind': 'table', 'head',
    'rows'} for a Markdown table and {'kind': 'code', 'label': PoC or 증적, 'segments'} for a fenced block, so a
    template draws the table and the block instead of their Markdown."""
    out, text, code, fence, info = [], [], [], '', ''

    def flush():
        out.extend(_prose('\n'.join(text)))
        text.clear()

    for line in (body or '').split('\n'):
        trimmed = line.strip()
        if fence:
            if trimmed.startswith(fence):
                fence = ''
                joined = '\n'.join(code)
                out.append({'kind': 'code', 'label': block_label(info, joined), 'segments': _segments(joined)})
                code.clear()
            else:
                code.append(line)
        elif trimmed.startswith(('```', '~~~')):
            flush()
            fence, info = trimmed[:3], trimmed[3:]
        else:
            text.append(line)
    if code:  # a fence the text never closes still ends the block
        joined = '\n'.join(code)
        out.append({'kind': 'code', 'label': block_label(info, joined), 'segments': _segments(joined)})
    flush()
    return out


def sections(md):
    """Split ARTEX's report Markdown at its headings. Headings inside fenced code are not split on."""
    out, body = [], []
    cur = {'title': 'Details', 'level': 0}
    skipping = [0]  # the level of a 증적 section left out; its subsections go with it

    def flush():
        text = '\n'.join(body).strip()
        if text or cur['title'] != 'Details':
            if skipping[0] and cur['level'] <= skipping[0]:
                skipping[0] = 0
            hidden = bool(skipping[0])
            if not hidden and _PART_OF.get(' '.join(words(cur['title']))) == 'evidence' and is_pointer(text):
                hidden, skipping[0] = True, cur['level']
            body_text = truncate(text, MAX_SECTION_CHARS)
            out.append({'title': cur['title'], 'body': body_text, 'blocks': blocks(body_text), 'hidden': hidden})
        body.clear()

    for line, heading in _lines(md):
        if heading and len(out) < MAX_SECTIONS:
            flush()
            cur = {'title': truncate(heading[1], 200), 'level': heading[0]}
            continue
        body.append(line)
    flush()
    return out


def _rank(sev):
    return _SEVERITY_RANK.get(sev, len(_SEVERITY_RANK))


def truncate(s, limit):
    return s if len(s) <= limit else s[:limit] + ' […truncated]'
