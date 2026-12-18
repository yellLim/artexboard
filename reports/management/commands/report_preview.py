# SPDX-FileCopyrightText: 2026 Leelsey
# SPDX-License-Identifier: MIT

"""Render a report from sample data, for working on report templates.

The sample (--sample FILE, default reports/samples/shop-api.json, which this repository does not ship) is a JSON
file with the keys 'inputs' (the person-supplied report inputs, image and CSV paths relative to the file), 'target'
(base_url, root_domain, engagement), 'artex' (task, goals, findings, retests, outcome: ARTEX API responses) and
'triage'. The ARTEX responses are served by the fake ARTEX and go through the
real submit, sync, ingest, triage and publish code, so the preview shows what a real run would give. Everything runs
in a throwaway in-memory database and temporary data directory: the configured database, ARTEX and data/ are never
touched."""

import json
import shutil
import tempfile
from pathlib import Path

from django.core.management import call_command
from django.core.management.base import BaseCommand, CommandError
from django.db import connection
from django.test.utils import override_settings

SAMPLE = Path(__file__).resolve().parents[2] / 'samples' / 'shop-api.json'
ACTOR = 'preview'
OUTPUTS = ('report.docx', 'report.html', 'report.md', 'report.json')


class Command(BaseCommand):
    help = 'Render a report from sample ARTEX data into a folder, without touching the database or ARTEX.'

    def add_arguments(self, parser):
        parser.add_argument('--seed', action='store_true',
                            help='Instead of rendering, load the sample run, a checklist and a user "demo" into the '
                                 'CONFIGURED database and data directory (point ARTEXBOARD_DB_PATH and '
                                 'ARTEXBOARD_DATA_DIR at a scratch folder first), to try the pages by hand.')
        parser.add_argument('--baseline', action='store_true',
                            help='First load an earlier assessment of the same engagement and compare with it, to '
                                 'see the report with its changes section.')
        parser.add_argument('--yes', action='store_true', help='With --seed: seed even a folder outside /tmp.')
        parser.add_argument('--out', default='', help='Folder to write report.docx, .html, .md and .json to.')
        parser.add_argument('--sample', default=str(SAMPLE), help='Sample file (default: %(default)s).')
        parser.add_argument('--template-dir', default='',
                            help='Report template directory (default: ARTEXBOARD_REPORT_TEMPLATE_DIR or built-in).')
        parser.add_argument('--draft', action='store_true', help='Render as a draft.')
        parser.add_argument('--no-inputs', action='store_true',
                            help="Leave out the sample's person-supplied inputs, to see their placeholders (renders a draft).")

    def handle(self, *args, **opts):
        try:
            sample = json.loads(Path(opts['sample']).read_text(encoding='utf-8'))
        except (OSError, ValueError) as exc:
            raise CommandError(f'cannot read sample {opts["sample"]}: {exc}') from exc
        if opts['seed']:
            return self._seed(sample, Path(opts['sample']).resolve().parent, opts)
        if not opts['out']:
            raise CommandError('--out is required (or use --seed)')
        out = Path(opts['out'])
        out.mkdir(parents=True, exist_ok=True)

        tmp = Path(tempfile.mkdtemp(prefix='artexboard-preview-'))
        old_name = connection.creation.create_test_db(verbosity=0, autoclobber=True, serialize=False)
        try:
            files = self._render(sample, Path(opts['sample']).resolve().parent, tmp, opts)
            for name in OUTPUTS:
                shutil.copyfile(files / name, out / name)
        finally:
            connection.creation.destroy_test_db(old_name, verbosity=0)
            shutil.rmtree(tmp, ignore_errors=True)
        self.stdout.write(f'Wrote {", ".join(OUTPUTS)} to {out}')

    def _seed(self, sample, base, opts):
        """Load the sample into the configured database so the board's pages can be tried by hand."""
        from django.conf import settings
        from django.contrib.auth.models import User

        from reports.models import Checklist
        if not str(settings.DATA_DIR).startswith(('/tmp', '/var/tmp')) and not opts['yes']:
            raise CommandError(f'refusing to seed {settings.DB_PATH} and {settings.DATA_DIR}: point '
                               'ARTEXBOARD_DB_PATH and ARTEXBOARD_DATA_DIR at a scratch folder, or pass --yes')
        call_command('migrate', verbosity=0)
        password = 'demo-password-1'
        user, _ = User.objects.get_or_create(username='demo')
        user.set_password(password)
        user.is_staff = user.is_superuser = True
        user.save()
        inputs = self._inputs(sample, base, {'no_inputs': False})
        if inputs.checklist and not Checklist.objects.filter(name=inputs.checklist.name).exists():
            Checklist.objects.create(name=inputs.checklist.name, items=[dict(i) for i in inputs.checklist.items],
                                     sha256=inputs.checklist.sha256(), created_by='demo')
        run_key = self._render(sample, base, None, opts, seed=True)
        self.stdout.write(f'Loaded run {run_key} and the checklist. Sign in as demo / {password}.')

    def _inputs(self, sample, base, opts):
        from reports.inputs import ReportInputs
        from reports.snapshot import ReportError

        given = {} if opts['no_inputs'] else sample.get('inputs', {})
        images = {}
        for field in ('client_logo', 'performer_logo'):
            if given.get(field):
                try:
                    images[field] = (base / given[field]).read_bytes()
                except OSError as exc:
                    raise CommandError(f'cannot read {field} {given[field]}: {exc.strerror}') from exc
        checklist = None
        if given.get('checklist_csv'):
            from reports.checklist import ChecklistData, parse_csv
            try:
                items, _ = parse_csv((base / given['checklist_csv']).read_bytes(), given.get('importance_column', ''))
                checklist = ChecklistData(given.get('checklist_name', ''), tuple(items))
            except (OSError, ReportError) as exc:
                raise CommandError(f'checklist {given["checklist_csv"]}: {exc}') from exc
        choices = {str(fid): (c['item'], bool(c['leak'])) for fid, c in given.get('finding_choices', {}).items()}
        return ReportInputs(checklist=checklist, finding_choices=choices, site_name=given.get('site_name', ''), client_name=given.get('client_name', ''), opinion=given.get('opinion', ''), **images)

    @staticmethod
    def _engagement(target):
        """The engagement the sample's run belongs to (the board only starts runs inside one), open now."""
        import datetime as dt
        from urllib.parse import urlsplit

        from django.utils import timezone

        from engagements.models import Engagement
        now = timezone.now()
        host = target.get('root_domain') or urlsplit(target['base_url']).hostname
        Engagement.objects.update_or_create(slug=target['engagement'], defaults={
            'name': target['engagement'], 'client': 'ACME', 'starts_at': now - dt.timedelta(days=1),
            'ends_at': now + dt.timedelta(days=30), 'scope': [{'kind': 'domain', 'value': host}],
            'authorisation_sha256': '0' * 64})

    @staticmethod
    def _earlier(sample):
        """The sample as an earlier assessment of the same engagement: the last two findings were not there yet and
        one finding that is not in the sample was found and has since been fixed, so a comparison shows new,
        persisting and resolved findings."""
        import copy
        old = copy.deepcopy(sample)
        findings = old['artex']['findings']
        gone = copy.deepcopy(findings[0])
        gone.update(id='900', finding_id='900', name='Debug endpoint exposed at /internal/debug',
                    vulnclass='Information disclosure', severity='medium', report='## Overview\nFixed since.')
        gone.pop('traffic_bindings', None)
        old['artex']['findings'] = findings[:-2] + [gone]
        old['artex']['retests'] = {}
        old['triage'] = []
        return old

    @staticmethod
    def _ingest(fake, profile, sample, target):
        """Start a run, give the fake ARTEX the sample's finished task, sync and triage; returns the run key."""
        from django.utils.dateparse import parse_datetime

        from runs.models import Run
        from runs.services import start_run, sync, triage
        a = sample['artex']
        fake.set_pending()
        run = start_run(ACTOR, profile, target['base_url'], root_domain=target.get('root_domain', ''),
                        engagement=target['engagement'])
        run_key = run.key
        fake.set_task(**a.get('task', {}))
        fake.set_goals(*a.get('goals', []))
        fake.set_findings(*a.get('findings', []))
        for fid, retests in a.get('retests', {}).items():
            fake.set_retests(fid, *retests)
        if 'outcome' in a:
            outcome = {'task_id': int(fake.task['id']), **a['outcome']}
            fake.overrides[f'GET /api/tasks/{fake.task["id"]}/outcome'] = lambda req: (200, outcome)
        sync(run_key)
        for t in sample.get('triage', []):
            triage(ACTOR, run_key, t['finding_id'], cvss=t.get('cvss', ''), cwe=t.get('cwe', ()),
                   owasp=t.get('owasp', ()), note=t.get('note', ''))
        # The board stamps a run when it creates and syncs it; use the sample task's times instead, so the preview
        # shows the dates ARTEX reported rather than today's.
        times = {k: parse_datetime(a.get('task', {}).get(src) or '') for k, src in
                 (('created_at', 'created_at'), ('finished_at', 'completed_at'))}
        Run.objects.filter(key=run_key).update(**{k: v for k, v in times.items() if v})
        return run_key

    def _render(self, sample, base, tmp, opts, seed=False):
        from django.utils.dateparse import parse_datetime

        from artex.fake import FakeArtex
        from reports.publish import publish
        from reports.render import report_dir
        from runs.models import CheckProfile
        from runs.models import Run

        a, target = sample['artex'], sample['target']
        scratch = {} if seed else {'DATA_DIR': tmp / 'data', 'AUDIT_LOG': tmp / 'audit.jsonl'}
        with FakeArtex() as fake, override_settings(**fake.settings(), **scratch, EVIDENCE_VERIFIER='',
                                                    REPORT_REQUIRED_SECTIONS=()):
            call_command('loaddata', 'web-api-baseline', verbosity=0)
            profile = CheckProfile.objects.get(slug=sample.get('profile', 'web-api-baseline'))
            self._engagement(target)
            baseline = None
            if opts.get('baseline'):
                baseline = Run.objects.get(key=self._ingest(fake, profile, self._earlier(sample), target))
            run_key = self._ingest(fake, profile, sample, target)
            run = Run.objects.get(key=run_key)
            if seed:
                return run_key
            template_dir = opts['template_dir'] or None
            report, snap = publish(run, ACTOR, draft=opts['draft'] or opts['no_inputs'], template_dir=template_dir, baseline=baseline,
                                   inputs=self._inputs(sample, base, opts))
            gate = snap.gate
            if gate:
                self.stderr.write('Quality gate: ' + '; '.join(gate))
            return report_dir(run.key, report.report_id)
