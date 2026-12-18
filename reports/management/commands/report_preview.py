# SPDX-FileCopyrightText: 2026 Leelsey
# SPDX-License-Identifier: MIT

"""Render a report from sample data, for working on report templates.

The sample (reports/samples/*.json) holds ARTEX API responses. They are served by the fake ARTEX and go through the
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
        parser.add_argument('--out', required=True, help='Folder to write report.docx, .html, .md and .json to.')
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

    def _render(self, sample, base, tmp, opts):
        from django.utils.dateparse import parse_datetime

        from artex.fake import FakeArtex
        from reports.publish import publish
        from reports.render import report_dir
        from runs.models import CheckProfile
        from runs.services import start_run, sync, triage

        a, target = sample['artex'], sample['target']
        with FakeArtex() as fake, override_settings(**fake.settings(), DATA_DIR=tmp / 'data',
                                                    AUDIT_LOG=tmp / 'audit.jsonl', EVIDENCE_VERIFIER='',
                                                    REPORT_REQUIRED_SECTIONS=()):
            call_command('loaddata', 'web-api-baseline', verbosity=0)
            profile = CheckProfile.objects.get(slug=sample.get('profile', 'web-api-baseline'))
            fake.set_pending()
            self._engagement(target)
            run = start_run(ACTOR, profile, target['base_url'], root_domain=target.get('root_domain', ''),
                            engagement=target['engagement'])
            run_key = run.key

            # The task as ARTEX reports it once it has finished.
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

            from runs.models import Run
            # The board stamps a run when it creates and syncs it; use the sample task's times instead, so the
            # preview shows the dates ARTEX reported rather than today's.
            times = {k: parse_datetime(a.get('task', {}).get(src) or '') for k, src in
                     (('created_at', 'created_at'), ('finished_at', 'completed_at'))}
            Run.objects.filter(key=run_key).update(**{k: v for k, v in times.items() if v})
            run = Run.objects.get(key=run_key)
            template_dir = opts['template_dir'] or None
            report, snap = publish(run, ACTOR, draft=opts['draft'] or opts['no_inputs'], template_dir=template_dir,
                                   inputs=self._inputs(sample, base, opts))
            gate = snap.gate
            if gate:
                self.stderr.write('Quality gate: ' + '; '.join(gate))
            return report_dir(run.key, report.report_id)
