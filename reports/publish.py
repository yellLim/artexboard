# SPDX-FileCopyrightText: 2026 Leelsey
# SPDX-License-Identifier: MIT

"""Publish a run's report. A final report needs a passing quality gate and is recorded in the audit log; a draft
renders anyway, marked as a draft."""

import hashlib
import json

from django.conf import settings

from audit.log import Log
from runs.models import Run

from .inputs import ReportInputs, missing
from .models import Report
from .render import default_template, load_template, report_dir, report_id, write
from .snapshot import ReportError, build


def _name_resolved(snap, baseline):
    """Give each finding resolved since the baseline the checklist item it was assigned to in the baseline's newest
    report that has one, so the follow-up table can name it like the others."""
    items = {}
    for report in Report.objects.filter(run=baseline).order_by('-generated_at'):
        try:
            data = (report_dir(baseline.key, report.report_id) / 'report.json').read_bytes()
            if hashlib.sha256(data).hexdigest() != (report.files or {}).get('report.json'):
                continue
            old = json.loads(data)
        except (ReportError, OSError, ValueError):
            continue
        checklist, choices = old.get('checklist'), old.get('choices') or {}
        if not (checklist and choices):
            continue
        for fid, c in choices.items():
            if isinstance(c, dict) and isinstance(c.get('item'), int) and 0 <= c['item'] < len(checklist['items']):
                items[str(fid)] = checklist['items'][c['item']]['name']
        break
    for ref in snap['changes']['resolved']:
        if ref['id'] in items:
            ref['item'] = items[ref['id']]


class GateFailed(ReportError):
    def __init__(self, failures):
        self.failures = list(failures)
        super().__init__('the quality gate failed: ' + '; '.join(self.failures))


def publish(run, actor, *, draft=False, baseline=None, inputs=None, template=None, template_dir=None, now=None,
            data_dir=None, summary='', docx=True, waive=''):
    """Render and write a report for run as actor, with the person-supplied inputs (ReportInputs). A final report
    needs every input; a draft shows the missing ones as placeholders. With docx=False the Word report is left out
    and the inputs, which only it uses, are neither needed nor kept. Returns (report, snapshot); raises GateFailed for
    a final report whose gate does not pass. waive is a person's reason for accepting the checks a run the board did not
    start cannot meet; it counts only for such a run, and the report and the audit log record it."""
    if not actor:
        raise ReportError('report: an actor is required')
    if baseline is not None and baseline.pk == run.pk:
        raise ReportError('a run cannot be its own baseline')
    if template is None:
        template_dir = template_dir or settings.REPORT_TEMPLATE_DIR
        template = load_template(template_dir) if template_dir else default_template()
    inputs = (inputs or ReportInputs()) if docx else ReportInputs()
    snap = build(run, baseline, summary, waive=waive)
    snap['docx'] = bool(docx)
    snap['inputs'] = inputs.record()
    if baseline is not None:
        _name_resolved(snap, baseline)
    if inputs.checklist:
        snap['checklist'] = inputs.checklist.snapshot()
    absent = [f'missing input: {label}' for label in missing(snap['inputs'])] if docx else []
    ids = {f['id'] for f in snap['findings']}
    snap['choices'] = {k: v for k, v in inputs.choices().items() if k in ids}
    if absent:
        snap['gate_failures'] = snap.gate + absent
    snap.images = inputs.images()
    if snap.gate and not draft:
        raise GateFailed(snap.gate)
    snap.draft = draft
    snap.hash()
    if draft:
        report, _, _ = write(snap, template, actor, now, data_dir)
        return report, snap

    def final():
        report, _, _ = write(snap, template, actor, now, data_dir)
        Run.objects.filter(pk=run.pk, state=Run.State.INGESTED).update(state=Run.State.REPORTED)
        run.refresh_from_db(fields=['state'])
        return report

    detail = {'run_key': run.key, 'engagement': run.engagement, 'template': template.name,
              'data_sha256': snap.data_sha256, 'findings': len(snap['findings'])}
    if snap.get('waiver'):
        detail['waived'] = snap['waiver']
    report = Log(actor).do('report.publish', report_id(snap, template), detail, final)
    return report, snap
