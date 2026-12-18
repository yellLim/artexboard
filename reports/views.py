# SPDX-FileCopyrightText: 2026 Leelsey
# SPDX-License-Identifier: MIT

import hashlib
import json
import re

from django import forms
from django.db.models import Q
from django.http import Http404, HttpResponse
from django.shortcuts import get_object_or_404
from django.template.response import TemplateResponse
from django.urls import reverse
from django.utils.http import content_disposition_header
from django.views.decorators.http import require_GET

from core.access import member, need
from core.pages import Filters, paginate
from runs.models import Run

from .models import Report

# Reports are records of runs: who may see runs may read them.
VIEW = ('reports.view_report', 'runs.view_run')
from .render import ReportError, report_dir

CONTENT_TYPES = {
    'report.md': 'text/markdown; charset=utf-8',
    'report.html': 'text/html; charset=utf-8',
    'report.docx': 'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
    'report.json': 'application/json',
    'manifest.json': 'application/json',
}


class ReportFilters(Filters):
    kind = forms.ChoiceField(required=False, choices=[('', 'Final or draft'), *Report.Kind.choices])
    engagement = forms.ChoiceField(required=False)

    def __init__(self, data=None):
        super().__init__(data)
        engagements = Run.objects.order_by('engagement').values_list('engagement', flat=True).distinct()
        self.fields['engagement'].choices = [('', 'Any engagement'), *((e, e) for e in engagements)]


def files(report):
    """The files to offer, in reading order; the manifest is always there."""
    return [n for n in ('report.html', 'report.docx', 'report.md', 'report.json') if n in (report.files or {})] + ['manifest.json']


@member
def report_list(request):
    need(request, *VIEW)
    filters = ReportFilters(request.GET)
    qs = Report.objects.select_related('run')
    if q := filters.get('q'):
        qs = qs.filter(Q(report_id__icontains=q) | Q(run__key__icontains=q))
    if filters.get('kind'):
        qs = qs.filter(kind=filters.get('kind'))
    if filters.get('engagement'):
        qs = qs.filter(run__engagement=filters.get('engagement'))
    page = paginate(request, qs)
    return TemplateResponse(request, 'reports/report_list.html', {
        'title': 'Reports', 'filters': filters, 'clear_url': reverse('reports:list'), 'page': page,
        'rows': [{'r': r, 'files': files(r)} for r in page]})


@member
def detail(request, pk):
    need(request, *VIEW)
    report = get_object_or_404(Report.objects.select_related('run', 'baseline'), pk=pk)
    return TemplateResponse(request, 'reports/report_detail.html', {
        'title': f'Report {report.report_id}', 'r': report, 'files': files(report),
        'hashes': sorted((report.files or {}).items())})


# A rendered report shown in the browser: inline styles only, nothing loaded, scripts and forms off.
INLINE_CSP = ("default-src 'none'; style-src 'unsafe-inline'; img-src 'none'; form-action 'none'; base-uri 'none'; "
              "frame-ancestors 'none'; sandbox")


def _file(request, pk, name):
    """A rendered file of a report the user may read, checked against its recorded hash."""
    need(request, *VIEW)
    report = get_object_or_404(Report.objects.select_related('run'), pk=pk)
    if name not in CONTENT_TYPES or (name != 'manifest.json' and name not in report.files):
        raise Http404('No such report file.')
    try:
        data = (report_dir(report.run.key, report.report_id) / name).read_bytes()
    except (ReportError, OSError):
        raise Http404('No such report file.') from None
    if name in report.files and hashlib.sha256(data).hexdigest() != report.files[name]:
        raise Http404('The report file does not match its recorded hash.')
    return report, data


def inline_html(data):
    response = HttpResponse(data, content_type=CONTENT_TYPES['report.html'])
    response['Content-Security-Policy'] = INLINE_CSP
    response['X-Content-Type-Options'] = 'nosniff'
    response['Cache-Control'] = 'no-store'
    return response


def _docx_name(report):
    """'{client}_{site}_웹 취약점 점검 결과보고서.docx' from the inputs recorded with the report, or None when it has
    no client or site name (a draft with placeholders)."""
    try:
        data = (report_dir(report.run.key, report.report_id) / 'report.json').read_bytes()
        if hashlib.sha256(data).hexdigest() != (report.files or {}).get('report.json'):
            return None
        inputs = json.loads(data).get('inputs') or {}
    except (ReportError, OSError, ValueError, AttributeError):
        return None
    parts = [re.sub(r'[\\/:*?"<>|\x00-\x1f]', ' ', str(inputs.get(k) or '')).strip() for k in ('client_name', 'site_name')]
    if not all(parts):
        return None
    return '_'.join(' '.join(p.split()) for p in parts) + '_웹 취약점 점검 결과보고서.docx'


@require_GET
@member
def download(request, pk, name):
    """One rendered file as an attachment. The path comes from the Report row; name only selects a known file."""
    report, data = _file(request, pk, name)
    response = HttpResponse(data, content_type=CONTENT_TYPES[name])
    filename = (_docx_name(report) if name == 'report.docx' else None) or f'{report.run.key}-{report.report_id}-{name}'
    response['Content-Disposition'] = content_disposition_header(True, filename)
    response['Content-Security-Policy'] = "default-src 'none'; sandbox"
    response['X-Content-Type-Options'] = 'nosniff'
    response['Cache-Control'] = 'no-store'
    return response


@require_GET
@member
def print_view(request, pk):
    """The HTML report in the browser, laid out for printing or saving as PDF."""
    _, data = _file(request, pk, 'report.html')
    return inline_html(data)
