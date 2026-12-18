# SPDX-FileCopyrightText: 2026 Leelsey
# SPDX-License-Identifier: MIT

"""Pages for the saved checklists a Word report's table of checks comes from. A checklist is added by uploading a
CSV and never changed afterwards: upload a new one under a new name, and delete the old one if it should not be
offered any more (reports made from it keep their copy)."""

from django import forms
from django.contrib import messages
from django.http import Http404, HttpResponse
from django.shortcuts import get_object_or_404, redirect
from django.template.response import TemplateResponse
from django.urls import reverse

from core.access import member, need
from core.pages import form_page

from .checklist import MAX_CSV_BYTES, ChecklistData, parse_csv
from .models import Checklist
from .snapshot import ReportError

PERM = 'runs.publish_report'

CSV_TEMPLATES = {
    'code': '\ufeff구분코드,항목명,설명,중요도\r\nWEB-001,항목명 예시,o 이 항목에서 무엇을 점검하는지 설명,5\r\n'
            'WEB-002,항목명 예시 2,o 설명 예시 2,4\r\n',
    'category': '\ufeff구분,항목명,설명,중요도\r\n인증,항목명 예시,o 이 항목에서 무엇을 점검하는지 설명,5\r\n'
                '인증,항목명 예시 2,o 설명 예시 2,4\r\n입력값 검증,항목명 예시 3,o 설명 예시 3,5\r\n',
    'minimal': '\ufeff항목명,설명\r\n항목명 예시,o 이 항목에서 무엇을 점검하는지 설명\r\n항목명 예시 2,o 설명 예시 2\r\n',
}


class ChecklistForm(forms.Form):
    name = forms.CharField(max_length=Checklist._meta.get_field('name').max_length, label='Name')
    csv = forms.FileField(label='CSV file', help_text='UTF-8 or CP949. The first row holds the column titles: 항목명 '
                                                      'and 설명 are needed; 구분 or 구분코드 (not both) and the '
                                                      'importance are used if present; any other column is left '
                                                      'out.')
    importance_column = forms.CharField(required=False, label='Importance column',
                                        help_text='Only if the file calls it something other than 중요도, 위험도, '
                                                  '심각도, 등급 or 우선순위.')

    def clean_name(self):
        name = self.cleaned_data['name'].strip()
        if Checklist.objects.filter(name=name).exists():
            raise forms.ValidationError('A checklist with this name exists; a saved checklist never changes, so '
                                        'upload the new one under a new name.')
        return name

    def clean(self):
        d = super().clean()
        if d.get('name') and d.get('csv'):
            try:
                items, d['left_out'] = parse_csv(d['csv'].read(MAX_CSV_BYTES + 1), d.get('importance_column', ''))
                d['data'] = ChecklistData(d['name'], tuple(items))
            except ReportError as exc:
                raise forms.ValidationError(str(exc)) from exc
        return d


@member
def checklist_list(request):
    need(request, PERM)
    return TemplateResponse(request, 'reports/checklists.html', {
        'title': 'Checklists', 'rows': Checklist.objects.order_by('name')})


@member
def checklist_add(request):
    need(request, PERM)
    form = ChecklistForm(request.POST or None, request.FILES or None)
    if request.method == 'POST' and form.is_valid():
        d = form.cleaned_data
        data = d['data']
        checklist = Checklist.objects.create(name=data.name, items=[dict(i) for i in data.items],
                                             sha256=data.sha256(), created_by=request.user.get_username())
        messages.success(request, f'Saved checklist {checklist.name} with {len(data.items)} items.')
        if d['left_out']:
            messages.warning(request, 'Columns left out: ' + ', '.join(d['left_out']))
        return redirect('reports:checklist', checklist.pk)
    return TemplateResponse(request, 'reports/checklist_add.html', {
        'title': 'Upload a checklist', 'form': form, 'back': reverse('reports:checklists'),
        'kinds': list(CSV_TEMPLATES)}, status=400 if request.method == 'POST' else 200)


@member
def checklist_template(request, kind):
    """An example CSV to fill in. UTF-8 with a BOM, so Excel shows the Korean right."""
    need(request, PERM)
    if kind not in CSV_TEMPLATES:
        raise Http404
    response = HttpResponse(CSV_TEMPLATES[kind], content_type='text/csv; charset=utf-8')
    response['Content-Disposition'] = f'attachment; filename="checklist-template-{kind}.csv"'
    return response


@member
def checklist_detail(request, pk):
    need(request, PERM)
    return TemplateResponse(request, 'reports/checklist.html', {
        'title': 'Checklist', 'c': get_object_or_404(Checklist, pk=pk), 'back': reverse('reports:checklists')})


@member
def checklist_delete(request, pk):
    """Remove a saved checklist from the Publish page's choices. Reports made from it keep their own copy."""
    need(request, PERM)
    checklist = get_object_or_404(Checklist, pk=pk)
    form = forms.Form(request.POST if request.method == 'POST' else None)
    back = reverse('reports:checklist', args=[checklist.pk])
    if request.method == 'POST' and form.is_valid():
        name = checklist.name
        checklist.delete()
        messages.success(request, f'Deleted checklist {name}.')
        return redirect('reports:checklists')
    return form_page(request, form, 'Delete checklist', subject=checklist.name, back=back, submit='Delete checklist',
                     danger=True, intro='It is no longer offered when publishing a report. Reports already published '
                                        'from it keep their own copy of its items.')
