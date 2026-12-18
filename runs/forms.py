# SPDX-FileCopyrightText: 2026 Leelsey
# SPDX-License-Identifier: MIT

from django import forms

from artex.client import MAX_EXTEND_SECONDS, MAX_MESSAGE_RUNES, MAX_WAIVER_RUNES

from reports.inputs import (
    MAX_IMAGE_BYTES, MAX_OPINION, MAX_SITE_NAME, ReportInputs, missing_fields)
from reports.models import Checklist
from reports.snapshot import ReportError

from .models import CheckProfile


class StartRunForm(forms.Form):
    profile = forms.ModelChoiceField(CheckProfile.objects.all())
    base_url = forms.CharField(max_length=2048, label='Base URL')
    hosts = forms.CharField(required=False, help_text='One per line; defaults to the base URL host.',
                            widget=forms.Textarea(attrs={'rows': 3}))
    root_domain = forms.CharField(required=False, max_length=253)
    engagement = forms.CharField(max_length=64)
    run_key = forms.CharField(widget=forms.HiddenInput, required=False, max_length=32)

    def clean_hosts(self):
        return [h.strip() for h in self.cleaned_data['hosts'].splitlines() if h.strip()]


class ExtendForm(forms.Form):
    seconds = forms.IntegerField(min_value=1, max_value=MAX_EXTEND_SECONDS)


class StopForm(forms.Form):
    reason = forms.CharField(max_length=MAX_WAIVER_RUNES, help_text='Recorded on every waived goal in ARTEX.')
    resume = forms.BooleanField(required=False, help_text='Resume a paused task so it can wind down.')


class AnswerForm(forms.Form):
    message = forms.CharField(max_length=MAX_MESSAGE_RUNES, widget=forms.Textarea(attrs={'rows': 6}),
                              help_text='Only a hash and the length are kept in the audit log.')


class TriageForm(forms.Form):
    cvss = forms.CharField(required=False, max_length=200, label='CVSS v3.1 vector')
    cwe = forms.CharField(required=False, help_text='Comma-separated, such as CWE-89.')
    owasp = forms.CharField(required=False, help_text='Comma-separated, such as A03:2021.')
    clear_class = forms.BooleanField(required=False, label='Clear CWE/OWASP set at triage')
    category = forms.ChoiceField(required=False, help_text='Groups findings in reports. Categories are set under '
                                                            'Reports, Classification.')
    exclude = forms.TypedChoiceField(choices=[('', 'unchanged'), ('1', 'exclude'), ('0', 'include')],
                                     required=False, coerce=lambda v: v == '1', empty_value=None)
    note = forms.CharField(required=False, widget=forms.Textarea(attrs={'rows': 3}))
    due_at = forms.DateField(required=False, label='Fix due', widget=forms.DateInput(attrs={'type': 'date'}),
                             help_text='When the customer agreed to fix it by.')

    def __init__(self, *args, categories=(), **kwargs):
        super().__init__(*args, **kwargs)
        self.fields['category'].choices = [('', 'unchanged'), ('-', 'none'), *((n, n) for n in categories)]

    def clean_category(self):
        value = self.cleaned_data['category']
        return None if value == '' else '' if value == '-' else value

    @staticmethod
    def _ids(value):
        return [x.strip() for x in value.split(',') if x.strip()]

    def clean_cwe(self):
        return self._ids(self.cleaned_data['cwe'])

    def clean_owasp(self):
        return self._ids(self.cleaned_data['owasp'])


class DecideForm(forms.Form):
    approval_id = forms.IntegerField(min_value=1)
    input_sha256 = forms.RegexField(r'^[0-9a-f]{64}$')
    decision = forms.ChoiceField(choices=[('allow', 'allow'), ('deny', 'deny')])
    run = forms.IntegerField(required=False, min_value=1)  # decided on this run's page, so go back there


class PublishForm(forms.Form):
    """A report's baseline and the inputs a person supplies for each report. A final report needs all of them."""

    draft = forms.BooleanField(required=False, help_text='A draft skips the quality gate and the required inputs, '
                                                          'and is not audited.')
    baseline = forms.CharField(required=False, help_text='Optional. The run key of an earlier run of the same engagement '
                                                         '(shown on the run page); the report then adds a section on '
                                                         'what changed since it: new, fixed and changed findings.')
    site_name = forms.CharField(required=False, max_length=MAX_SITE_NAME, label='Site name',
                                help_text='Shown on the cover and in the page header.')
    client_name = forms.CharField(required=False, max_length=MAX_SITE_NAME, label='Client',
                                  help_text='The customer’s name: on the cover with the site name and in the purpose.')
    client_logo = forms.FileField(required=False, label='Client logo',
                                  help_text='PNG or JPEG, up to 5 MiB. Placed 8.5 cm wide on the cover.')
    performer_logo = forms.FileField(required=False, label='Company logo',
                                     help_text='PNG or JPEG, up to 5 MiB. Placed 6 cm wide on the cover. '
                                               'Your own company (the performer), not the client. It can differ from report to report.')
    checklist = forms.ModelChoiceField(Checklist.objects.all(), required=False, label='Checklist',
                                       help_text='The checklist this assessment was run against. To add one, upload a CSV '
                                                 'under Reports → Checklists → Upload a checklist.')
    opinion = forms.CharField(required=False, label='Inspector opinion', max_length=MAX_OPINION,
                              widget=forms.Textarea(attrs={'rows': 8}))

    template = forms.ChoiceField(required=False, help_text='Add or edit templates under Reports, Templates.')
    summary = forms.CharField(required=False, max_length=8000, widget=forms.Textarea(attrs={'rows': 6}),
                              label='Executive summary', help_text='Shown at the top of the report, as plain text.')

    def __init__(self, *args, findings=(), **kwargs):
        super().__init__(*args, **kwargs)
        from reports.render import available
        self.fields['template'].choices = available()
        # For each finding the report will list: the checklist item it belongs to (a position in the chosen
        # checklist; the page fills the choices in from the checklist picked above) and whether personal data of someone else leaked.
        self.findings = list(findings)
        self.grouped = set()
        for n, f in enumerate(self.findings):
            selected = self.data.get(f'item_{n}', '') if self.is_bound else ''
            self.fields[f'item_{n}'] = forms.CharField(required=False, label=f['name'], widget=forms.Select(
                choices=[('', '— choose —')], attrs={'class': 'ab-item', 'data-selected': selected}))
            self.fields[f'leak_{n}'] = forms.BooleanField(required=False, label=f['name'])
            self.grouped |= {f'item_{n}', f'leak_{n}'}

    def finding_rows(self):
        return [{'name': f['name'], 'severity': f['severity'], 'item': self[f'item_{n}'], 'leak': self[f'leak_{n}']}
                for n, f in enumerate(self.findings)]

    def clean(self):
        d = super().clean()
        choices = {}
        checklist = d.get('checklist')
        for n, f in enumerate(self.findings):
            item, leak = d.get(f'item_{n}', ''), bool(d.get(f'leak_{n}'))
            if not item:
                continue
            if not checklist or not item.isdigit() or int(item) >= len(checklist.items):
                self.add_error(f'item_{n}', 'Choose one of the items of the chosen checklist.')
                continue
            choices[f['id']] = (int(item), leak)
        if not d.get('draft') and checklist:
            for n, f in enumerate(self.findings):
                if f['id'] not in choices and not self.has_error(f'item_{n}'):
                    self.add_error(f'item_{n}', 'A final report needs a checklist item for every finding.')
        try:
            d['inputs'] = ReportInputs(
                site_name=d.get('site_name', ''), client_name=d.get('client_name', ''), opinion=d.get('opinion', ''),
                checklist=checklist.data() if checklist else None, finding_choices=choices,
                **{f: d[f].read(MAX_IMAGE_BYTES + 1) for f in ('client_logo', 'performer_logo') if d.get(f)})
        except ReportError as exc:
            raise forms.ValidationError(str(exc)) from exc
        if not d.get('draft'):
            for field, label in missing_fields(d['inputs']):
                self.add_error(field, f'A final report needs the {label.lower()}.')
        return d
