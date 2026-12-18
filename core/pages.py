# SPDX-FileCopyrightText: 2026 Leelsey
# SPDX-License-Identifier: MIT

"""Building blocks of the board's pages: lists with filters and pages, one-form pages, and change stamps."""

import hashlib
import json

from django import forms
from django.core.paginator import Paginator
from django.template.response import TemplateResponse

PER_PAGE = 50


def stamp(*parts):
    """A short fingerprint of what a page shows. The page checks it while open and offers a reload when it
    changes, instead of moving buttons under the pointer."""
    data = json.dumps(parts, default=str, sort_keys=True, separators=(',', ':'))
    return hashlib.sha256(data.encode()).hexdigest()[:16]


class Filters(forms.Form):
    """A list's filters: q is the search box, the other fields the panel below it. Unset or invalid values
    filter nothing."""

    q = forms.CharField(label='Search', required=False, max_length=200,
                        widget=forms.TextInput(attrs={'type': 'search', 'placeholder': 'Search'}))

    def __init__(self, data=None, **kwargs):
        super().__init__({k: v for k, v in (data or {}).items() if k != 'page'} or None, **kwargs)

    def get(self, name):
        """A cleaned value, or '' when unset or invalid. Subclasses set their choices before the first call."""
        self.is_valid()
        return (getattr(self, 'cleaned_data', None) or {}).get(name) or ''

    @property
    def narrowed(self):
        return any(self.get(name) for name in self.fields)

    @property
    def has_more(self):
        return len(self.fields) > 1

    @property
    def active_count(self):
        return sum(1 for name in self.fields if name != 'q' and self.get(name))


def paginate(request, items, per_page=PER_PAGE):
    return Paginator(items, per_page).get_page(request.GET.get('page'))


def form_page(request, form, title, *, subject='', back='', intro='', quote='', quote_label='', submit='Save',
              danger=False, facts=None, status=200, template='form_page.html', extra=None):
    """One form with the context the decision needs: what it acts on, and what it will do. A form can set
    `grouped`, the names of fields a custom template (with its own `extra` context) lays out itself."""
    grouped = getattr(form, 'grouped', ())
    return TemplateResponse(request, template, {
        'form': form, 'title': title, 'subject': subject, 'back': back, 'intro': intro, 'quote': quote,
        'quote_label': quote_label, 'submit': submit, 'danger': danger, 'facts': facts or [],
        'fields': [f for f in form.visible_fields() if f.name not in grouped], **(extra or {})}, status=status)
