# SPDX-FileCopyrightText: 2026 Leelsey
# SPDX-License-Identifier: MIT

from django.db import models

from runs.models import Run


class Report(models.Model):
    """One rendered report. Its files live under DATA_DIR/reports/<run-key>/<report-id>/ with a manifest; the id
    derives from the template and data hash, so rendering unchanged data again rewrites the same files."""

    class Kind(models.TextChoices):
        FINAL = 'final', 'final'
        DRAFT = 'draft', 'draft'

    run = models.ForeignKey(Run, on_delete=models.CASCADE, related_name='reports')
    report_id = models.CharField(max_length=80)
    kind = models.CharField(max_length=8, choices=Kind.choices)
    template = models.CharField(max_length=120)
    data_sha256 = models.CharField(max_length=64)
    files = models.JSONField(default=dict, help_text='file name to SHA-256')
    gate_failures = models.JSONField(default=list, blank=True)
    baseline = models.ForeignKey(Run, null=True, blank=True, on_delete=models.SET_NULL, related_name='+')
    generated_by = models.CharField(max_length=150)
    generated_at = models.DateTimeField()

    class Meta:
        constraints = [models.UniqueConstraint(fields=['run', 'report_id'], name='unique_run_report')]
        ordering = ['-generated_at']

    def __str__(self):
        return f'{self.run.key}/{self.report_id}'


class Checklist(models.Model):
    """A saved assessment checklist (see reports.checklist). Never edited: upload a new set under a new name."""

    name = models.CharField(max_length=120, unique=True)
    items = models.JSONField(default=list)
    sha256 = models.CharField(max_length=64)
    created_by = models.CharField(max_length=150)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ['name']

    def __str__(self):
        return f'{self.name} ({len(self.items)})'

    def data(self):
        from .checklist import ChecklistData
        return ChecklistData(self.name, tuple(self.items))
