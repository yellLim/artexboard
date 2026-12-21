# SPDX-FileCopyrightText: 2026 Leelsey
# SPDX-License-Identifier: MIT

from django.urls import path

from .views import approvals, finding_actions, profiles, records, run, task_extras, traffic

app_name = 'runs'

urlpatterns = [
    path('runs/', run.run_list, name='list'),
    path('runs/start/', run.start, name='start'),
    path('runs/import/', run.import_task, name='import'),
    path('runs/bulk/', run.bulk, name='bulk'),
    path('runs/<int:pk>/', run.detail, name='detail'),
    path('runs/<int:pk>/extend/', run.extend, name='extend'),
    path('runs/<int:pk>/stop/', run.stop, name='stop'),
    path('runs/<int:pk>/publish/', run.publish, name='publish'),
    path('runs/<int:pk>/do/<str:action>/', run.action, name='action'),
    path('runs/<int:pk>/credentials/', task_extras.credentials, name='credentials'),
    path('runs/<int:pk>/credentials/<int:cid>/delete/', task_extras.delete_credential, name='credential_delete'),
    path('runs/<int:pk>/coverage/', task_extras.coverage, name='coverage'),
    path('runs/<int:pk>/coverage/waive/', task_extras.waive, name='coverage_waive'),
    path('runs/<int:pk>/budget/', task_extras.add_budget, name='budget'),
    path('runs/<int:pk>/traffic/capture/', traffic.capture, name='har_capture'),
    path('runs/<int:pk>/traffic/<int:cid>/', traffic.download, name='har_download'),
    path('approvals/', approvals.approvals, name='approvals'),
    path('approvals/bulk/', approvals.bulk_decide, name='approvals_bulk'),
    path('questions/', records.question_list, name='questions'),
    path('questions/<int:pk>/answer/', records.answer, name='answer'),
    path('findings/', records.finding_list, name='findings'),
    path('findings/<int:pk>/', records.finding, name='finding'),
    path('findings/<int:pk>/triage/', records.triage, name='triage'),
    path('findings/<int:pk>/retest/', finding_actions.retest, name='finding_retest'),
    path('findings/<int:pk>/deepen/', finding_actions.deepen, name='finding_deepen'),
    path('findings/<int:pk>/change/', finding_actions.change, name='finding_change'),
    path('findings/<int:pk>/lineage/', finding_actions.lineage, name='finding_lineage'),
    path('findings/bulk/', finding_actions.bulk, name='finding_bulk'),
    path('profiles/', profiles.profile_list, name='profiles'),
    path('profiles/add/', profiles.edit, name='profile_add'),
    path('profiles/<int:pk>/', profiles.detail, name='profile'),
    path('profiles/<int:pk>/edit/', profiles.edit, name='profile_edit'),
    path('profiles/<int:pk>/new-version/', profiles.new_version, name='profile_version'),
]
