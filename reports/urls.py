# SPDX-FileCopyrightText: 2026 Leelsey
# SPDX-License-Identifier: MIT

from django.urls import path

from . import checklist_views, template_views, views

app_name = 'reports'

urlpatterns = [
    path('', views.report_list, name='list'),
    path('classification/', template_views.classification, name='classification'),
    path('checklists/', checklist_views.checklist_list, name='checklists'),
    path('checklists/new/', checklist_views.checklist_add, name='checklist_new'),
    path('checklists/template/<str:kind>/', checklist_views.checklist_template, name='checklist_template'),
    path('checklists/<int:pk>/', checklist_views.checklist_detail, name='checklist'),
    path('checklists/<int:pk>/delete/', checklist_views.checklist_delete, name='checklist_delete'),
    path('templates/', template_views.template_list, name='templates'),
    path('templates/new/', template_views.template_edit, name='template_new'),
    path('templates/<str:tid>/', template_views.template_edit, name='template_edit'),
    path('templates/<str:tid>/delete/', template_views.template_delete, name='template_delete'),
    path('<int:pk>/', views.detail, name='detail'),
    path('<int:pk>/print/', views.print_view, name='print'),
    path('<int:pk>/<str:name>', views.download, name='download'),
]
