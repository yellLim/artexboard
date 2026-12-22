# SPDX-FileCopyrightText: 2026 Leelsey
# SPDX-License-Identifier: MIT

import datetime as dt

from django import forms
from django.contrib import messages
from django.db.models import Q
from django.http import Http404
from django.shortcuts import get_object_or_404, redirect
from django.template.response import TemplateResponse
from django.urls import reverse
from django.views.decorators.http import require_POST

from core.access import member
from core.pages import Filters, form_page, paginate, stamp
from core.text import clean, line

from .. import services
from ..forms import ExtendForm, ImportTaskForm, PublishForm, StartRunForm, StopForm
from ..models import Run
from ..overview import question_text
from ..services import budget, limit
from ..services.session import other_artex
from .approvals import rows as approval_rows
from .common import FAILURES, SEVERITY_RANK, actor, fail, need, pos_int, pretty

GOAL_TONES = {'met': 'green', 'open': 'blue', 'abandoned': 'quiet'}
# What a sync can change on the run page; token counts and activity times change all the time and are left out.
LIVE_STAMP = ('status', 'paused', 'queued', 'state', 'pending_approvals', 'open_questions', 'guards_ok',
              'guard_issues', 'planning', 'llm_active', 'llm_failover')
# action: (permission, label for the message)
RUN_ACTIONS = {'sync': ('view_run', 'Synced'), 'pause': ('control_run', 'Paused'),
               'resume': ('control_run', 'Resumed'), 'submit': ('start_run', 'Submitted')}


class RunFilters(Filters):
    state = forms.ChoiceField(required=False, choices=[('', 'Any state'), *Run.State.choices])
    engagement = forms.ChoiceField(required=False)

    def __init__(self, data=None):
        super().__init__(data)
        engagements = Run.objects.order_by('engagement').values_list('engagement', flat=True).distinct()
        self.fields['engagement'].choices = [('', 'Any engagement'), *((e, e) for e in engagements)]


def _llm(run, live):
    """The LLMs the run pinned, by the names its check profile gave, and what the last sync saw in use."""
    ids = [str(i) for i in (run.request or {}).get('llm_profile_ids') or []]
    names = dict(zip(ids, run.profile.llm_profiles or []))
    active = str(live.get('llm_active') or '')
    state = str(live.get('llm_failover') or '')
    return {
        'chain': [names.get(i, line(f'#{i}', 64)) for i in ids],
        'active': names.get(active, line(f'#{active}', 64) if active else ''),
        'failover': state if state not in ('', 'default', 'ready') else '',
        'reason': line(str(live.get('llm_failover_reason') or ''), 300),
        'usage': [{**u, 'model': line(str(u.get('model') or ''), 80), 'input': f'{pos_int(u.get("input_tokens")):,}', 'output': f'{pos_int(u.get("output_tokens")):,}'}
                  for u in live.get('llm_usage') or [] if isinstance(u, dict)],
        'usage_error': line(str(live.get('llm_usage_error') or ''), 300),
    }


def _time_limit(run):
    return {'limit': limit.describe(limit.limit_seconds(run)), 'ends': limit.deadline(run),
            'held': run.running_since is not None and run.paused_since is not None, 'paused_at': run.limit_paused_at}


def _sync(run):
    _, _, errors = services.sync_runs([run.key])[0]
    if errors:
        raise services.ServiceError('; '.join(errors))


def _refresh(request, run):
    """Re-read a task after a control action so the page shows its new state. The action itself already took
    effect, so a failure here is only a warning."""
    try:
        _sync(run)
    except FAILURES as exc:
        messages.warning(request, f'{run.key}: done, but the page could not refresh ({line(str(exc), 300)}); '
                                  'sync again to see the current state.')


def _row(r):
    live = r.live or {}
    return {'run': r, 'live': live, 'target': line((r.hosts or [''])[0] or r.base_url, 80),
            'guard_broken': bool(live.get('synced_at')) and not live.get('guards_ok', True),
            'approvals': pos_int(live.get('pending_approvals')), 'questions': pos_int(live.get('open_questions'))}


@member
def run_list(request):
    need(request, 'view_run')
    filters = RunFilters(request.GET)
    runs = Run.objects.select_related('profile')
    if q := filters.get('q'):
        runs = runs.filter(Q(key__icontains=q) | Q(task_id=q) | Q(engagement__icontains=q) | Q(base_url__icontains=q))
    if filters.get('state'):
        runs = runs.filter(state=filters.get('state'))
    if filters.get('engagement'):
        runs = runs.filter(engagement=filters.get('engagement'))
    page = paginate(request, runs)
    user = request.user
    bulk = [(a, label, confirm) for a, label, perm, confirm in (
        ('sync', 'Sync from ARTEX', 'view_run', ''),
        ('submit', 'Finish submitting', 'start_run', 'Send the selected runs ({count}) to ARTEX?'),
        ('pause', 'Pause tasks', 'control_run', 'Pause the ARTEX tasks of the selected runs ({count})?'),
        ('resume', 'Resume tasks', 'control_run', 'Resume the ARTEX tasks of the selected runs ({count})?'),
    ) if user.has_perm(f'runs.{perm}')]
    return TemplateResponse(request, 'runs/run_list.html', {
        'title': 'Runs', 'filters': filters, 'clear_url': reverse('runs:list'), 'page': page,
        'rows': [_row(r) for r in page], 'bulk': bulk, 'can_start': user.has_perm('runs.start_run')})


@member
@require_POST
def bulk(request):
    action = request.POST.get('action')
    if action not in RUN_ACTIONS:
        raise Http404('no such action')
    perm, verb = RUN_ACTIONS[action]
    need(request, perm)
    pks = [int(p) for p in request.POST.getlist('pk') if p.isdigit()]
    done = 0
    for r in Run.objects.filter(pk__in=pks):
        try:
            if action == 'sync':
                _sync(r)
            elif action == 'submit':
                services.submit(actor(request), r.key)
            else:
                (services.pause if action == 'pause' else services.resume)(actor(request), r.task_id)
                _refresh(request, r)
            done += 1
        except FAILURES as exc:
            fail(request, exc, f'{r.key}: ')
    if done:
        messages.success(request, f'{verb} {done} run{"s" if done != 1 else ""}.')
    return redirect(request.POST.get('back') if (request.POST.get('back') or '').startswith('/runs/')
                    else reverse('runs:list'))


def _held(run, live):
    """The tool calls ARTEX holds for this run's task, asked for only when the last sync saw some, so the page
    stays fast and works while ARTEX is down."""
    if run.state != Run.State.ACTIVE or not run.task_id or not pos_int(live.get('pending_approvals')):
        return [], ''
    try:
        return approval_rows(services.list_approvals(run.task_id)), ''
    except FAILURES as exc:
        return [], line(str(exc), 300)


@member
def detail(request, pk):
    need(request, 'view_run')
    run = get_object_or_404(Run.objects.select_related('profile', 'schedule'), pk=pk)
    live = run.live or {}
    user = request.user
    findings = []
    for f in run.findings.prefetch_related('evidence'):
        d = f.data or {}
        ev = max(f.evidence.all(), key=lambda e: (e.fetched_at, e.id), default=None)
        findings.append({
            'obj': f, 'sev': str(d.get('severity') or '').lower(), 'name': line(d.get('name') or d.get('vulnclass') or '', 120),
            'verification': d.get('verification_status'), 'evidence': ev.verify if ev else '',
        })
    findings.sort(key=lambda x: (SEVERITY_RANK.get(x['sev'], 9), -(x['obj'].cvss_score or 0), x['obj'].finding_id))
    counts = {}
    for x in findings:
        if not x['obj'].exclude:
            counts[x['sev'] or 'unrated'] = counts.get(x['sev'] or 'unrated', 0) + 1
    goals = [{'text': line(str(g.get('text') or ''), 300), 'state': line(str(g.get('state') or ''), 20),
              'tone': GOAL_TONES.get(g.get('state'), 'quiet'), 'reason': line(str(g.get('waiver_reason') or ''), 200)}
             for g in (run.goals or []) if isinstance(g, dict)]
    held, held_error = _held(run, live)
    questions = list(run.questions.order_by('-seq')[:20])
    reports = list(run.reports.order_by('-generated_at')[:10])
    last = live.get('last_activity')
    return TemplateResponse(request, 'runs/run_detail.html', {
        'title': f'Run {run.key}', 'run': run, 'live': live, 'findings': findings,
        'held': held, 'held_error': held_error,
        'stamp': stamp(run.state, run.last_error, run.extra_seconds, run.paused_since, run.limit_paused_at,
                       {k: live.get(k) for k in LIVE_STAMP}, [(p['id'], p['sha']) for p in held], held_error,
                       [(x['obj'].pk, x['sev'], x['obj'].exclude, x['verification'], x['evidence']) for x in findings],
                       [(q.pk, q.open, q.answered) for q in questions], goals, [r.pk for r in reports]),
        'last_activity': dt.datetime.fromtimestamp(last, dt.UTC) if pos_int(last) else None,
        'severity_counts': [(s, counts[s]) for s in (*SEVERITY_RANK, 'unrated') if s in counts],
        'goals': goals, 'goals_open': sum(1 for g in goals if g['state'] == 'open'),
        'questions': [{'obj': q, 'text': question_text(q.text, 400)} for q in questions],
        'reports': reports,
        'scope_rows': [{k: line(str(r.get(k) or ''), 120) for k in ('kind', 'value', 'error')} | {'added': bool(r.get('added'))}
                       for r in (run.scope or []) if isinstance(r, dict)],
        'guard_broken': bool(live.get('synced_at')) and not live.get('guards_ok', True),
        'guard_text': services.guard_text(live),
        'time_limit': _time_limit(run),
        'budget': {'limit': f'{budget.budget(run):,}', 'used': f'{budget.used(run):,}'} if budget.budget(run) else {},
        'coverage': live.get('coverage') or {},
        'traffic': list(run.traffic.all()[:10]), 'can_raw': user.has_perm('console.view_raw'),
        'approvals': pos_int(live.get('pending_approvals')) if held_error else 0,
        'can_decide': user.has_perm('runs.decide_approval'),
        'request_json': pretty(run.request), 'outcome_json': pretty(run.outcome),
        'other_artex': other_artex(run),
        'can_control': bool(run.task_id) and run.state == Run.State.ACTIVE and not other_artex(run)
        and user.has_perm('runs.control_run'),
        'can_submit': services.needs_submit(run) and user.has_perm('runs.start_run'),
        'can_sync': bool(run.task_id) and not other_artex(run),
        'can_publish': run.state in (Run.State.INGESTED, Run.State.REPORTED, Run.State.FINISHED, Run.State.ACTIVE)
        and user.has_perm('runs.publish_report'),
        'can_answer': user.has_perm('runs.answer_question'),
        'paused': bool(live.get('paused')),
        'llm': _llm(run, live),
        'planning': line(str(live.get('planning') or ''), 40),
        'planning_reason': line(str(live.get('planning_reason') or ''), 300),
        'artex_report': clean(run.artex_report),
        'last_error': line(run.last_error, 600),
    })


@member
@require_POST
def action(request, pk, action):
    if action not in RUN_ACTIONS:
        raise Http404('no such action')
    perm, verb = RUN_ACTIONS[action]
    need(request, perm)
    run = get_object_or_404(Run, pk=pk)
    try:
        if action == 'sync':
            _sync(run)
        elif action == 'submit':
            services.submit(actor(request), run.key)
        else:
            (services.pause if action == 'pause' else services.resume)(actor(request), run.task_id)
            _refresh(request, run)
        messages.success(request, f'{verb} run {run.key}.')
    except FAILURES as exc:
        fail(request, exc)
    return redirect('runs:detail', run.pk)


def _facts(run):
    return [('Run', run.key), ('Engagement', run.engagement), ('Target', run.base_url),
            ('ARTEX task', run.task_id or 'not created yet')]


START_KEYS = 'runs_start_keys'


def _issue_key(request):
    """A run key for one form: sending the form twice then reaches the same run instead of starting two."""
    key = services.new_run_key()
    request.session[START_KEYS] = [*request.session.get(START_KEYS, [])[-19:], key]
    return key


@member
def start(request):
    need(request, 'start_run')
    form = StartRunForm(request.POST or None, initial={'profile': request.GET.get('profile')})
    key = request.POST.get('run_key', '')
    if key not in request.session.get(START_KEYS, []):
        key = ''  # only keys this session was given: never another run's
    if request.method == 'POST' and form.is_valid():
        d = form.cleaned_data
        done = Run.objects.filter(key=key).first() if key else None
        if done is not None:
            messages.info(request, f'This form already started run {done.key}.')
            return redirect('runs:detail', done.pk)
        if not key:
            form.add_error(None, 'This form has expired. Check it and send it again.')
        else:
            try:
                r = services.start_run(actor(request), d['profile'], d['base_url'], d['hosts'], d['root_domain'],
                                       d['engagement'], run_key=key)
                messages.success(request, f'Started run {r.key} as ARTEX task {r.task_id or "(pending)"}.')
                return redirect('runs:detail', r.pk)
            except FAILURES as exc:
                fail(request, exc)
    if request.method == 'POST':
        form.data = form.data.copy()
        form.data['run_key'] = key or _issue_key(request)
    else:
        form.initial['run_key'] = _issue_key(request)
    return form_page(request, form, 'Start a run', submit='Start run', back=reverse('runs:list'), subject='Runs',
                     intro='The profile is rendered for this target and sent to ARTEX with turbo off, the target '
                           'gate on and a time limit. Hosts outside the scope rows wait for your approval.')


@member
def import_task(request):
    need(request, 'start_run')
    form = ImportTaskForm(request.POST or None)
    if request.method == 'POST' and form.is_valid():
        d = form.cleaned_data
        from runs.services.importer import engagement_exists
        if not engagement_exists(d['engagement']):
            need(request, 'engagements.add_engagement')  # naming a new engagement creates it
        try:
            run = services.import_task(actor(request), d['task_id'], profile=d['profile'],
                                       engagement=d['engagement'], base_url=d['base_url'], client=d['client'])
        except FAILURES as exc:
            fail(request, exc)
        else:
            try:
                r, _, errors = services.sync_runs([run.key], client=d['client'])[0]
                warning = services.guard_warning(r)  # the task ran that way: noted, not a failed read
                errors = [e for e in errors if e != warning]
                if errors:
                    raise services.ServiceError('; '.join(errors))
                messages.success(request, f'Imported ARTEX task {run.task_id} as run {run.key}.')
                if warning:
                    messages.warning(request, f'{warning}. A final report is still possible; the HTML and Markdown '
                                              'reports will say so (the Word report does not).')
            except FAILURES as exc:
                messages.warning(request, f'Imported ARTEX task {run.task_id} as run {run.key}, but reading it '
                                          f'stopped: {line(str(exc), 400)}')
            return redirect('runs:detail', run.pk)
    return form_page(request, form, 'Import an ARTEX task', submit='Import task', back=reverse('runs:list'),
                     subject='Runs',
                     intro='Use this for a task that was started in ARTEX, not by the board, on the connected ARTEX '
                           'or on another one (give its address and password). Import only a task whose work is '
                           'complete (작업 완료 상태인 task만 불러오십시오): its coverage counts as complete. The board '
                           'only reads it (nothing is written to ARTEX), then lists its findings so you can publish a '
                           'report. A run page warning says when the task ran with turbo on or the target gate off, and '
                           'such a task cannot have a final report. A task from another ARTEX stays read-only: it '
                           'cannot be synced again, controlled or retested from here.')


@member
def extend(request, pk):
    need(request, 'control_run')
    run = get_object_or_404(Run, pk=pk)
    form = ExtendForm(request.POST or None)
    if request.method == 'POST' and form.is_valid():
        try:
            reply = services.extend(actor(request), run.task_id, form.cleaned_data['seconds'])
            messages.success(request, f'Extended task {run.task_id} by {form.cleaned_data["seconds"]} seconds'
                                      + ("; ARTEX has no time limit for it, so only the board's limit moved."
                                         if isinstance(reply, dict) and reply.get('board_only') else '.'))
            return redirect('runs:detail', run.pk)
        except FAILURES as exc:
            fail(request, exc)
    return form_page(request, form, 'Extend the time limit', subject=f'Run {run.key}',
                     back=reverse('runs:detail', args=[run.pk]), submit='Extend', facts=_facts(run),
                     intro='Adds time to the task’s limit, up to an hour at a time.')


@member
def stop(request, pk):
    need(request, 'control_run')
    run = get_object_or_404(Run, pk=pk)
    form = StopForm(request.POST or None)
    if request.method == 'POST' and form.is_valid():
        d = form.cleaned_data
        try:
            n = services.stop(actor(request), run.task_id, d['reason'], resume=d['resume'])
            messages.success(request, f'Stopped task {run.task_id}: waived {n} open goal{"s" if n != 1 else ""}.')
            return redirect('runs:detail', run.pk)
        except FAILURES as exc:
            fail(request, exc)
    return form_page(request, form, 'Stop the task', subject=f'Run {run.key}',
                     back=reverse('runs:detail', args=[run.pk]), submit='Stop task', danger=True, facts=_facts(run),
                     intro='ARTEX has no stop button. Every open goal is waived with your reason, so the planner '
                           'judges the task complete and winds it down. This cannot be undone from here.')


def _report_findings(run):
    """The findings a report of this run lists, for the per-finding choices on the Publish form."""
    from reports.snapshot import ReportError, build
    try:
        return build(run)['findings']
    except ReportError:
        return []


def _gate_failures(run):
    """Why the run cannot yet have a final report, so the Publish page can say so before anything is filled in."""
    from reports.snapshot import ReportError, gate_for
    try:
        return gate_for(run)
    except ReportError:
        return []


def _publish_context(form, run=None):
    """What the Publish page needs: the findings with their fields, and each saved checklist's items, which the
    page's script offers as the choices of each finding."""
    from reports.models import Checklist
    return {'finding_rows': form.finding_rows(), 'docx_fields': form.DOCX_FIELDS,
            'gate': {'blocking': _gate_failures(run) if run else []},
            'checklists': {str(c.pk): [{k: str(i.get(k) or '') for k in ('category', 'code', 'name', 'description',
                                                                          'importance')} for i in c.items]
                           for c in Checklist.objects.all()}}


@member
def publish(request, pk):
    # A render error can quote the report data, so publishing needs the right to read runs as well.
    need(request, 'publish_report')
    need(request, 'view_run')
    run = get_object_or_404(Run, pk=pk)
    form = PublishForm(request.POST or None, request.FILES or None, findings=_report_findings(run))
    if request.method == 'POST' and form.is_valid():
        from reports.publish import GateFailed, ReportError, publish as publish_report
        d = form.cleaned_data
        try:
            baseline = Run.objects.get(key=d['baseline']) if d['baseline'] else None
            from reports.render import chosen
            rep, _ = publish_report(run, actor(request), draft=d['draft'], baseline=baseline, inputs=d['inputs'],
                                    template=chosen(d['template']), summary=d['summary'], docx=d['docx'])
            messages.success(request, f'Published {rep.kind} report {rep.report_id}.')
            return redirect('reports:detail', rep.pk)
        except Run.DoesNotExist:
            fail(request, f'no run with key {d["baseline"]!r}')
        except GateFailed as exc:
            fail(request, 'The quality gate stopped this final report: ' + '; '.join(exc.failures))
        except (ReportError, *FAILURES) as exc:
            fail(request, exc)
    return form_page(request, form, 'Publish a report', subject=f'Run {run.key}',
                     back=reverse('runs:detail', args=[run.pk]), submit='Publish report', facts=_facts(run),
                     template='runs/publish.html', extra=_publish_context(form, run),
                     intro='A final report needs every finding to have verified, current evidence and the run '
                           'to have ended with its guardrails intact. A draft skips those checks and marks what is missing. '
                           'HTML, Markdown and JSON reports are always published; check "Also publish a Word report" to '
                           'add a Word one, which also needs the inputs below it (site name, client, both logos, the '
                           'checklist and the inspector opinion).')
