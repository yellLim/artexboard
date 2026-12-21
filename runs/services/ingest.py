# SPDX-FileCopyrightText: 2026 Leelsey
# SPDX-License-Identifier: MIT

"""Copies a run's state out of ARTEX: task status, goals, operator questions, findings with their revisions,
retests, evidence exports, the outcome and ARTEX's own report. It only reads from ARTEX, so it needs no version
gate.

ARTEX has no updated_since filter, so changes are found by hashing each findings-table row; a finding's detail and
evidence are fetched again only when its row or evidence version changes, and once more after the task ends."""

import hashlib
import json
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from django.conf import settings
from django.db import transaction
from django.utils import timezone

from artex.client import ACTIVITY_PAGE, ArtexError, guard_issues, is_operator_question, is_terminal, normalise_finding
from core.text import line

from ..models import EvidencePackage, Finding, FindingRevision, Question, Run
from .errors import ServiceError, SyncError
from .errors import VerifierError
from .evidence import evidence_path, fetch_evidence, verify
from .limit import track
from .session import connect, ensure_here, find_run, other_artex

MAX_ACTIVITY_PAGES = 50  # per sync; the cursor resumes next time
STALE_AFTER = timedelta(minutes=30)  # no activity while running counts as stalled
PAUSE_MARKER = '(paused for operator input'  # starts the result ARTEX logs once an intent has paused
WORKER_OUTPUT = ('text', 'tool_use', 'tool_result')
USAGE_COUNTS = ('calls', 'input_tokens', 'output_tokens', 'cache_read_tokens', 'cache_write_tokens')
_DONE = (Run.State.INGESTED, Run.State.REPORTED)
_FAILURES = (ArtexError, ServiceError, OSError)


@dataclass
class SyncResult:
    new_findings: int = 0
    changed_findings: int = 0
    evidence_fetched: int = 0
    new_questions: int = 0
    final: bool = False  # the task has ended and everything was collected
    guards_ok: bool = True


def hash_finding(d):
    """SHA-256 of the canonical JSON of the kept fields, so equal findings hash equally."""
    data = json.dumps(normalise_finding(d), sort_keys=True, separators=(',', ':'), ensure_ascii=False)
    return hashlib.sha256(data.encode()).hexdigest()


def sync(ref, *, client=None, verifier=None, refresh=False, now=None):
    """Refresh one run. Partial progress is kept when it fails part-way; SyncError then carries the result.
    refresh syncs a fully ingested run again, to pick up retests and triage done in ARTEX later."""
    client = connect(client)
    verifier = settings.EVIDENCE_VERIFIER if verifier is None else verifier
    now = now or timezone.now
    res = SyncResult()
    run = find_run(ref)
    if not run.task_id:
        raise ServiceError(f'run {run.key} has no ARTEX task yet (state {run.state})')
    ensure_here(run, client.origin)
    if run.state in _DONE and not refresh:
        res.final = True
        res.guards_ok = run.live.get('guards_ok', True)
        return res

    task = client.get_task(run.task_id)
    name = (run.request or {}).get('name') or ''
    if name and task.get('name') != name:
        # ARTEX cannot rename a task, so this is another server's task with the same id.
        raise ServiceError(f'task {run.task_id} in ARTEX is not the task of run {run.key} (it is named '
                           f'{line(str(task.get("name") or ""), 120)!r}); check the ARTEX address')
    goals = client.list_goals(run.task_id)
    pending = client.list_pending()
    acts, cursor = read_activity(client, run.task_id, run.activity_cursor)
    terminal = is_terminal(task)
    # Token use is shown, not ingested: failing to read it is reported on the run without failing the sync.
    try:
        usage, usage_error = usage_rows(client.llm_usage(run.task_id)), ''
    except _FAILURES as exc:
        usage, usage_error = (run.live or {}).get('llm_usage') or [], line(str(exc), 300)
    try:
        cov, cov_error = coverage_summary(client.call('GET', ['tasks', run.task_id, 'coverage'])), ''
    except _FAILURES as exc:
        cov, cov_error = (run.live or {}).get('coverage') or {}, line(str(exc), 300)

    errs = []
    try:
        rows = client.list_findings(run.task_id)
    except _FAILURES as exc:
        errs.append(str(exc))
        rows = []
    known, latest = _stored(run) if rows else ({}, {})
    for row in rows:
        existing = known.get(str(row.get('finding_id') or ''))
        try:
            changed, created, fetched = _sync_finding(client, run, row, terminal, verifier, now, existing,
                                                      latest.get(existing.pk) if existing else None)
        except _FAILURES as exc:
            errs.append(f'finding {row.get("finding_id")}: {exc}')
            continue
        if created:
            res.new_findings += 1
        elif changed:
            res.changed_findings += 1
        res.evidence_fetched += fetched

    outcome = report = None
    if terminal and not errs:
        try:
            outcome = client.outcome(run.task_id)
        except _FAILURES as exc:
            # A task started outside the board may have no outcome summary; its findings and report are enough.
            if not ((run.request or {}).get('imported_from') and getattr(exc, 'status', None) == 404):
                errs.append(str(exc))
        try:
            report = client.task_report(run.task_id)
        except _FAILURES as exc:
            errs.append(str(exc))
    res.final = terminal and not errs
    stamp = now()

    with transaction.atomic():
        run = Run.objects.select_for_update().get(pk=run.pk)
        was = (run.live or {}).get('status') or ''
        questions = list(run.questions.select_for_update())
        before = {q.pk: (q.paused, q.resumed) for q in questions}
        res.new_questions = merge_questions(questions, acts, run)
        for q in questions:
            if q.pk is None or before[q.pk] != (q.paused, q.resumed):
                q.save()
        run.activity_cursor = max(run.activity_cursor, cursor)
        run.goals = goals
        run.live = live_view(task, open_questions(questions), count_pending(pending, run.task_id), stamp)
        run.live.update(llm_usage=usage, llm_usage_error=usage_error, coverage=cov, coverage_error=cov_error)
        res.guards_ok = run.live['guards_ok']
        if not terminal and run.state in (Run.State.FINISHED, *_DONE):
            # ARTEX revived the task (a goal edit or rerun): it is live again.
            ended_at = run.finished_at or stamp
            run.state, run.finished_at, run.ingested_at, run.end_reason = Run.State.ACTIVE, None, None, ''
            track(run, task, stamp, revived_from=was, ended_at=ended_at)
        elif not terminal:
            track(run, task, stamp)
        elif terminal:
            if run.state == Run.State.ACTIVE:
                run.state = Run.State.FINISHED
            run.finished_at = run.finished_at or stamp
            run.end_reason = end_reason(task, goals)
        if outcome is not None:
            run.outcome = outcome
        if report is not None:
            run.artex_report = report
        if res.final:
            if run.state in (Run.State.ACTIVE, Run.State.FINISHED):
                run.state = Run.State.INGESTED
            run.ingested_at = stamp
        run.last_error = '; '.join(errs)
        run.save()
    if errs:
        raise SyncError('; '.join(errs), res)
    return res


def guard_text(live):
    """What broke the guardrails at the last sync. Syncs before the time-limit check recorded only the flag."""
    issues = [line(i, 80) for i in live.get('guard_issues') or [] if isinstance(i, str)]
    return '; '.join(issues) or 'turbo is on or the target gate is off'


def guard_warning(run):
    """The warning to show when the last sync saw a guardrail broken, else ''."""
    if run.live.get('synced_at') and not run.live.get('guards_ok'):
        return f'run {run.key}: task {run.task_id} in ARTEX: {guard_text(run.live)}'
    return ''


def sync_runs(keys=None, *, client=None, verifier=None, refresh=False, now=None):
    """Sync the given runs, or every run that is active or finished but not yet ingested. Returns
    [(run, result or None, [error messages])]; a run whose guards are off counts as an error."""
    client = connect(client)
    if keys is None:
        targets = [r for r in Run.objects.exclude(task_id='').filter(state__in=(Run.State.ACTIVE, Run.State.FINISHED))
                   .order_by('created_at') if not other_artex(r, client.origin)]
    else:
        targets = [find_run(k) for k in keys]
    out = []
    for r in targets:
        errors, res = [], None
        try:
            res = sync(r.key, client=client, verifier=verifier, refresh=refresh, now=now)
        except SyncError as exc:
            res = exc.result
            errors.append(f'run {r.key}: {exc}')
        except _FAILURES as exc:
            errors.append(f'run {r.key}: {exc}')
        r.refresh_from_db()
        if warning := guard_warning(r):
            errors.append(warning)
        out.append((r, res, errors))
    return out


def read_activity(client, task_id, since):
    """New activity entries, bounded per call, and the cursor to resume from."""
    out, cursor = [], since
    for _ in range(MAX_ACTIVITY_PAGES):
        items, nxt = client.activity(task_id, cursor)
        out.extend(items)
        if len(items) < ACTIVITY_PAGE or nxt <= cursor:
            return out, nxt
        cursor = nxt
    return out, cursor


def _stored(run):
    """The run's stored findings by id, and each one's newest evidence package by finding pk: two queries for
    the whole run instead of two per finding."""
    known = {f.finding_id: f for f in Finding.objects.filter(run=run)}
    latest = {}
    for ev in EvidencePackage.objects.filter(finding__run=run).order_by('finding_id', '-fetched_at', '-id'):
        latest.setdefault(ev.finding_id, ev)
    return known, latest


def _sync_finding(client, run, row, final, verifier, now, existing, ev):
    """Store one findings-table row and, when needed, its detail, retests and evidence. existing and ev are the
    stored finding and its newest evidence, if any. Returns (changed, created, evidence fetched)."""
    fid = str(row.get('finding_id') or '')
    row_hash = hash_finding(row)
    created = existing is None
    need_detail = created or existing.row_hash != row_hash or final
    need_evidence = ev is None or ev.evidence_version != int(row.get('evidence_version') or 0)
    reverify_err = None
    if verifier and not need_evidence and ev.verify == EvidencePackage.Verify.NOT_RUN:
        # An earlier verifier failure must not leave a package unverified for good; one still failing is raised
        # once the finding's own changes are stored.
        try:
            ev.verify, ev.verify_note = verify(verifier, evidence_path(ev.sha256), ev.sha256)
            ev.save(update_fields=['verify', 'verify_note'])
        except VerifierError as exc:
            reverify_err = exc
    if not need_detail and not need_evidence:
        if reverify_err is not None:
            raise reverify_err
        return False, False, 0

    detail = retests = None
    if need_detail:
        detail = client.get_finding(fid)
        retests = client.list_retests(fid)
    pkg = verify_err = None
    if need_evidence:
        pkg, verify_err = fetch_evidence(client, row, now(), verifier)
    stamp, changed = now(), False
    with transaction.atomic():
        f, _ = Finding.objects.select_for_update().get_or_create(run=run, finding_id=fid)
        f.row_hash = row_hash
        if need_detail:
            changed = add_revision(f, detail, stamp)
            f.fingerprint = fingerprint(detail)
            f.retests = retests
        if pkg is not None and f.evidence.filter(evidence_version=pkg.evidence_version).exists():
            pkg = None  # a sync running alongside stored this version first
        if pkg is not None:
            EvidencePackage.objects.create(
                finding=f, sha256=pkg.sha256, size=pkg.size, evidence_version=pkg.evidence_version,
                fetched_at=pkg.fetched_at, verify=pkg.verify, verify_note=pkg.verify_note)
            changed = True
        f.save()
    if (err := verify_err or reverify_err) is not None:
        raise err
    return changed, created, 1 if pkg is not None else 0


def add_revision(f, detail, at):
    """Record detail as a new revision of a saved finding when it differs from the newest one."""
    data = normalise_finding(detail)
    h = hash_finding(data)
    last = f.revisions.order_by('-rev').first() if f.pk else None
    if last and last.hash == h:
        return False
    FindingRevision.objects.create(finding=f, rev=(last.rev + 1) if last else 1, captured_at=at, hash=h, data=data)
    f.data, f.last_changed = data, at
    return True


def fingerprint(f):
    """Identifies 'the same issue' across runs: the normalised vulnerability class plus the assets it sits on, or
    its name when ARTEX anchored it to no asset. Wording of the agent's prose does not affect it."""
    anchors = sorted(f'{_norm(a.get("type"))}:{_norm(a.get("label"))}' for a in f.get('assets') or [])
    if not anchors:
        anchors = ['name:' + _norm(f.get('name'))]
    return hashlib.sha256('\x00'.join([_norm(f.get('vulnclass')), *anchors]).encode()).hexdigest()


def _norm(s):
    return ' '.join(str(s or '').lower().split())


def count_pending(pending, task_id):
    return sum(1 for p in pending if p.get('task_id') is not None and str(p['task_id']) == task_id
               and p.get('status') == 'pending')


def merge_questions(questions, acts, run=None):
    """Record new ask_operator questions (appended to questions, unsaved) and close those the intent has moved
    past: a reply (a later 'user' turn), a newer question, or worker output after the pause marker, which means
    the intent was resumed without an answer. Output between the question and the marker is the worker finishing
    its step and does not count. Returns how many questions were added."""
    known = {q.seq for q in questions}
    added = 0
    for a in acts:
        seq, intent, kind = a.get('seq') or 0, str(a.get('intent_id') or ''), a.get('kind')
        for q in questions:
            if q.intent_id != intent or seq <= q.seq or q.resumed:
                continue
            if kind == 'user':
                q.resumed = True
            elif (a.get('summary') or '').startswith(PAUSE_MARKER):
                q.paused = True
            elif q.paused and kind in WORKER_OUTPUT:
                q.resumed = True
        if is_operator_question(a) and seq not in known:
            questions.append(Question(run=run, seq=seq, intent_id=intent, ts=a.get('ts') or '',
                                      text=a.get('summary') or ''))
            known.add(seq)
            added += 1
    return added


def open_questions(questions):
    return sum(1 for q in questions if not q.answered and not q.resumed)


def live_view(task, open_count, pending, now):
    """The board's view of a task (artex-research doc 20, section 4)."""
    planning = task.get('planning') or {}
    last = int(task.get('last_activity_unix') or 0)
    issues = guard_issues(task)
    view = {
        'status': task.get('status') or '', 'paused': bool(task.get('paused')), 'queued': bool(task.get('queued')),
        'pending_approvals': pending, 'open_questions': open_count, 'last_activity': last,
        'guards_ok': not issues, 'guard_issues': issues,
        'planning': planning.get('state') or '', 'planning_reason': planning.get('reason') or '',
        'synced_at': now.astimezone(UTC).isoformat().replace('+00:00', 'Z'),
        'llm_active': str(task.get('active_llm_profile_id') or ''),
        'llm_failover': line(str(task.get('llm_failover_state') or ''), 32),
        'llm_failover_reason': line(str(task.get('llm_failover_reason') or ''), 300),
    }
    quiet = last > 0 and now - datetime.fromtimestamp(last, UTC) > STALE_AFTER
    if is_terminal(task):
        state = 'finished'
    elif view['paused']:
        state = 'paused'
    elif view['queued'] or view['status'] == 'queued':
        state = 'queued'
    elif open_count > 0:
        state = 'awaiting_operator'
    elif pending > 0:
        state = 'awaiting_approval'
    elif view['planning'] in ('stalled', 'needs_attention') or quiet:
        state = 'stalled'
    else:
        state = 'running'
    view['state'] = state
    return view


def coverage_summary(cov):
    from console.services.task import summary
    return summary(cov)


def tokens_used(live):
    """Input and output tokens of every model the run used, as the last sync saw them."""
    return sum(u.get('input_tokens', 0) + u.get('output_tokens', 0) for u in (live or {}).get('llm_usage') or []
               if isinstance(u, dict))


def usage_rows(rows):
    """Token use by model, as the board keeps it."""
    def count(v):
        return v if isinstance(v, int) and not isinstance(v, bool) and v > 0 else 0
    return [{'model': line(str(r.get('model') or ''), 120), **{k: count(r.get(k)) for k in USAGE_COUNTS}}
            for r in rows if isinstance(r, dict)] if isinstance(rows, list) else []


def end_reason(task, goals):
    """The board's judgement of why a task ended; ARTEX does not expose one."""
    if task.get('status') in ('timeout', 'failed'):
        return task['status']
    waived = any(g.get('state') == 'abandoned' and g.get('waived_by_operator') for g in goals)
    met = bool(goals) and all(g.get('state') == 'met' for g in goals)
    if waived:
        return 'stopped'
    return 'goals_met' if met else 'done'
