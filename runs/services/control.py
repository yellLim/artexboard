# SPDX-FileCopyrightText: 2026 Leelsey
# SPDX-License-Identifier: MIT

"""Task control: pause, resume, extend, stop and approval decisions. Each passes the version gate and is recorded in
the audit log before it reaches ARTEX."""

import hashlib
import json
from dataclasses import dataclass

from django.db.models import F

from artex.client import MAX_EXTEND_SECONDS, APIError, ArtexError, InvalidID, is_terminal, valid_id, \
    valid_waiver_reason
from audit.log import AuditError
from core.text import line
from engagements.enforce import blocked, resumable

from ..models import Run
from .errors import InvalidInput, ServiceError
from .limit import note_control
from .session import connect, ensure_task_here, writer

# ARTEX's 409 for a task whose limit was removed (timeout_seconds=0).
NO_ARTEX_LIMIT = 'no timeout configured'


def _task_id(task_id):
    task_id = str(task_id)
    if not valid_id(task_id):
        raise InvalidID()
    ensure_task_here(task_id)
    return task_id


def pause(actor, task_id, *, client=None):
    return _control(actor, task_id, 'pause', client)


def resume(actor, task_id, *, client=None):
    return _control(actor, task_id, 'resume', client)


def _control(actor, task_id, action, client):
    task_id = _task_id(task_id)
    if action == 'resume' and (why := resumable(task_id)):
        raise ServiceError(f'task {task_id} stays paused: {why}')
    w = writer(actor, client)

    def act():
        reply = w.client.control(task_id, action)
        note_control(task_id, action)
        return reply
    return w.log.do(f'task.{action}', task_id, None, act)


def extend(actor, task_id, seconds, *, client=None):
    """Add 1-3600 seconds to a bounded task's time limit. Returns ARTEX's reply."""
    task_id = _task_id(task_id)
    if isinstance(seconds, str) and seconds.strip().isdigit():
        seconds = int(seconds)
    if isinstance(seconds, bool) or not isinstance(seconds, int) or not 1 <= seconds <= MAX_EXTEND_SECONDS:
        raise InvalidInput(f'seconds must be 1-{MAX_EXTEND_SECONDS}')
    w = writer(actor, client)
    runs = Run.objects.filter(task_id=task_id, state=Run.State.ACTIVE)

    def board(reply):
        # The board's own limit moves too, and a pause for the old limit no longer applies.
        runs.update(extra_seconds=F('extra_seconds') + seconds, limit_paused_at=None)
        return reply

    try:
        return w.log.do('task.extend', task_id, {'seconds': seconds},
                        lambda: board(w.client.extend(task_id, seconds)))
    except APIError as exc:
        if exc.status != 409:
            raise
        if NO_ARTEX_LIMIT not in exc.message or not runs.exists():
            raise ServiceError(f'task {task_id} cannot be extended ({exc.message})') from exc
    # ARTEX keeps no limit for the task (someone removed it), so the board's is the only one left to extend.
    w.log.do('task.extend.board', task_id, {'seconds': seconds, 'reason': 'ARTEX has no time limit for the task'},
             lambda: board(None))
    return {'added_seconds': seconds, 'board_only': True}


def stop(actor, task_id, reason, *, resume=False, client=None):
    """Waive every open goal so the planner settles the task as done; ARTEX has no stop action. Returns how many
    goals were waived. Each waiver revives the task in ARTEX, so a finished task is refused, and a paused one only
    with resume=True, because it runs until the planner settles it."""
    task_id = _task_id(task_id)
    try:
        reason = valid_waiver_reason(reason)
    except ArtexError as exc:
        raise InvalidInput(str(exc)) from None
    w = writer(actor, client)
    task = w.client.get_task(task_id)
    if is_terminal(task):
        raise ServiceError(f'task {task_id} has already ended ({line(task.get("status"), 40)}); waiving its goals '
                           'would start it again')
    if task.get('paused') and not resume:
        raise ServiceError(f'task {task_id} is paused; waiving its goals resumes it until the planner settles it. '
                           'Confirm with resume to go ahead')
    if task.get('paused') and (why := resumable(task_id)):
        raise ServiceError(f'task {task_id} stays paused: {why}')
    waived = 0
    for g in w.client.list_goals(task_id):
        if g.get('state') != 'open':
            continue
        gid = str(g.get('id'))
        try:
            w.log.do('task.goal.waive', task_id, {'goal_id': gid, 'reason': reason},
                     lambda: w.client.waive_goal(task_id, gid, reason))
        except (ArtexError, AuditError, OSError) as exc:
            raise ServiceError(f'waived {waived} goal(s) before failing: {exc}') from exc
        waived += 1
    return waived


def list_approvals(task_id='', *, client=None):
    """Pending approvals, optionally of one task. Every field is target-influenced."""
    pending = connect(client).list_pending()
    return [p for p in pending if not task_id or str(p.get('task_id') or '') == str(task_id)]


def tool_input_sha256(approval):
    """The hash the audit log pins a decision to: SHA-256 of the canonical JSON of the tool input."""
    data = json.dumps(approval.get('tool_input'), sort_keys=True, separators=(',', ':'), ensure_ascii=False)
    return hashlib.sha256(data.encode(errors='surrogatepass')).hexdigest()


@dataclass
class Decision:
    approval_id: int
    decision: str
    task_id: str
    tool: str
    input_sha256: str


def decide(actor, approval_id, decision, *, expected_sha256='', client=None):
    """Relay one decision. ARTEX is asked first whether the approval is still pending; the audit entry pins what was
    approved: the tool, the task and a hash of the exact input."""
    if decision not in ('allow', 'deny'):
        raise InvalidInput('decision must be allow or deny')
    if not valid_id(str(approval_id)):
        raise InvalidID()
    aid = int(approval_id)
    w = writer(actor, client)
    p = next((x for x in w.client.list_pending() if x.get('id') == aid), None)
    if p is None:
        raise ServiceError(f'approval {aid} is not pending; it was decided, expired or never existed')
    if expected_sha256 and tool_input_sha256(p) != expected_sha256:
        raise ServiceError(f'the input of approval {aid} changed since it was shown; review it again')
    task = str(p.get('task_id') or '')
    if decision == 'allow' and task and (why := blocked(task)):
        raise ServiceError(f'approval {aid} cannot be allowed: {why}')
    d = Decision(aid, decision, task, p.get('tool_name') or '', tool_input_sha256(p))
    detail = {'decision': decision, 'task_id': task, 'agent': p.get('agent_name') or '', 'tool': d.tool,
              'input_sha256': d.input_sha256, 'risk': (p.get('risk') or {}).get('level') or ''}
    try:
        w.log.do('approval.decide', str(aid), detail, lambda: w.client.decide(aid, decision == 'allow'))
    except APIError as exc:
        if exc.status == 409:
            raise ServiceError(f'approval {aid} was already decided elsewhere (turbo, a rule, Telegram, timeout or a '
                               f'cancelled task): {exc.message}') from exc
        raise
    return d
