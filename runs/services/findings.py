# SPDX-FileCopyrightText: 2026 Leelsey
# SPDX-License-Identifier: MIT

"""Asking ARTEX about a finding again: a retest, a deeper look, or a change to how ARTEX itself records it. Each
passes the version gate and is audited. The board's copy follows at the run's next sync."""

from artex.client import valid_id
from core.text import has_control

from ..models import Finding
from .errors import InvalidInput
from .session import ensure_here, writer

STATUSES = ('pending', 'in_progress', 'confirmed', 'resolved', 'fixed', 'false_positive', 'ignored', 'duplicate',
            'risk_accepted')
REPORT_STATES = ('none', 'submitted', 'accepted', 'rejected', 'duplicate')
SEVERITIES = ('critical', 'high', 'medium', 'low')
MAX_TEXT = 4000
MAX_BULK = 500


def _text(value, what, required=False):
    value = (value or '').strip()
    if required and not value:
        raise InvalidInput(f'{what} is required')
    if len(value) > MAX_TEXT or has_control(value, allow='\n\t'):
        raise InvalidInput(f'{what} must be at most {MAX_TEXT} characters, without control characters')
    return value


def _target(f):
    if not valid_id(f.finding_id):
        raise InvalidInput(f'finding {f.finding_id!r} has no valid ARTEX id')
    return {'run_key': f.run.key, 'engagement': f.run.engagement}


def _testable(f):
    """Refuses sending the finding's target new traffic when its engagement no longer allows testing."""
    from engagements.enforce import resumable
    if f.run.task_id and (why := resumable(f.run.task_id)):
        raise InvalidInput(f'the target cannot be tested now: {why}')


def retest(actor, f: Finding, notes='', *, client=None):
    """Start ARTEX's retester on the finding. Returns {retest, created}; created is False when one was running."""
    ensure_here(f.run)
    notes = _text(notes, 'notes')
    detail = _target(f)
    _testable(f)
    w = writer(actor, client)
    return w.log.do('finding.retest', f.finding_id, {**detail, 'notes': notes},
                    lambda: w.client.call('POST', ['exploration', 'findings', f.finding_id, 'retests'],
                                          body={'notes': notes}),
                    outcome=lambda r: {'retest': (r.get('retest') or {}).get('id'), 'created': r.get('created')})


def deepen(actor, f: Finding, description, *, client=None):
    """A high-priority intent, written by a person, to dig further into the finding. It resumes or queues the task
    the finding came from, so its engagement must still allow testing."""
    ensure_here(f.run)
    description = _text(description, 'a description', required=True)
    detail = _target(f)
    _testable(f)
    w = writer(actor, client)
    return w.log.do('finding.deepen', f.finding_id, {**detail, 'description': description},
                    lambda: w.client.call('POST', ['exploration', 'findings', f.finding_id, 'deepen'],
                                          body={'description': description}),
                    outcome=lambda r: {'task_id': r.get('task_id'), 'intent_id': r.get('intent_id')})


def change(actor, f: Finding, **fields):
    """Change status, report_state, severity, name or vulnclass in ARTEX; unset fields stay."""
    body = {k: v for k, v in fields.items() if v}
    allowed = {'status': STATUSES, 'report_state': REPORT_STATES, 'severity': SEVERITIES}
    for k, v in body.items():
        if k in allowed and v not in allowed[k]:
            raise InvalidInput(f'{k} must be one of {", ".join(allowed[k])}')
        if k in ('name', 'vulnclass'):
            body[k] = _text(v, k)
        elif k not in allowed:
            raise InvalidInput(f'{k} cannot be changed')
    if not body:
        raise InvalidInput('nothing to change')
    w = writer(actor)
    return w.log.do('finding.change', f.finding_id, {**_target(f), **body},
                    lambda: w.client.call('PATCH', ['exploration', 'findings', f.finding_id], body=body))


def bulk_status(actor, findings, status):
    if status not in STATUSES:
        raise InvalidInput(f'status must be one of {", ".join(STATUSES)}')
    ids = sorted({int(f.finding_id) for f in findings if valid_id(f.finding_id)})
    if not ids or len(ids) > MAX_BULK:
        raise InvalidInput(f'choose 1-{MAX_BULK} findings')
    w = writer(actor)
    return w.log.do('finding.bulk_status', ','.join(map(str, ids)), {'status': status, 'count': len(ids)},
                    lambda: w.client.call('POST', ['exploration', 'findings', 'bulk-status'],
                                          body={'ids': ids, 'status': status}))


def lineage(f: Finding, client=None):
    from .session import connect
    _target(f)
    return connect(client).call('GET', ['exploration', 'findings', f.finding_id, 'lineage'])
