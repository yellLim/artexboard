# SPDX-FileCopyrightText: 2026 Leelsey
# SPDX-License-Identifier: MIT

"""Answers to ask_operator questions. ARTEX takes a message for whatever the paused intent asked last and does not
de-duplicate request_id, so the run is leased and ARTEX is asked first whether this question is still the one
waiting. The audit log keeps the message hash, not its text, and neither does the database."""

import hashlib

from django.utils import timezone

from artex.client import ACTIVITY_PAGE, APIError, ArtexError, InvalidID, valid_id, valid_operator_message
from audit.log import OutcomeNotLogged
from core.text import line

from .errors import InvalidInput, ServiceError
from .lease import leased
from .session import ensure_here, writer


def open_question(run, intent_id):
    """The newest unanswered question of an intent, or None."""
    return run.questions.filter(intent_id=intent_id, answered=False, resumed=False).order_by('-seq').first()


def still_waiting(client, task_id, q):
    """Confirm in ARTEX that the intent is paused and has had no reply or newer question since q."""
    state, found = client.intent_state(task_id, q.intent_id)
    if not found:
        raise ServiceError(f'ARTEX has no intent {q.intent_id} on task {task_id}')
    if state != 'paused':
        raise ServiceError(f'intent {q.intent_id} is {line(state, 40)}, not waiting for an answer')
    acts = client.intent_activity(task_id, q.intent_id, q.seq)
    if any(a.get('kind') == 'user' for a in acts):
        raise ServiceError(f'intent {q.intent_id} was answered or asked again after this question')
    if len(acts) >= ACTIVITY_PAGE:
        raise ServiceError(f'intent {q.intent_id} has moved on since this question')


def answer(actor, run_ref, intent_id, message, *, seq=None, client=None):
    """Deliver a reply to the open question of an intent. Given seq, only to that question, the one the operator
    saw. Returns the answered Question."""
    intent_id = str(intent_id)
    if not valid_id(intent_id):
        raise InvalidID()
    try:
        message = valid_operator_message(message)
    except ArtexError as exc:
        raise InvalidInput(str(exc)) from None
    w = writer(actor, client)
    log_err = None
    with leased(run_ref) as (run, lease):
        ensure_here(run)
        q = open_question(run, intent_id)
        if q is None:
            raise ServiceError(f'run {run.key} has no open question for intent {intent_id}; sync run {run.key} first')
        if seq is not None and q.seq != seq:
            raise ServiceError(f'intent {intent_id} has asked a newer question since the one shown; read it first')
        try:
            still_waiting(w.client, run.task_id, q)
        except ServiceError as exc:
            raise ServiceError(f'{exc}; sync run {run.key}') from None
        lease.renew()
        request_id = f'board-{run.key}-{q.seq}'
        detail = {
            'run_key': run.key, 'intent_id': q.intent_id, 'question_seq': q.seq,
            'message_sha256': hashlib.sha256(message.encode()).hexdigest(), 'message_runes': len(message),
            'request_id': request_id,
        }
        try:
            w.log.do('operator.answer', run.task_id, detail,
                     lambda: w.client.answer_operator(run.task_id, q.intent_id, message, request_id))
        except APIError as exc:
            if exc.status == 409:
                raise ServiceError(
                    f'ARTEX refused the answer: {line(exc.message, 300)} (the worker may have been answered or '
                    'resumed elsewhere, or the task is paused, queued or finished)') from exc
            raise
        except OutcomeNotLogged as exc:
            log_err = exc  # delivered: record it as answered all the same
        q.answered, q.answered_by, q.answered_at, q.request_id = True, actor, timezone.now(), request_id
        q.save(update_fields=['answered', 'answered_by', 'answered_at', 'request_id'])
    if log_err is not None:
        raise ServiceError(f'answer delivered, but recording it failed: {log_err}') from log_err
    return q
