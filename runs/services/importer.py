# SPDX-FileCopyrightText: 2026 Leelsey
# SPDX-License-Identifier: MIT

"""Record a task that already ran in ARTEX as a run, so the board can read it and publish its report. Nothing is
written to ARTEX: the task is only read, so none of the guardrails a task started by the board gets apply to it
(the next sync shows when turbo was on or the target gate off). The run remembers which ARTEX it came from; one from
an ARTEX other than the connected one stays read-only (see session.other_artex)."""

import urllib.parse

from artex.client import valid_id
from audit.log import Log
from engagements import policy
from engagements.models import Engagement

from ..models import Run
from ..profiles import valid_engagement
from .errors import InvalidInput
from .runner import new_run_key, resolve_profile
from .session import connect


def import_task(actor, task_id, *, profile, engagement, base_url, client=None):
    """Create a run for ARTEX task task_id under an engagement, recorded in the audit log. The profile only labels
    the run. client reads the task (default: the connected ARTEX); the caller syncs the run afterwards with the same
    client. Raises InvalidInput."""
    task_id = str(task_id or '').strip()
    if not valid_id(task_id):
        raise InvalidInput('the task id must be a number')
    if not valid_engagement(engagement):
        raise InvalidInput("an imported run needs an engagement id (letters, digits, '.', '_' or '-')")
    e = Engagement.objects.filter(slug=engagement).first()
    if e is None:
        raise InvalidInput(f'no engagement {engagement!r}: add it under Engagements first')
    parts = urllib.parse.urlsplit(base_url or '')
    host = parts.hostname or ''
    if parts.scheme not in ('http', 'https') or not host:
        raise InvalidInput('the target must be an http or https address')
    if not policy.allows_host(e, host):
        raise InvalidInput(f'{host} is outside the scope of engagement {e.slug}')
    if Run.objects.filter(task_id=task_id).exists():
        raise InvalidInput(f'ARTEX task {task_id} is already a run')
    profile = resolve_profile(profile)
    client = connect(client)
    task = client.get_task(task_id)
    name = str(task.get('name') or '')

    def create():
        return Run.objects.create(
            key=new_run_key(), profile=profile, base_url=base_url, hosts=[host], engagement=engagement,
            request={'name': name, 'imported': True, 'imported_from': client.origin}, started_by=actor, state=Run.State.ACTIVE, task_id=task_id)

    return Log(actor).do('run.import', task_id, {'engagement': engagement, 'base_url': base_url, 'artex': client.origin,
                                                 'profile': profile.slug, 'task_name': name}, create)
