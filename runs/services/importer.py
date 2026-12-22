# SPDX-FileCopyrightText: 2026 Leelsey
# SPDX-License-Identifier: MIT

"""Record a task that already ran in ARTEX as a run, so the board can read it and publish its report. Nothing is
written to ARTEX: the task is only read, so none of the guardrails a task started by the board gets apply to it
(the next sync shows when turbo was on or the target gate off). The run remembers which ARTEX it came from; one from
an ARTEX other than the connected one stays read-only (see session.other_artex)."""

import hashlib
import re
import urllib.parse

from django.db import transaction

from artex.client import is_terminal, valid_id
from audit.log import Log
from engagements import policy
from engagements.models import Engagement

from ..models import CheckProfile, Run
from ..profiles import valid_engagement
from .errors import InvalidInput
from .runner import new_run_key
from .session import connect


def _profile_slug(label):
    """The slug a profile name is kept under: its letters and digits as they are, and for a name with none of those (a
    Korean one, say) a short code of the name, so the same name always finds the same profile."""
    label = str(label or '').strip()
    if not label:
        raise InvalidInput('give a name for the profile')
    slug = re.sub(r'[^a-z0-9]+', '-', label.lower()).strip('-')[:63]
    return slug or 'import-' + hashlib.sha256(label.encode()).hexdigest()[:8]


def engagement_exists(slug):
    return Engagement.objects.filter(slug=slug).exists()


def import_task(actor, task_id, *, profile, engagement, base_url, client=None):
    """Create a run for ARTEX task task_id, recorded in the audit log. Only a task that has ended can be imported, so
    its coverage and results are final. The engagement and the profile are named, not picked: one that does not exist
    yet is created (an engagement with the target as its scope). The profile only labels the run. client reads the
    task (default: the connected ARTEX); the caller syncs the run afterwards with the same client. Raises
    InvalidInput."""
    task_id = str(task_id or '').strip()
    if not valid_id(task_id):
        raise InvalidInput('the task id must be a number')
    if not valid_engagement(engagement):
        raise InvalidInput("an imported run needs an engagement id (letters, digits, '.', '_' or '-')")
    label = str(profile).strip()
    slug = _profile_slug(profile)
    parts = urllib.parse.urlsplit(base_url or '')
    host = parts.hostname or ''
    if parts.scheme not in ('http', 'https') or not host:
        raise InvalidInput('the target must be an http or https address')
    e = Engagement.objects.filter(slug=engagement).first()
    if e is not None and not policy.allows_host(e, host):
        raise InvalidInput(f'{host} is outside the scope of engagement {e.slug}')
    if Run.objects.filter(task_id=task_id).exists():
        raise InvalidInput(f'ARTEX task {task_id} is already a run')
    client = connect(client)
    task = client.get_task(task_id)
    if not is_terminal(task):
        raise InvalidInput(f'ARTEX task {task_id} has not ended (status {str(task.get("status"))[:40]!r}); import '
                           'only a task whose work is complete')
    name = str(task.get('name') or '')
    new_engagement = e is None
    new_profile = not CheckProfile.objects.filter(slug=slug).exists()

    def create():
        # One step: a run that cannot be made leaves no engagement or profile behind.
        with transaction.atomic():
            if new_engagement:
                Engagement.objects.create(slug=engagement, name=engagement, client=engagement,
                                          scope=[{'kind': 'host', 'value': host, 'note': 'imported task'}],
                                          updated_by=actor)
            p = CheckProfile.objects.filter(slug=slug).order_by('-version').first() or CheckProfile.objects.create(
                slug=slug, timeout_seconds=1, notes=f'Created by importing an ARTEX task; only a label ({label[:100]}).',
                goal_template='Imported from ARTEX: the board did not start this task and does not control it.')
            return Run.objects.create(
                key=new_run_key(), profile=p, base_url=base_url, hosts=[host], engagement=engagement,
                request={'name': name, 'imported': True, 'imported_from': client.origin}, started_by=actor,
                state=Run.State.ACTIVE, task_id=task_id)

    return Log(actor).do('run.import', task_id, {
        'engagement': engagement, 'base_url': base_url, 'artex': client.origin, 'profile': slug, 'task_name': name,
        'new_engagement': new_engagement, 'new_profile': new_profile}, create)
