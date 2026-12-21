# SPDX-FileCopyrightText: 2026 Leelsey
# SPDX-License-Identifier: MIT

"""What every networked operation needs: an ARTEX client and, for writes, the version gate and the audit log."""

from dataclasses import dataclass

from artex.client import Client, check_version, valid_id
from artex.connection import BOARD, current
from audit.log import Log

from ..models import RUN_KEY, Run
from .errors import ServiceError


@dataclass
class Writer:
    client: Client
    log: Log
    version: str  # the server version that passed the gate


def connect(client=None):
    return client or Client.from_settings()


def writer(actor, client=None):
    """Connect, pass the version gate and open the audit log, in that order: the audit log is not touched for a
    server whose version is not allowed."""
    client = connect(client)
    conf = current()
    allowed = list(conf.allowed)
    if not allowed:
        raise ServiceError('no ARTEX version is allowed yet: allow it under ARTEX connection in the admin'
                           if conf.source == BOARD else 'ARTEXBOARD_ALLOWED_VERSIONS is empty; run manage.py doctor '
                           'to see the server version, then allow it')
    health = client.health()
    check_version(health, allowed)
    return Writer(client, Log(actor), health['version'])


def other_artex(run, origin=None):
    """The origin of the ARTEX a run was imported from when that is not the one the board is connected to (or the
    one named by origin), else ''. Such a run is read-only here: its task id means something else on this ARTEX."""
    saved = str((run.request or {}).get('imported_from') or '').rstrip('/').lower()
    if not saved:
        return ''
    here = str(origin or current().url or '').rstrip('/').lower()
    return saved if saved != here else ''


def ensure_here(run, origin=None):
    if other := other_artex(run, origin):
        raise ServiceError(f'run {run.key} was imported from {other}, which is not the ARTEX this board is connected '
                           'to: it can only be read and published, not synced, controlled or tested from here')


def ensure_task_here(task_id):
    for run in Run.objects.filter(task_id=str(task_id)):
        ensure_here(run)


def find_run(ref, lock=False):
    """A run by key or by ARTEX task id. lock takes a row lock; call it inside a transaction."""
    ref = str(ref or '')
    qs = Run.objects.select_for_update() if lock else Run.objects.all()
    if RUN_KEY.match(ref) and not valid_id(ref):
        try:
            return qs.get(key=ref)
        except Run.DoesNotExist:
            raise ServiceError(f'no run with key or task id {ref!r}') from None
    hit = qs.filter(key=ref).first()
    if hit:
        return hit
    hits = list(qs.filter(task_id=ref)) if ref else []
    if not hits:
        raise ServiceError(f'no run with key or task id {ref!r}')
    if len(hits) > 1:
        raise ServiceError(f'task {ref} belongs to {len(hits)} runs; name the run key')
    return hits[0]
