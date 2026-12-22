# SPDX-FileCopyrightText: 2026 Leelsey
# SPDX-License-Identifier: MIT

from django.core.management.base import BaseCommand

from core.text import line
from runs.services import import_task, sync_runs

from ._common import FAILURES, actor, fail


class Command(BaseCommand):
    help = 'Record an ARTEX task that already ran as a run, then read it (nothing is written to ARTEX).'

    def add_arguments(self, parser):
        parser.add_argument('task_id')
        parser.add_argument('--engagement', required=True)
        parser.add_argument('--base-url', required=True)
        parser.add_argument('--profile', required=True, help='a name for the run\'s check profile (only a label); one that does not exist yet is created')
        parser.add_argument('--actor')

    def handle(self, *args, **o):
        try:
            run = import_task(actor(o), o['task_id'], profile=o['profile'], engagement=o['engagement'],
                              base_url=o['base_url'])
            out = sync_runs([run.key])
        except FAILURES as exc:
            fail(exc)
        for r, res, errors in out:
            self.stdout.write(f'{r.key} {r.state}: ' + (f'{res.new_findings} findings' if res else 'no result'))
            for e in errors:
                self.stderr.write(line(e, 512))
