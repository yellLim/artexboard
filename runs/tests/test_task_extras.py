# SPDX-FileCopyrightText: 2026 Leelsey
# SPDX-License-Identifier: MIT

import io
import json

from django.contrib.auth.models import User
from django.urls import reverse

from runs.models import CheckProfile, Run
from runs.services import sync
from scheduler.daemon import Daemon

from .base import ACTOR, FakeArtexTestCase

SECRET = 'Tr0ub4dor&3-secret'
COVERAGE = {'enabled': True, 'tested': 3, 'denominator': 4, 'pct': 75.0, 'by_type': [],
            'gaps': [{'kind': 'cell', 'surface': 'GET /admin', 'risk_area': 'authz'}],
            'completeness': {'complete': False, 'state': 'partial', 'caveat': ''}}


class TaskExtraTests(FakeArtexTestCase):
    def setUp(self):
        super().setUp()
        self.client.force_login(User.objects.create_superuser('ops', password='x' * 16))
        self.run = self.active_run()

    def test_a_password_goes_to_artex_only(self):
        seen = []
        self.fake.overrides['POST /api/tasks/42/credentials'] = lambda r: (seen.append(r.json()), (201, {'id': 1}))[1]
        self.fake.overrides['GET /api/tasks/42/credentials'] = lambda r: (200, [
            {'id': 1, 'domain': 'app.example.test', 'username': 'alice', 'password': '__masked__', 'source': 'user'}])
        r = self.client.post(reverse('runs:credentials', args=[self.run.pk]),
                             {'domain': 'app.example.test', 'username': 'alice', 'password': SECRET, 'note': ''})
        self.assertRedirects(r, reverse('runs:credentials', args=[self.run.pk]))
        self.assertEqual(seen[0]['password'], SECRET)
        self.assertNotIn(SECRET, self.audit_text())
        self.assertIn('task.credential.save', self.audit_text())
        page = self.client.get(reverse('runs:credentials', args=[self.run.pk])).content.decode()
        self.assertIn('stored in ARTEX', page)
        self.assertNotIn('__masked__', page)

    def test_the_mask_cannot_be_sent_back(self):
        self.client.post(reverse('runs:credentials', args=[self.run.pk]),
                         {'domain': 'a.example.test', 'username': 'u', 'password': '__masked__'})
        self.assertEqual(self.posts('/api/tasks/42/credentials'), 0)

    def test_sync_keeps_coverage_and_an_incomplete_one_blocks_a_final_report(self):
        self.fake.overrides['GET /api/tasks/42/coverage'] = lambda r: (200, COVERAGE)
        sync(self.run.key, client=self.fake.client())
        self.run.refresh_from_db()
        self.run.request = {**(self.run.request or {}), 'turbo': False, 'target_gate': True}  # started by the board
        self.assertEqual(self.run.live['coverage']['gaps'], 1)
        from reports.snapshot import gate
        self.assertTrue(any('coverage is not complete' in g for g in gate(self.run, [], [])))

    def test_waive_sends_the_cells_and_the_reason(self):
        seen = []
        self.fake.overrides['POST /api/tasks/42/coverage/waive'] = lambda r: (seen.append(r.json()),
                                                                             (200, {'waived': 1}))[1]
        cell = json.dumps({'surface': 'GET /admin', 'risk_area': 'authz'})
        self.client.post(reverse('runs:coverage_waive', args=[self.run.pk]), {'cell': [cell], 'reason': 'out of RoE'})
        self.assertEqual(seen, [{'cells': [{'surface': 'GET /admin', 'risk_area': 'authz'}], 'reason': 'out of RoE'}])
        self.client.post(reverse('runs:coverage_waive', args=[self.run.pk]), {'cell': [cell], 'reason': ''})
        self.assertEqual(len(seen), 1)

    def test_daemon_pauses_at_the_token_budget_and_it_can_be_raised(self):
        CheckProfile.objects.filter(pk=self.profile.pk).update(token_budget=1000)
        self.fake.overrides['GET /api/llm/records/by-model'] = lambda r: (200, {'models': [
            {'model': 'm', 'calls': 3, 'input_tokens': 900, 'output_tokens': 200}]})
        Daemon(actor=ACTOR, tick=1, sync_every=3600, grace=900, out=io.StringIO()).once()
        self.run.refresh_from_db()
        self.assertTrue(self.fake.task['paused'])
        self.assertIsNotNone(self.run.budget_paused_at)
        from runs.overview import queue
        self.assertIn('Token budget used', [i['kind'] for i in queue(Run.objects.all(), [])])
        self.client.post(reverse('runs:budget', args=[self.run.pk]), {'tokens': '5000'})
        self.run.refresh_from_db()
        self.assertEqual((self.run.extra_tokens, self.run.budget_paused_at), (5000, None))
        self.assertIn('run.budget.add', self.audit_text())
