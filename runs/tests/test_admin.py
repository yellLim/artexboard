# SPDX-FileCopyrightText: 2026 Leelsey
# SPDX-License-Identifier: MIT

import json
from unittest import mock

from django.contrib.auth.models import Permission, User
from django.core.files.uploadedfile import SimpleUploadedFile
from django.urls import reverse

from artex.fake import activity_dict, pending_dict
from runs.models import Finding, Question, Run
from runs.services import ServiceError, sync, tool_input_sha256
from scheduler import metrics

from .base import ACTOR, FakeArtexTestCase


class AdminTests(FakeArtexTestCase):
    def setUp(self):
        super().setUp()
        self.admin = User.objects.create_superuser('ops', password='x' * 16)
        self.client.force_login(self.admin)

    def viewer(self):
        u = User.objects.create_user('viewer', password='x' * 16, is_staff=True)
        u.user_permissions.add(*Permission.objects.filter(codename__in=('view_run', 'view_finding')))
        self.client.force_login(u)

    def test_pages_render(self):
        run = self.start()
        for name, args in (('runs:list', []), ('runs:detail', [run.pk]), ('runs:start', []),
                           ('runs:approvals', []), ('runs:extend', [run.pk]), ('runs:stop', [run.pk]),
                           ('runs:publish', [run.pk]), ('runs:questions', []),
                           ('runs:findings', []), ('runs:profiles', []),
                           ('scheduler:list', []), ('reports:list', [])):
            self.assertEqual(self.client.get(reverse(name, args=args)).status_code, 200, name)

    def test_publish_form_needs_inputs_for_a_final_report(self):
        run = self.start()
        url = reverse('runs:publish', args=[run.pk])
        r = self.client.post(url, {'baseline': '', 'docx': 'on'})
        self.assertEqual(r.status_code, 200)
        for field in ('site_name', 'client_name', 'client_logo', 'performer_logo', 'opinion', 'checklist'):
            self.assertIn(field, r.context['form'].errors)
        self.assertEqual(r.context['form'].errors.keys() & {'baseline', 'draft'}, set())
        bad = SimpleUploadedFile('logo.png', b'not an image')
        r = self.client.post(url, {'draft': 'on', 'docx': 'on', 'client_logo': bad})
        self.assertEqual(r.status_code, 200)
        self.assertTrue(r.context['form'].non_field_errors())

    def test_publish_without_docx_asks_for_no_inputs_and_makes_no_docx(self):
        run = self.start()
        url = reverse('runs:publish', args=[run.pk])
        r = self.client.post(url, {'draft': 'on'})
        self.assertEqual(r.status_code, 302)
        report = run.reports.get()
        self.assertEqual(sorted(report.files), ['report.html', 'report.json', 'report.md'])
        r = self.client.post(url, {'draft': 'on', 'docx': 'on'})
        self.assertEqual(r.status_code, 302)
        self.assertEqual(run.reports.count(), 2)
        self.assertIn('report.docx', run.reports.exclude(pk=report.pk).get().files)

    def test_publish_page_lists_what_stops_a_final_report_up_front(self):
        run = self.start()
        run.request = {**(run.request or {}), 'imported': True, 'turbo': True}
        run.save(update_fields=['request'])
        page = self.client.get(reverse('runs:publish', args=[run.pk]))
        self.assertContains(page, 'id="gate-notice"')
        self.assertContains(page, 'must end and be fully ingested')
        self.assertContains(page, 'id="gate-failures"')  # the page's script checks them before submitting
        self.assertContains(page, 'id="publish-problems"')

    def test_import_an_existing_task(self):
        started = self.start()
        task_id = started.task_id
        started.delete()
        self.fake.set_task(status='done')
        page = self.client.get(reverse('runs:import'))
        self.assertEqual(page.status_code, 200)
        self.assertContains(page, 'class="tip"')  # the warning about plain http beside the address
        r = self.client.post(reverse('runs:import'), {
            'task_id': task_id, 'engagement': 'acme-2026', 'base_url': 'https://app.example.test',
            'profile': 'web-api'})
        run = self.only_run()
        self.assertRedirects(r, reverse('runs:detail', args=[run.pk]), fetch_redirect_response=False)
        self.assertEqual((run.task_id, run.engagement), (task_id, 'acme-2026'))
        self.assertIn('run.import', self.audit_text())
        again = self.client.post(reverse('runs:import'), {
            'task_id': task_id, 'engagement': 'acme-2026', 'base_url': 'https://app.example.test',
            'profile': 'web-api'})
        self.assertEqual(again.status_code, 200)  # already a run: refused, not a second one
        self.assertEqual(Run.objects.count(), 1)
        out = self.client.post(reverse('runs:import'), {
            'task_id': '999', 'engagement': 'acme-2026', 'base_url': 'https://elsewhere.test',
            'profile': 'web-api'})
        self.assertEqual(out.status_code, 200)  # outside the engagement scope
        self.assertEqual(Run.objects.count(), 1)

    def test_import_names_a_new_engagement_and_profile_and_refuses_a_running_task(self):
        from engagements.models import Engagement
        from runs.models import CheckProfile
        started = self.start()
        task_id = started.task_id
        started.delete()
        post = {'task_id': task_id, 'engagement': 'brand-new', 'base_url': 'https://shop.example.test',
                'profile': 'My Web API'}
        self.fake.set_task(status='running')
        self.assertEqual(self.client.post(reverse('runs:import'), post).status_code, 200)  # not ended: refused
        self.assertFalse(Engagement.objects.filter(slug='brand-new').exists())
        self.assertFalse(Run.objects.exists())
        self.fake.set_task(status='done')
        r = self.client.post(reverse('runs:import'), post)
        run = self.only_run()
        self.assertRedirects(r, reverse('runs:detail', args=[run.pk]), fetch_redirect_response=False)
        e = Engagement.objects.get(slug='brand-new')
        self.assertEqual(e.scope[0]['value'], 'shop.example.test')
        self.assertEqual(run.profile.slug, 'my-web-api')
        self.assertTrue(CheckProfile.objects.filter(slug='my-web-api').exists())
        log = self.audit_text()
        self.assertIn('run.import', log)
        self.assertIn('"new_engagement":"True"', log)

    def test_a_korean_profile_name_is_kept_under_a_stable_code(self):
        from runs.services.importer import _profile_slug
        self.assertEqual(_profile_slug('웹 점검'), _profile_slug(' 웹 점검 '))
        self.assertTrue(_profile_slug('웹 점검').startswith('import-'))
        self.assertNotEqual(_profile_slug('웹 점검'), _profile_slug('앱 점검'))
        self.assertEqual(_profile_slug('My Web API'), 'my-web-api')

    def test_import_from_another_artex_stays_read_only(self):
        started = self.start()
        task_id = started.task_id
        started.delete()
        self.fake.set_task(status='done')
        other = self.fake.url  # the fake stands in for the other ARTEX
        # Pretend the board is connected elsewhere: the import is from `other`, typed into the form.
        self.configure(None, ARTEX_URL='http://127.0.0.1:1')
        r = self.client.post(reverse('runs:import'), {
            'artex_url': other, 'artex_password': self.fake.password, 'task_id': task_id,
            'engagement': 'acme-2026', 'base_url': 'https://app.example.test', 'profile': 'web-api'})
        run = self.only_run()
        self.assertRedirects(r, reverse('runs:detail', args=[run.pk]), fetch_redirect_response=False)
        self.assertEqual(run.request['imported_from'], other.rstrip('/'))
        self.assertNotIn(self.fake.password, self.audit_text())
        page = self.client.get(reverse('runs:detail', args=[run.pk]))
        self.assertContains(page, 'another ARTEX')
        self.assertFalse(page.context['can_sync'] or page.context['can_control'])
        with self.assertRaises(ServiceError):
            sync(run.key)  # the connected ARTEX is not where this task lives
        self.assertEqual(self.client.post(reverse('runs:import'), {
            'artex_url': other, 'task_id': '1', 'engagement': 'acme-2026', 'base_url': 'https://app.example.test',
            'profile': 'web-api'}).status_code, 200)  # an address needs its password

    def test_publish_page_shows_the_finding_choices(self):
        run = self.start()
        r = self.client.get(reverse('runs:publish', args=[run.pk]))
        self.assertEqual(r.status_code, 200)
        self.assertContains(r, 'enctype="multipart/form-data"')
        self.assertContains(r, 'name="site_name"')
        self.assertContains(r, 'checklist-items')
        self.assertContains(r, 'item-dialog')
        self.assertContains(r, 'name="docx"')
        self.assertContains(r, 'js/publish.js')

    def test_start_run(self):
        key = self.client.get(reverse('runs:start')).context['form'].initial['run_key']
        data = {'profile': self.profile.pk, 'base_url': 'https://app.example.test', 'hosts': '',
                'root_domain': 'example.test', 'engagement': 'acme-2026', 'run_key': key}
        r = self.client.post(reverse('runs:start'), data)
        self.assertEqual(r.status_code, 302)
        again = self.client.post(reverse('runs:start'), data)  # sent twice: the same run, not a second task
        self.assertRedirects(again, r['Location'], fetch_redirect_response=False)
        run = self.only_run()
        self.assertEqual(run.key, key)
        created = [json.loads(l) for l in self.audit_text().splitlines() if '"task.create"' in l][-1]
        self.assertEqual((created['phase'], created['detail']), ('ok', {'run_key': key, 'task_id': run.task_id}))
        self.assertEqual(run.state, Run.State.ACTIVE)
        self.assertEqual(run.started_by, 'ops')
        self.assertIn('"actor":"ops"', self.audit_text())

    def test_start_refuses_a_key_it_did_not_issue(self):
        run = self.start()
        r = self.client.post(reverse('runs:start'), {
            'profile': self.profile.pk, 'base_url': 'https://app.example.test', 'hosts': '',
            'root_domain': 'example.test', 'engagement': 'other-2026', 'run_key': run.key})
        self.assertContains(r, 'This form has expired')
        self.assertEqual(Run.objects.count(), 1)
        self.assertNotEqual(r.context['form'].data['run_key'], run.key)

    def test_viewer_cannot_control(self):
        run = self.start()
        self.viewer()
        self.assertEqual(self.client.get(reverse('runs:start')).status_code, 403)
        self.assertEqual(self.client.post(reverse('runs:stop', args=[run.pk]),
                                          {'reason': 'done'}).status_code, 403)
        self.assertEqual(self.client.get(reverse('runs:approvals')).status_code, 200)

    def test_decide_needs_matching_hash(self):
        p = pending_dict()
        self.fake.set_pending(p)
        url = reverse('runs:approvals')
        page = self.client.get(url)
        self.assertNotContains(page, '\x1b')
        self.client.post(url, {'approval_id': 5, 'input_sha256': '0' * 64, 'decision': 'allow'})
        self.assertEqual(self.fake.decided(), set())
        self.client.post(url, {'approval_id': 5, 'input_sha256': tool_input_sha256(p), 'decision': 'deny'})
        self.assertEqual(len(self.fake.decided()), 1)

    def test_answer_question(self):
        run = self.start()
        self.fake.set_intent(7, 'paused')
        self.fake.add_activity(activity_dict(kind='user', intent_id='7',
                                             summary='OPERATOR INPUT REQUESTED: <b>OTP?</b>'))
        sync(run.key)
        q = Question.objects.get(run=run)
        page = self.client.get(reverse('runs:answer', args=[q.pk]))
        self.assertContains(page, '&lt;b&gt;OTP?&lt;/b&gt;')
        self.client.post(reverse('runs:answer', args=[q.pk]), {'message': '123456'})
        q.refresh_from_db()
        self.assertTrue(q.answered)
        self.assertEqual(q.answered_by, 'ops')
        self.assertNotIn('123456', self.audit_text())
        self.client.post(reverse('runs:answer', args=[q.pk]), {'message': 'again'})
        self.assertEqual(len(self.fake.messages()), 1)

    def test_triage(self):
        run = self.start()
        self.fake.set_findings({'id': 9, 'finding_id': '9', 'name': 'SQLi'})
        sync(run.key)
        f = Finding.objects.get(run=run)
        self.client.post(reverse('runs:triage', args=[f.pk]), {
            'cvss': 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H', 'cwe': 'CWE-89', 'owasp': '', 'exclude': '',
            'note': ''})
        f.refresh_from_db()
        self.assertEqual(f.cvss_score, 9.8)
        self.assertEqual(f.cwe, ['CWE-89'])
        self.assertEqual(f.triaged_by, 'ops')


class OverviewTests(FakeArtexTestCase):
    def setUp(self):
        super().setUp()
        self.client.force_login(User.objects.create_superuser('ops', password='x' * 16))

    def test_index_shows_waiting_work(self):
        run = self.start()
        Run.objects.filter(pk=run.pk).update(
            live={'status': 'running', 'pending_approvals': 2, 'open_questions': 1, 'guards_ok': False,
                  'synced_at': '2026-12-16T00:00:00Z'})
        Question.objects.create(run=run, seq=1, intent_id='7', text='OPERATOR INPUT REQUESTED: <script>x</script>')
        page = self.client.get(reverse('home')).content.decode()
        queue = page[page.index('Waiting on you'):]  # past the menu, which links Questions too
        guard, held, asked = (queue.index(t) for t in ('Guardrail broken', '2 tool calls held', 'Question'))
        self.assertLess(guard, held)
        self.assertLess(held, asked)
        self.assertIn(reverse('runs:detail', args=[run.pk]) + '#held', page)
        self.assertIn(reverse('runs:answer', args=[Question.objects.get().pk]), page)
        self.assertIn('&lt;script&gt;x&lt;/script&gt;', page)
        self.assertNotIn('<script>x', page)
        self.assertNotIn('OPERATOR INPUT REQUESTED', page)
        self.assertIn(run.key, page)
        self.assertIn('task.create', page)
        self.assertIn('not running', page)

    def test_queue_keeps_every_waiting_item(self):
        from runs.overview import MAX_RUNS, waiting
        old = self.active_run('0' * 16)
        Question.objects.create(run=old, seq=1, intent_id='1', text='first')
        for i in range(MAX_RUNS):
            run = self.active_run(f'{i + 1:016x}')
            Question.objects.create(run=run, seq=100 + i, intent_id='2', text='later')
        Run.objects.filter(pk=old.pk).update(live={'pending_approvals': 1})
        keys = {i['key'] for i in waiting()}
        self.assertIn(f'approval:{old.pk}', keys)
        self.assertEqual(sum(k.startswith('question:') for k in keys), MAX_RUNS + 1)

    def test_index_says_when_nothing_waits(self):
        with mock.patch.dict(metrics._state):
            metrics.record_tick(True)
            self.assertContains(self.client.get(reverse('home')), 'Nothing is waiting on you.')

    def test_index_says_when_the_daemon_is_not_running(self):
        self.assertContains(self.client.get(reverse('home')), 'Daemon not running')

    def test_index_hides_overview_without_view_permission(self):
        u = User.objects.create_user('nobody', password='x' * 16, is_staff=True)
        self.client.force_login(u)
        page = self.client.get(reverse('home'))
        self.assertEqual(page.status_code, 200)
        self.assertNotContains(page, 'Waiting on you')
        self.assertContains(page, 'cannot see runs')


class DaemonTests(FakeArtexTestCase):
    def test_once_syncs_active_runs(self):
        import io

        from scheduler.daemon import Daemon
        run = self.start()
        self.fake.set_findings({'id': 9, 'finding_id': '9', 'name': 'SQLi'})
        out = io.StringIO()
        Daemon(actor=ACTOR, tick=1, sync_every=1, grace=60, out=out).once()
        self.assertEqual(Finding.objects.filter(run=run).count(), 1)
        self.assertIn('1 new finding(s)', out.getvalue())
