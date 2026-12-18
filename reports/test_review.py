# SPDX-FileCopyrightText: 2026 Leelsey
# SPDX-License-Identifier: MIT

import json
import os

from django.test import TestCase

from . import library
from .publish import publish
from .render import ReportTemplate, available, chosen, render, report_id, template_root
from .snapshot import ReportError, build, parts, sections
from .tests import TempDataMixin, make_finding, make_run

MD = '# x\n'
HTML = '<p>x</p>'


class RenderIsolationTests(TempDataMixin, TestCase):
    def test_a_template_cannot_change_the_data(self):
        run = make_run()
        make_finding(run, '1', 'high', 'confirmed', 1, False)
        snap = build(run)
        snap.draft = True
        snap.hash()
        gate = list(snap.gate)
        tmpl = ReportTemplate('t', 1, '{{ gate_failures.clear }}{{ findings.clear }}', HTML)
        files = render(snap, tmpl)
        self.assertEqual(json.loads(files['report.json'])['gate_failures'], gate)
        self.assertTrue(gate)
        report, _ = publish(run, 'alice', draft=True, template=tmpl, data_dir=self.data_dir)
        self.assertEqual(report.gate_failures[:len(gate)], gate)  # what a template does cannot change the data

    def test_report_id_follows_the_template_content(self):
        snap = build(make_run())
        snap.hash()
        a, b = ReportTemplate('t', 1, MD, HTML), ReportTemplate('t', 1, '# y\n', HTML)
        self.assertNotEqual(report_id(snap, a), report_id(snap, b))


class SaveTests(TempDataMixin, TestCase):
    def test_versions_only_go_up(self):
        library.save('alice', 'tpl', 2, MD, HTML, new=True)
        library.save('alice', 'tpl', 2, MD, HTML, new=False)
        for version, md in ((1, MD), (2, '# y\n')):
            with self.assertRaises(ReportError):
                library.save('alice', 'tpl', version, md, HTML, new=False)
        library.save('alice', 'tpl', 3, '# y\n', HTML, new=False)
        self.assertEqual(chosen('tpl').name, 'tpl@v3')
        library.delete('alice', 'tpl')
        for version in (1, 3):
            with self.assertRaises(ReportError):
                library.save('alice', 'tpl', version, '# z\n', HTML, new=True)
        library.save('alice', 'tpl', 3, '# y\n', HTML, new=True)

    def test_reads_work_on_a_read_only_folder(self):
        library.save('alice', 'tpl', 1, MD, HTML, new=True)
        root = template_root()
        (root / '.lock').unlink()
        os.chmod(root, 0o500)
        self.addCleanup(os.chmod, root, 0o700)
        self.assertIn(('tpl', 'tpl@v1'), available())
        self.assertEqual(chosen('tpl').name, 'tpl@v1')
        self.assertEqual([e['id'] for e in library.entries()], ['tpl'])
        self.assertEqual(library.read('tpl')['md'], MD)

    def test_a_save_cut_off_between_renames_is_undone(self):
        library.save('alice', 'tpl', 1, MD, HTML, new=True)
        root = template_root()
        (root / 'tpl').rename(root / '.tpl.old-0a1b2c3d')
        (root / '.tpl.new-xyz').mkdir()
        self.assertEqual([e['id'] for e in library.entries()], ['tpl'])
        self.assertEqual(sorted(p.name for p in root.iterdir()), ['.lock', '.versions.json', 'tpl'])
        self.assertEqual(library.read('tpl')['md'], MD)
        self.assertIn(('tpl', 'tpl@v1'), available())


class PartsTests(TestCase):
    def test_commonmark_code_and_fences(self):
        md = ('## Reproduction steps\n1. run:\n\n        # set token\n        curl x\n'
              '```id``` returned uid=0\n'
              '## Evidence\n````\n```\n# root\n```bash\n````\nafter\n'
              '## Remediation\nfix\n')
        got = parts(md)
        self.assertIn('# set token', got['reproduction'])
        self.assertIn('uid=0', got['reproduction'])
        self.assertIn('# root', got['evidence'])
        self.assertIn('after', got['evidence'])
        self.assertEqual(got['remediation'], 'fix')

    def test_setext_and_nested_known_headings(self):
        got = parts('Evidence\n--------\nlog\n\nRemediation\n===========\nfix\n')
        self.assertEqual((got['evidence'], got['remediation']), ('log', 'fix'))
        got = parts('# Summary\ns\n## Evidence\ne\n### Reproduction steps\nr\n#### Request\nq\n')
        self.assertEqual(got['overview'], 's')
        self.assertEqual(got['evidence'], 'e')
        self.assertIn("#### Request", got["reproduction"])

    def test_parent_text_after_a_known_subsection_stays(self):
        got = parts('## Remediation\nIntro.\n### Fix\nUse queries.\n### Hardening\nAdd a rule.\n')
        self.assertIn('Add a rule.', got['remediation'])
        self.assertIn('Use queries.', got['remediation'])
        got = parts('## Reproduction steps\n### Step 1\nlogin\n### PoC\n```\ncurl x\n```\n### Step 2\nsend\n')
        self.assertIn('send', got['reproduction'])
        self.assertIn('curl x', got['poc'])
        self.assertNotIn('curl x', got['reproduction'])

    def test_a_list_item_is_not_a_setext_heading(self):
        md = '## Evidence\nThe server answered:\n- status 200\nlazy\n---\n'
        self.assertIn('- status 200', parts(md)['evidence'])
        self.assertEqual([s['title'] for s in sections(md)], ['Evidence'])

    def test_lists_and_breaks_are_not_setext(self):
        got = parts('## Evidence\n- item\n---\n***\n---\nmore\n')
        self.assertIn('more', got['evidence'])


class GroupTests(TempDataMixin, TestCase):
    def test_stored_uncategorised_joins_the_none_group(self):
        run = make_run()
        make_finding(run, '1', 'high', 'confirmed', 1, True)
        make_finding(run, '2', 'high', 'confirmed', 1, True)
        run.findings.filter(finding_id='1').update(category='uncategorised')
        names = [g['name'] for g in build(run)['categories']]
        self.assertEqual(names.count('Uncategorised'), 1)


class TemplateLimitTests(TempDataMixin, TestCase):
    def setUp(self):
        super().setUp()
        self.run = make_run()
        make_finding(self.run, '1', 'high', 'confirmed', 1, False, name='<img src=x onerror=alert(1)>')
        self.snap = build(self.run)
        self.snap.draft = True

    def render_html(self, html, md=MD):
        return render(self.snap, ReportTemplate('t', 1, md, html))['report.html'].decode()

    def test_stringformat_cannot_carry_report_text_out_unescaped(self):
        html = self.render_html('{% with fmt="s"|add:findings.0.name %}{{ "x"|stringformat:fmt }}{% endwith %}')
        self.assertNotIn('<img', html)

    def test_work_and_sizes_are_bounded(self):
        for html in ('{{ ""|ljust:"3000000000" }}',
                     '{% for a in "' + 'x' * 900 + '" %}{% for b in "' + 'x' * 900 + '" %}{% for c in "'
                     + 'x' * 900 + '" %}{% endfor %}{% endfor %}{% endfor %}',
                     '{% with a="xxxxxxxxxxxxxxxx" %}' + '{% with a=a|add:a %}' * 30 + '{{ a }}' + '{% endwith %}' * 31,
                     '{{ findings|join:"' + 'y' * 5000 + '"|make_list|join:"' + 'z' * 5000 + '" }}'):
            with self.subTest(html=html[:40]), self.assertRaises(ReportError):
                self.render_html(html)

    def test_clock_and_made_up_text_are_refused(self):
        for html in ('{% now "u" %}', '{% lorem %}', '{{ findings|random }}'):
            with self.subTest(html=html), self.assertRaises(ReportError):
                self.render_html(html)

    def test_a_draft_is_marked_even_when_the_template_leaves_it_out(self):
        files = render(self.snap, ReportTemplate('t', 1, '# Report\n', '<html><body><h1>Report</h1></body></html>'))
        self.assertTrue(files['report.md'].decode().startswith('> **DRAFT: not for release.**'))
        self.assertIn('<body><p><strong>DRAFT: not for release.</strong></p><h1>', files['report.html'].decode())

    def test_a_table_before_a_rule_stays_in_its_part(self):
        md = '## Evidence\n\n| a | b |\n|---|---|\n| 2 | bob |\n---\nMore evidence text.\n'
        self.assertEqual([s['title'] for s in sections(md)], ['Evidence'])
