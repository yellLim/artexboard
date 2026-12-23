# SPDX-FileCopyrightText: 2026 Leelsey
# SPDX-License-Identifier: MIT

import io
import json
import os
import re
import zipfile
import stat
import struct
import tempfile
import zlib
from dataclasses import replace
from datetime import UTC, datetime
from pathlib import Path

from unittest.mock import patch

from docx import Document
from docx.oxml.ns import qn
from docx.shared import Pt
from django.contrib.auth.models import Permission, User
from django.test import TestCase, override_settings
from django.urls import reverse

from audit.log import read_tail
from runs.models import CheckProfile, EvidencePackage, Finding, FindingRevision, Run

from .classify import classify, valid_cwe, valid_owasp
from .cvss import CVSSError, cvss_rating, cvss_score
from . import docx as docx_module
from .checklist import ChecklistData, parse_csv
from .inputs import ReportInputs
from .models import Report
from .publish import GateFailed, publish
from .render import default_template, load_template, render, report_id
from .snapshot import PARTS, ReportError, build, parts, sections
from .render import ReportTemplate
from .templatetags.report_filters import md_block, md_code
from .views import CONTENT_TYPES

EPOCH = datetime(1970, 1, 1, tzinfo=UTC)
FULL_REPORT = '## Evidence\nseen\n## Reproduction steps\n1. send\n## Remediation\nfix it\n'


class CVSSTests(TestCase):
    def test_scores(self):
        cases = {
            'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H': 9.8,
            'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H': 10.0,
            'CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N': 4.3,
            'CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N': 6.1,
            'CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:N/I:N/A:N': 0,
            'CVSS:3.1/AV:P/AC:H/PR:H/UI:R/S:C/C:L/I:N/A:N': 1.8,
        }
        for vector, want in cases.items():
            self.assertEqual(cvss_score(vector), want, vector)
        for bad in (
            'AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H',
            'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H',
            'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/E:F',
            'CVSS:3.1/AV:X/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H',
            'CVSS:3.1/AV:N/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H',
        ):
            with self.assertRaises(CVSSError, msg=bad):
                cvss_score(bad)
        self.assertEqual((cvss_rating(9.8), cvss_rating(4.3), cvss_rating(0)), ('critical', 'medium', 'none'))


class ClassifyTests(TestCase):
    def test_classify(self):
        cases = {
            'SQL Injection': 'CWE-89',
            'NoSQL injection (Mongo)': 'CWE-943',
            'Reflected XSS': 'CWE-79',
            'IDOR on /api/orders': 'CWE-639',
            'Server-Side Request Forgery': 'CWE-918',
            'something nobody has heard of': '',
        }
        for text, want in cases.items():
            cwe, _ = classify(text)
            self.assertEqual(cwe[0] if cwe else '', want, text)
        self.assertTrue(valid_cwe('CWE-89'))
        self.assertFalse(valid_cwe('CWE-0') or valid_cwe('89') or valid_cwe('CWE-89\n'))
        self.assertTrue(valid_owasp('A03:2021') and valid_owasp('API10:2023'))
        self.assertFalse(valid_owasp('A11:2021'))


class MarkdownTests(TestCase):
    def test_sections_ignore_headings_in_fences(self):
        got = sections('intro\n## One\nbody\n```\n# not a heading\n```\n### Two ##\nmore\n')
        self.assertEqual([s['title'] for s in got], ['Details', 'One', 'Two'])
        self.assertIn('# not a heading', got[1]['body'])

    def test_escaping(self):
        self.assertEqual(md_code('a `b` c'), '``a `b` c``')
        self.assertEqual(md_code('`x`'), '`` `x` ``')
        self.assertNotIn('\n', md_code('line\n[x](javascript:1)'))
        self.assertEqual(md_code(''), '–')
        block = md_block('x\n````\ny')
        self.assertTrue(block.startswith('`````text\n') and block.endswith('\n`````'))
        self.assertEqual(md_block('  \n'), '_(empty)_')


def make_run(key='abcdef0123456789', state=Run.State.INGESTED, engagement='acme'):
    profile, _ = CheckProfile.objects.get_or_create(slug='web', version=1,
                                                    defaults={'timeout_seconds': 3600, 'goal_template': 'x'})
    return Run.objects.create(
        key=key, profile=profile, base_url='https://app.example.test', hosts=['app.example.test'],
        engagement=engagement, request={'turbo': False, 'target_gate': True, 'timeout_seconds': 3600},
        started_by='tester', state=state, task_id='42',
        live={'guards_ok': True, 'synced_at': '1970-01-01T00:00:01Z'})


def make_finding(run, id, sev, status, ev_version, with_evidence, **extra):
    data = {'finding_id': id, 'name': 'f' + id, 'vulnclass': 'sql injection', 'severity': sev, 'status': status,
            'evidence_version': ev_version, 'verification_status': 'verified', 'report': FULL_REPORT, **extra}
    f = Finding.objects.create(run=run, finding_id=id, fingerprint='fp-' + id, data=data)
    FindingRevision.objects.create(finding=f, rev=1, captured_at=EPOCH, hash='0' * 64, data=data)
    if with_evidence:
        EvidencePackage.objects.create(finding=f, sha256='a' * 64, size=2048, evidence_version=ev_version,
                                       fetched_at=EPOCH, verify='pass')
    return f


class TempDataMixin:
    def setUp(self):
        tmp = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.data_dir = tmp / 'data'
        self.data_dir.mkdir()
        self.enterContext(override_settings(DATA_DIR=self.data_dir, AUDIT_LOG=tmp / 'audit.jsonl'))


class SnapshotTests(TestCase):
    def test_gate_and_ordering(self):
        run = make_run()
        f1 = make_finding(run, '1', 'low', 'confirmed', 1, True)
        make_finding(run, '2', 'critical', 'confirmed', 1, True)
        make_finding(run, '3', 'high', 'false_positive', 1, False)
        s = build(run)
        self.assertEqual(s.gate, [])
        self.assertEqual(s['findings'][0]['id'], '2')
        self.assertEqual(len(s['excluded']), 1)
        self.assertEqual(s['counts']['critical'], 1)
        f1.evidence.update(evidence_version=0)
        run.state = Run.State.ACTIVE
        run.live['guards_ok'] = False
        run.last_error = 'artex: GET /api/report: 502'
        self.assertEqual(len(build(run).gate), 4)

    def test_cvss_orders_within_severity(self):
        run = make_run()
        make_finding(run, '1', 'high', 'confirmed', 1, True)
        f2 = make_finding(run, '2', 'high', 'confirmed', 1, True)
        f2.cvss_vector = 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H'
        f2.cwe = ['CWE-564']
        f2.save()
        s = build(run)
        self.assertEqual([v['id'] for v in s['findings']], ['2', '1'])
        self.assertEqual(s['findings'][0]['cvss_score'], '9.8')
        self.assertEqual(s['findings'][0]['class_source'], 'triage+suggested')
        self.assertEqual(s['findings'][0]['owasp'], ['A03:2021'])

    def test_baseline_comparison(self):
        run = make_run()
        base = make_run(key='0000000000000001', state=Run.State.REPORTED)
        make_finding(run, '1', 'high', 'confirmed', 1, True)
        make_finding(run, '2', 'low', 'confirmed', 1, True)
        prev = make_finding(base, '9', 'high', 'confirmed', 1, True)
        prev.fingerprint = 'fp-1'
        prev.save()
        make_finding(base, '8', 'medium', 'confirmed', 1, True)
        c = build(run, base)['changes']
        self.assertEqual((len(c['new']), len(c['persisting']), len(c['resolved'])), (1, 1, 1))
        other = make_run(key='0000000000000002', state=Run.State.REPORTED, engagement='someone-else')
        with self.assertRaises(ReportError):
            build(run, other)

    def test_render_is_deterministic(self):
        tmpl = default_template()
        run = make_run()
        make_finding(run, '1', 'high', 'confirmed', 1, True)
        a = build(run)
        run.state = Run.State.REPORTED
        b = build(run)
        ra, rb = render(a, tmpl), render(b, tmpl)
        self.assertEqual(ra, rb)
        self.assertEqual(report_id(a, tmpl), report_id(b, tmpl))
        self.assertTrue(report_id(a, tmpl).startswith('final-'))
        a.draft = True
        a.hash()
        self.assertTrue(report_id(a, tmpl).startswith('draft-'))

    def test_untrusted_text_is_inert(self):
        run = make_run()
        make_finding(run, '1', 'high', 'confirmed', 1, True, name='<script>alert(1)</script> [x](javascript:1)',
                     summary='```\n<img src=x onerror=alert(1)>\n```', report='## <b>Impact</b>\nbody')
        files = render(build(run), default_template())
        html, md = files['report.html'].decode(), files['report.md'].decode()
        self.assertNotIn('<script>', html)
        self.assertNotIn('<img', html)
        self.assertNotIn('<b>Impact', html)
        self.assertIn('&lt;script&gt;', html)
        self.assertIn('`<script>alert(1)</script> [x](javascript:1)`', md)
        self.assertIn('````text\n```\n<img src=x onerror=alert(1)>\n```\n````', md)
        self.assertTrue(md.startswith('# Security assessment report'))
        self.assertTrue(html.startswith('<!DOCTYPE html>'))
        doc = Document(io.BytesIO(files['report.docx']))
        self.assertIn('1.1. 기타', [p.text for p in doc.paragraphs])
        self.assertIn('<script>alert(1)</script> [x](javascript:1)',
                      [p.text for tb in doc.tables for c in tb._cells for p in c.paragraphs])  # the name, as text
        xml = zipfile.ZipFile(io.BytesIO(files['report.docx'])).read('word/document.xml').decode()
        self.assertNotIn('<script>', xml)
        self.assertNotIn('<b>', xml)


KO_REPORT = """# 취약점 이름
## 개요
로그인 API가 TLS 1.1을 허용합니다.
## 영향 및 위험도
중간 위험입니다.
## 영향 범위
- https://shop.example.test/api/login?id=1&pw=2
- `/api/v2/orders?orderId=7` 응답 헤더: X-Debug
- /api/v2/health | 파라미터: ignored
## 핵심 정보
- API 인증 필요 여부: 예
- 로그인 필요 여부: 확인 필요
- 공격 사전 조건: 동일 네트워크
- 영향도: 중간자 공격으로 세션 탈취 가능
## 재현 절차
Step 1. 대상에 접속한다.
Step 2. 다음 요청을 보낸다.
```
GET /api/login?id=**' OR 1=1--**
```
## 증적
### E-01 — 응답
```
HTTP/1.1 200
```
## 수정 권고
TLS 1.2 이상만 허용
"""

ZH_REPORT = """## 概述
登录接口存在注入。
## 受影响范围
- https://shop.example.test/api/login 参数: id
## 复现步骤
步骤1. 发送请求
## 修复建议
使用参数化查询
"""


class MultilingualReportTests(TestCase):
    def test_korean_and_chinese_headings_are_found(self):
        ko = parts(KO_REPORT)
        self.assertEqual(ko['overview'], '로그인 API가 TLS 1.1을 허용합니다.')
        self.assertIn('E-01', ko['evidence'])
        self.assertEqual(ko['remediation'], 'TLS 1.2 이상만 허용')
        zh = parts(ZH_REPORT)
        self.assertEqual((zh['overview'], zh['remediation']), ('登录接口存在注入。', '使用参数化查询'))

    def test_facts(self):
        from .snapshot import facts, yes_no
        got = facts(KO_REPORT, parts(KO_REPORT)['key_facts'])
        self.assertEqual(got, {'api_auth': 'Y', 'login': '확인 필요', 'preconditions': '동일 네트워크',
                               'impact': '중간자 공격으로 세션 탈취 가능'})
        self.assertEqual(facts('| 로그인 여부 | 否 |\n| API 인증 필요 여부 | no |'), {'login': 'N', 'api_auth': 'N'})
        self.assertEqual(facts('登录: 是'), {'login': 'Y'})
        self.assertEqual(yes_no('Maybe'), '확인 필요')
        self.assertEqual([yes_no(v) for v in ('N/A', '해당 없음', '**N/A**', 'n/a.')], ['N/A'] * 4)
        self.assertEqual(yes_no('확인 필요'), '확인 필요')


def all_text(doc):
    """Every piece of text in the document, the text inside shapes too (python-docx's paragraph text leaves it out)."""
    return '\n'.join(t.text or '' for t in doc.element.body.iter(qn('w:t')))


def table_paragraphs(tables):
    """The text of every paragraph in tables, tables inside cells too."""
    out = []
    for t in tables:
        for c in t._cells:
            out += [p.text for p in c.paragraphs]
            out += table_paragraphs(c.tables)
    return out


class FindingTableTests(TempDataMixin, TestCase):
    def table_text(self, report_md):
        run = make_run()
        make_finding(run, '1', 'high', 'confirmed', 1, True, name='Login TLS', report=report_md)
        report, snap = publish(run, 'alice', draft=True, inputs=full_for(run))
        data = (self.data_dir / 'reports' / report.run.key / report.report_id / 'report.docx').read_bytes()
        doc = Document(io.BytesIO(data))
        xml = zipfile.ZipFile(io.BytesIO(data)).read('word/document.xml').decode()
        return snap, doc, xml

    def test_korean_report_fills_the_table(self):
        snap, doc, xml = self.table_text(KO_REPORT)
        cells = table_paragraphs(doc.tables)
        text = '\n'.join(cells)
        self.assertIn(f'[ARTEX task {snap["run"]["task_id"]}] #{snap["findings"][0]["id"]} Login TLS', text)
        for want in ('취약점 설명', '로그인 API가 TLS 1.1을 허용합니다.', 'API 인증 필요 여부', '로그인 필요 여부', '공격 사전 조건',
                     '동일 네트워크', '영향도', '중간자 공격으로 세션 탈취 가능', 'https://shop.example.test/api/login',
                     'id, pw', '/api/v2/orders', 'orderId', 'Step 1.', 'Step 2.', 'TLS 1.2 이상만 허용'):
            self.assertIn(want, text)
        self.assertNotIn('?id=1', text)         # the URL is shown without its query
        self.assertNotIn('X-Debug', text)       # only the URL's query names are parameters
        self.assertNotIn('ignored', text)
        shapes = all_text(doc)
        for want in ('PoC', '증적', 'E-01'):
            self.assertIn(want, shapes)
        self.assertIn('Y', cells)
        self.assertIn('확인 필요', cells)
        # The payload is bold red, and the markers are gone.
        self.assertIn('<w:color w:val="C00000"/>', xml)
        self.assertNotIn("**' OR", xml)
        self.assertIn("&apos; OR 1=1--" if "&apos;" in xml else "' OR 1=1--", xml)

    def test_findings_with_no_item_count_as_one_item_other(self):
        run = make_run()
        make_finding(run, '1', 'high', 'confirmed', 1, True)
        make_finding(run, '2', 'low', 'confirmed', 1, True)
        ids = [f['id'] for f in build(run)['findings']]
        report, _ = publish(run, 'alice', draft=True,
                            inputs=replace(FULL, finding_choices={i: (None, False) for i in ids}))
        data = (self.data_dir / 'reports' / report.run.key / report.report_id / 'report.docx').read_bytes()
        self.assertIn('총 1개 항목에서 2개의 취약점이 발견됨.', '\n'.join(docx_texts(data)))

    def test_personal_data_in_evidence_is_masked(self):
        from .docx import mask_pii
        self.assertEqual(mask_pii('mail kim.minsu@example.com tel 010-1234-5678 rrn 900101-1234567 '
                                  'card 1234-5678-9012-3456'),
                         'mail ki***@example.com tel 010-****-5678 rrn 900101-1****** card 1234-****-****-3456')
        self.assertEqual(mask_pii('order 20261215 id 12345'), 'order 20261215 id 12345')
        _, doc, _ = self.table_text(KO_REPORT.replace('HTTP/1.1 200', '{"email":"kim.minsu@example.com","phone":"01012345678"}'))
        text = all_text(doc)
        self.assertIn('ki***@example.com', text)
        self.assertIn('010-****-5678', text)
        self.assertNotIn('kim.minsu', text)

    def test_a_table_in_a_box_is_a_real_table_with_rules_only(self):
        md = '| 항목 | 값 |\n|---|---|\n| 메일 | kim.minsu@example.com |\n| 번호 | 1 |\n\n끝'
        for ruled in (False, True):  # the rounded shape, and the ruled paragraphs a long box falls back to
            with patch.object(docx_module, 'ROUNDED', not ruled):
                xml = docx_module._box('증적', docx_module._box_lines(md))
            self.assertEqual(xml.count('<w:tbl>'), 1)
            table = xml[xml.index('<w:tbl>'):xml.index('</w:tbl>')]
            self.assertNotIn('<w:shd', table)  # no fill: only the rules
            self.assertIn('insideV', table)
            self.assertIn('ki***@example.com', table)  # masked
            self.assertNotIn('kim.minsu', xml)
            self.assertEqual(table.count('<w:tr>'), 3)
            self.assertIn('끝', xml)
        self.assertIn('<wps:txbx><w:txbxContent>', docx_module._box('증적', docx_module._box_lines(md)))

    def test_a_facts_table_with_nothing_in_it_is_half_width_with_equal_centred_columns(self):
        from .docx import _facts_table
        bare = _facts_table({})
        grid = [int(w) for w in re.findall(r'<w:gridCol w:w="(\d+)"/>', bare)]
        self.assertEqual(grid[0], grid[1])
        self.assertAlmostEqual(sum(grid) / (docx_module.TEXT_WIDTH - 200), 0.5, places=1)
        self.assertEqual(bare.count('w:val="ABTableCentre"'), 8)  # labels and values
        full = _facts_table({'facts': {'api_auth': 'Y'}})
        self.assertNotEqual(sum(int(w) for w in re.findall(r'<w:gridCol w:w="(\d+)"/>', full)), sum(grid))
        self.assertEqual(full.count('w:val="ABTableCentre"'), 4)

    def test_html_draws_fenced_blocks_and_hides_the_evidence_pointer(self):
        from .snapshot import EVIDENCE_POINTER, blocks, sections
        got = blocks('Step 1. a\n```poc\nGET /?q=**x**\n```\nStep 2. b\n```evidence\nHTTP/1.1 200 OK\n```')
        self.assertEqual([b['kind'] for b in got], ['text', 'code', 'text', 'code'])
        self.assertEqual([b.get('label') for b in got if b['kind'] == 'code'], ['PoC', '증적'])
        self.assertEqual(got[1]['segments'], [{'t': 'GET /?q=', 'p': False}, {'t': 'x', 'p': True}])
        self.assertNotIn('```', str(got))
        tab = blocks('앞\n| 항목 | 값 |\n|---|:--:|\n| a | 1 |\n| b |\n끝')
        self.assertEqual([b['kind'] for b in tab], ['text', 'table', 'text'])
        self.assertEqual((tab[1]['head'], tab[1]['rows']), (['항목', '값'], [['a', '1'], ['b', '']]))
        secs = sections('## 증적\n' + EVIDENCE_POINTER + '.\n## 수정 권고\nfix')
        self.assertEqual([s['hidden'] for s in secs], [True, False])
        self.assertFalse(sections('## 증적\nreal log')[0]['hidden'])
        # A 증적 section that starts with the line goes whole, with its subsections; the next section stays.
        gone = sections('## 증적\n증적은 재현 절차의 각 Step 아래에 첨부함.\n### E-01\n로그\n## 수정 권고\nfix')
        self.assertEqual([s['hidden'] for s in gone], [True, True, False])
        # The line further down, after other text, is not a pointer.
        self.assertFalse(sections('## 증적\n실제 로그\n증적은 재현 절차의 각 Step 아래에 첨부함.')[0]['hidden'])
        # Reports and pointer lines written before the rename are still read.
        old = sections('## 증거\n증거는 재현 절차의 각 Step 아래에 첨부함.\n## 수정 권고\nfix')
        self.assertEqual([s['hidden'] for s in old], [True, False])

    def test_the_evidence_pointer_line_gets_no_box(self):
        from .docx import EVIDENCE_POINTER, _evidence_area
        for body in (EVIDENCE_POINTER, EVIDENCE_POINTER + '.', '  ' + EVIDENCE_POINTER + '. \n'):
            self.assertEqual(_evidence_area({'part': {'evidence': body, 'poc': ''}}), '', repr(body))
        self.assertIn('실제 증거', _evidence_area({'part': {'evidence': '실제 증거 로그', 'poc': ''}}))
        self.assertIn('PoC', _evidence_area({'part': {'evidence': EVIDENCE_POINTER, 'poc': 'curl x'}}))

    def test_api_auth_and_login_default_to_not_applicable(self):
        _, doc, _ = self.table_text('## 개요\n설명\n## 재현 절차\nStep 1. x')
        cells = table_paragraphs(doc.tables)
        i = cells.index('API 인증 필요 여부')
        self.assertEqual(cells[i + 1], '확인 필요')
        self.assertEqual(cells[cells.index('로그인 필요 여부') + 1], '확인 필요')
        self.assertEqual(cells[cells.index('영향도') + 1], '-')

    def test_markdown_is_applied_or_gone_and_nothing_says_empty(self):
        md = ('## 개요\n**중요** 내용 `code` [링크](http://x.test)\n'
              '## 수정 권고\n### 단기\n- 항목\n\n| 구분 | 조치 |\n|---|---|\n| 단기 | 허용 목록 |\n'
              '## 증적\n### E-01\n| a | b |\n|---|---|\n| 1 | 2 |\n**굵게**\n'
              '## 재현 절차\n**Step 1.** 시작\nStep 2. 끝\n')
        snap, doc, xml = self.table_text(md)
        text = all_text(doc)
        for gone in ('###', '|---|', '**', '`'):
            self.assertNotIn(gone, text)
        self.assertNotIn('(empty)', text)
        for want in ('중요', '링크 (http://x.test)', '단기', '허용 목록', 'E-01', '굵게', 'Step 1.', 'Step 2.'):
            self.assertIn(want, text)
        self.assertIn('<w:b/>', xml)
        # a real Word table for the Markdown one in a cell
        nested = [t for tb in doc.tables for c in tb._cells for t in c.tables]
        self.assertTrue(any(c.text == '허용 목록' for t in nested for c in t._cells))

    def test_chinese_report_fills_the_table(self):
        _, doc, _ = self.table_text(ZH_REPORT)
        text = '\n'.join(p.text for t in doc.tables for c in t._cells for p in c.paragraphs)
        for want in ('登录接口存在注入。', 'https://shop.example.test/api/login', 'Step 1.', '使用参数化查询'):
            self.assertIn(want, text)


class ItemOrderTests(TestCase):
    def test_same_severity_findings_group_by_checklist_item(self):
        snap = {'checklist': {'items': [{'name': 'A'}, {'name': 'B'}, {'name': 'C'}]},
                'choices': {'f1': {'item': 2}, 'f2': {'item': 0}, 'f3': {'item': 2}, 'f4': {'item': None},
                            'f5': {'item': 0}, 'f6': {'item': 1}},
                'findings': [{'id': 'f1', 'severity': 'high'}, {'id': 'f2', 'severity': 'high'},
                             {'id': 'f3', 'severity': 'high'}, {'id': 'f4', 'severity': 'high'},
                             {'id': 'f5', 'severity': 'medium'}, {'id': 'f6', 'severity': 'high'}]}
        out = docx_module.in_item_order(snap)
        self.assertEqual([f['id'] for f in out['findings']], ['f2', 'f6', 'f1', 'f3', 'f4', 'f5'])
        self.assertEqual([f['id'] for f in snap['findings']], ['f1', 'f2', 'f3', 'f4', 'f5', 'f6'])  # input untouched
        self.assertEqual(docx_module.finding_labels(out), ['A (1)', 'B', 'C (1)', 'C (2)', '기타', 'A (2)'])

    def test_without_checklist_the_order_stays(self):
        snap = {'findings': [{'id': 'a', 'severity': 'low'}, {'id': 'b', 'severity': 'low'}]}
        self.assertEqual([f['id'] for f in docx_module.in_item_order(snap)['findings']], ['a', 'b'])


class PartsTests(TestCase):
    def test_parts_by_name(self):
        got = parts('## Overview\nA\n## Proof of Concept\n```\n## PoC not a heading\n```\n'
                    '## Remediation\nB\n## Remediation ##\nC\n## Vendor notes\nD\n')
        self.assertEqual(set(got), set(PARTS))
        self.assertEqual(got['overview'], 'A')
        self.assertIn('## PoC not a heading', got['poc'])
        self.assertEqual(got['remediation'], 'B\n\nC')
        self.assertEqual(got['impact'], '')

    def test_subheadings_stay_in_their_part(self):
        md = ('# Title\n## Evidence\n### Request\n```\nGET /\n```\n### Response\n```\n200\n```\n'
              + ''.join(f'### Note {i}\nn\n' for i in range(45)) + '## Remediation\nfix\n')
        got = parts(md)
        self.assertIn('### Request', got['evidence'])
        self.assertIn('GET /', got['evidence'])
        self.assertIn('### Note 44', got['evidence'])
        self.assertEqual(got['remediation'], 'fix')
        run = make_run()
        make_finding(run, '1', 'high', 'confirmed', 1, True,
                     report='## Reproduction steps\n### Step 1\nsend\n' + md)
        self.assertEqual(build(run).gate, [])

    def test_gate_needs_sections(self):
        run = make_run()
        make_finding(run, '1', 'high', 'confirmed', 1, True, report='## Overview\nonly this\n')
        make_finding(run, '2', 'low', 'confirmed', 1, True, report='')
        s = build(run)
        self.assertIn("finding 1: its report has no evidence, reproduction, remediation section; ARTEX's reporter "
                      'agent writes them', s.gate)
        self.assertIn('finding 2: ARTEX has not written its report yet; once its reporter agent has, sync the run', s.gate)
        with override_settings(REPORT_REQUIRED_SECTIONS=['remediation']):
            self.assertIn('finding 1: its report has no remediation section; ARTEX\'s reporter agent writes them',
                          build(run).gate)
        with override_settings(REPORT_REQUIRED_SECTIONS=[]):
            self.assertEqual(build(run).gate, [])
        with override_settings(REPORT_REQUIRED_SECTIONS=['nonsense']), self.assertRaises(ReportError):
            build(run)


class PublishTests(TempDataMixin, TestCase):
    def test_final_publish(self):
        run = make_run()
        make_finding(run, '1', 'high', 'confirmed', 1, True)
        report, snap = publish(run, 'alice', inputs=full_for(run))
        self.assertEqual(report.kind, 'final')
        run.refresh_from_db()
        self.assertEqual(run.state, Run.State.REPORTED)
        directory = self.data_dir / 'reports' / run.key / report.report_id
        self.assertEqual(stat.S_IMODE(os.stat(directory).st_mode), 0o700)
        for name in ('report.md', 'report.html', 'report.docx', 'report.json', 'manifest.json'):
            self.assertEqual(stat.S_IMODE(os.stat(directory / name).st_mode), 0o600, name)
        manifest = json.loads((directory / 'manifest.json').read_text())
        self.assertEqual(manifest['data_sha256'], snap.data_sha256)
        self.assertEqual(manifest['files'], report.files)
        self.assertEqual(manifest['generated_by'], 'alice')
        self.assertEqual([(e['action'], e['phase']) for e in read_tail()],
                         [('report.publish', 'ok'), ('report.publish', 'attempt')])
        again, _ = publish(run, 'alice', inputs=full_for(run))
        self.assertEqual(again.pk, report.pk)
        self.assertEqual(Report.objects.count(), 1)

    def test_gate_blocks_final_but_not_draft(self):
        run = make_run(state=Run.State.ACTIVE)
        make_finding(run, '1', 'high', 'confirmed', 1, False)
        with self.assertRaises(GateFailed) as cm:
            publish(run, 'alice', inputs=full_for(run))
        self.assertEqual(len(cm.exception.failures), 2)
        self.assertFalse(Report.objects.exists())
        report, _ = publish(run, 'alice', draft=True, inputs=full_for(run))
        self.assertEqual(report.kind, 'draft')
        self.assertEqual(len(report.gate_failures), 2)
        run.refresh_from_db()
        self.assertEqual(run.state, Run.State.ACTIVE)
        self.assertEqual(read_tail(), [])
        md = (self.data_dir / 'reports' / run.key / report.report_id / 'report.md').read_text()
        self.assertTrue(md.startswith('> **DRAFT: not for release.**'))

    def test_an_imported_run_is_not_asked_for_the_boards_guardrails_or_coverage(self):
        run = make_run()
        run.request = {'imported': True, 'name': 'x'}
        run.live = {'guards_ok': True, 'synced_at': '1970-01-01T00:00:01Z',
                    'coverage': {'enabled': True, 'complete': False}}
        run.save()
        make_finding(run, '1', 'high', 'confirmed', 1, True)
        report, _ = publish(run, 'alice', inputs=full_for(run))
        self.assertEqual(report.kind, 'final')

    def test_an_imported_run_that_ran_with_guardrails_off_is_final_and_html_md_say_so_but_word_does_not(self):
        run = make_run()
        run.request = {'imported': True, 'name': 'x'}
        run.live = {'guards_ok': False, 'guard_issues': ['turbo is on', 'the target gate is off'],
                    'synced_at': '1970-01-01T00:00:01Z'}
        run.save()
        make_finding(run, '1', 'high', 'confirmed', 1, True)
        report, snap = publish(run, 'alice', inputs=full_for(run))
        self.assertEqual(report.kind, 'final')
        note = 'ran in ARTEX with its guardrails off: turbo is on; the target gate is off'
        base = self.data_dir / 'reports' / run.key / report.report_id
        self.assertIn(note, (base / 'report.md').read_text())
        self.assertIn(note, (base / 'report.html').read_text())
        self.assertNotIn('guardrails off', all_text(Document(str(base / 'report.docx'))))
        self.assertNotIn('turbo', all_text(Document(str(base / 'report.docx'))).lower())

    def test_an_imported_run_not_yet_ingested_is_blocked_until_it_is_synced(self):
        run = make_run(state=Run.State.FINISHED)
        run.request = {'imported': True}
        run.last_error = 'GET /api/tasks/22/outcome: 404 Not Found'
        run.save()
        make_finding(run, '1', 'high', 'confirmed', 1, True)
        with self.assertRaises(GateFailed) as cm:
            publish(run, 'alice', inputs=full_for(run))
        self.assertEqual(len(cm.exception.failures), 2)

    def test_a_run_imported_before_the_flag_existed_is_still_seen_as_imported(self):
        from .snapshot import gate_for
        run = make_run(state=Run.State.INGESTED)
        run.request = {'name': 'MDM_oneguard'}
        run.save()
        self.assertEqual(gate_for(run), [])

    def test_a_run_the_board_started_with_bad_settings_is_blocked(self):
        run = make_run(state=Run.State.ACTIVE)
        run.request = {'turbo': True, 'target_gate': False}
        run.save()
        make_finding(run, '1', 'high', 'confirmed', 1, False)
        with self.assertRaises(GateFailed) as cm:
            publish(run, 'alice', inputs=full_for(run))
        self.assertEqual(len(cm.exception.failures), 3)  # not ingested, the request, no evidence

    def test_own_baseline_refused(self):
        run = make_run()
        with self.assertRaises(ReportError):
            publish(run, 'alice', baseline=run)

    def test_custom_template_dir(self):
        d = Path(self.enterContext(tempfile.TemporaryDirectory()))
        (d / 'template.json').write_text('{"id": "short", "version": 2}')
        (d / 'report.md').write_text('# {{ run.engagement|code }}\n')
        (d / 'report.html').write_text('<h1>{{ run.engagement }}</h1>{% for f in findings %}{{ f.name }}{% endfor %}')
        run = make_run()
        make_finding(run, '1', 'high', 'confirmed', 1, True, name='<i>x</i>')
        report, _ = publish(run, 'alice', inputs=full_for(run), template_dir=d)
        self.assertEqual(report.template, 'short@v2')
        html = (self.data_dir / 'reports' / run.key / report.report_id / 'report.html').read_text()
        self.assertEqual(html, '<h1>acme</h1>&lt;i&gt;x&lt;/i&gt;')
        (d / 'template.json').write_text('{"id": "Bad Id", "version": 1}')
        with self.assertRaises(ReportError):
            load_template(d)
        (d / 'template.json').write_text('{"id": "ok", "version": 1}')
        (d / 'report.html').write_text('{% include "/etc/passwd" %}')
        with self.assertRaises(ReportError):
            publish(run, 'alice', inputs=full_for(run), template_dir=d)


def docx_bytes(*lines, header=None, body_style_pt=None):
    """A Word template made of one paragraph per line."""
    doc = Document()
    if body_style_pt:
        # A template with its own idea of a style the code defines: the code's definition must win.
        doc.styles.add_style('Artexboard Body', 1).font.size = Pt(body_style_pt)
    for line in lines:
        doc.add_paragraph(line)
    if header:
        doc.sections[0].header.paragraphs[0].text = header
    buf = io.BytesIO()
    doc.save(buf)
    return buf.getvalue()


def png_bytes(w=40, h=10):
    """A solid PNG of w x h pixels."""
    raw = b''.join(b'\x00' + b'\x20\x40\x80' * w for _ in range(h))

    def chunk(t, d):
        return struct.pack('>I', len(d)) + t + d + struct.pack('>I', zlib.crc32(t + d) & 0xffffffff)
    return (b'\x89PNG\r\n\x1a\n' + chunk(b'IHDR', struct.pack('>IIBBBBB', w, h, 8, 2, 0, 0, 0))
            + chunk(b'IDAT', zlib.compress(raw)) + chunk(b'IEND', b''))


ITEMS = [{'code': 'WEB-SER001', 'name': 'SQL Injection', 'description': 'o SQL 질의 점검', 'importance': '5'},
         {'code': 'WEB-002', 'name': 'Authentication check', 'description': 'o 인증수단 점검', 'importance': '4'}]
FULL = ReportInputs(checklist=ChecklistData('점검기준', tuple(ITEMS)), site_name='쇼핑몰', client_name='ACME', client_logo=png_bytes(100, 10), performer_logo=png_bytes(30, 10),
                    opinion='조치를 권고합니다.')


def full_for(run):
    """FULL, with a checklist item and an information-leak choice chosen for every finding of the run."""
    return replace(FULL, finding_choices={f['id']: (0, False) for f in build(run)['findings']})


def docx_texts(data):
    return [p.text for p in Document(io.BytesIO(data)).paragraphs]


def docx_media(data):
    return sorted(n for n in zipfile.ZipFile(io.BytesIO(data)).namelist() if n.startswith('word/media/'))


class DocxTests(TempDataMixin, TestCase):
    def template_dir(self, data):
        d = Path(self.enterContext(tempfile.TemporaryDirectory()))
        (d / 'template.json').write_text('{"id": "corp", "version": 1}')
        (d / 'report.docx').write_bytes(data)
        return d

    def rendered(self, report, name='report.docx'):
        return (self.data_dir / 'reports' / report.run.key / report.report_id / name).read_bytes()

    def test_default_is_deterministic(self):
        run = make_run()
        make_finding(run, '1', 'high', 'confirmed', 1, True, report='## PoC\n```\ncode {_{ x }_}\n```')
        a, b = render(build(run), default_template()), render(build(run), default_template())
        self.assertEqual(a['report.docx'], b['report.docx'])
        z = zipfile.ZipFile(io.BytesIO(a['report.docx']))
        self.assertEqual({i.date_time for i in z.infolist()}, {(1980, 1, 1, 0, 0, 0)})
        doc = Document(io.BytesIO(a['report.docx']))
        texts = [(p.style.name, p.text) for p in doc.paragraphs]
        self.assertIn(('Artexboard Heading 3', '1.1. 기타'), texts)
        self.assertIn(('toc 3', '1.1. 기타'), texts)
        self.assertIn(('Artexboard Heading 1', 'IV. 점검결과 상세'), texts)
        self.assertIn('code {_{ x }_}', all_text(doc))  # in a PoC box, as text and not as template syntax
        self.assertEqual(doc.sections[0].page_width, Document(io.BytesIO(a['report.docx'])).sections[0].page_width)

    def test_custom_template_places_blocks_with_code_styles(self):
        data = docx_bytes('Customer: {{ run.engagement }}', '{%p for f in findings %}',
                          '{{p blocks.finding[loop.index0] }}', '{%p endfor %}', 'Total: {{ findings|length }}',
                          header='Run {{ run.key }}', body_style_pt=30)
        run = make_run()
        make_finding(run, '1', 'high', 'confirmed', 1, True, name='a & <b>', summary='one\ntwo')
        make_finding(run, '2', 'low', 'confirmed', 1, True)
        report, _ = publish(run, 'alice', inputs=full_for(run), template_dir=self.template_dir(data))
        self.assertEqual(report.template, 'corp@v1')
        self.assertIn('report.docx', report.files)
        # report.md and report.html come from the built-in template.
        self.assertTrue(self.rendered(report, 'report.md').startswith(b'# Security assessment report'))
        doc = Document(io.BytesIO(self.rendered(report)))
        texts = [p.text for p in doc.paragraphs]
        self.assertEqual(texts[0], 'Customer: acme')
        self.assertIn('2.1. a & <b>', texts)
        self.assertIn('2.2. f2', texts)
        self.assertIn('one\ntwo', texts)
        self.assertEqual(texts[-1], 'Total: 2')
        self.assertEqual(doc.sections[0].header.paragraphs[0].text, 'Run abcdef0123456789')
        self.assertEqual(doc.styles['Artexboard Body'].font.size, Pt(10))
        self.assertEqual(len([s for s in doc.styles if s.name == 'Artexboard Body']), 1)

    def test_template_errors(self):
        run = make_run()
        for lines in (('{{ run.engagment }}',), ('{{ run.__class__.__mro__ }}',)):
            with self.assertRaises(ReportError, msg=lines):
                publish(run, 'alice', inputs=full_for(run), template_dir=self.template_dir(docx_bytes(*lines)))
        with self.assertRaises(ReportError):
            load_template(self.template_dir(docx_bytes('{% for f in findings %}')))
        with self.assertRaises(ReportError):
            load_template(self.template_dir(b'not a zip'))
        self.assertFalse(Report.objects.exists())
        # Optional data is empty rather than an error.
        report, _ = publish(run, 'alice', inputs=full_for(run), template_dir=self.template_dir(docx_bytes(
            '{%p if changes %}', 'x', '{%p endif %}', 'n={{ excluded|length }}')))
        self.assertEqual([p.text for p in Document(io.BytesIO(self.rendered(report))).paragraphs], ['n=0'])

    def test_cover_with_inputs(self):
        run = make_run()
        make_finding(run, '1', 'high', 'confirmed', 1, True)
        report, snap = publish(run, 'alice', inputs=full_for(run))
        self.assertEqual(snap['inputs']['site_name'], '쇼핑몰')
        self.assertEqual(len(snap['inputs']['client_logo']), 64)
        data = self.rendered(report)
        # Two logos on the cover, two more in the page header (which has its own document part).
        self.assertEqual(len(docx_media(data)), 2)
        z = zipfile.ZipFile(io.BytesIO(data))
        self.assertEqual(sum(1 for n in z.namelist() if n.startswith('word/header') and n.endswith('.xml')
                             and b'<w:drawing>' in z.read(n)), 1)
        xml = z.read('word/document.xml').decode()
        header = ''.join(z.read(n).decode() for n in z.namelist() if n.startswith('word/header'))
        self.assertIn('ACME', xml)
        self.assertIn('쇼핑몰', header)
        # The inspector's opinion is kept with the report data but is not printed in the Word report.
        self.assertNotIn('조치를 권고합니다.', xml)
        self.assertIn('취약점 점검 결과보고서', xml)
        self.assertNotIn('필요]', xml)
        # A wide logo keeps the slot width (5 cm, 0.5 cm high); a taller one is held to the slot height (3 cm).
        self.assertIn('cx="1800000" cy="180000"', xml)
        tall, _ = publish(run, 'alice', draft=True, inputs=ReportInputs(client_logo=png_bytes(10, 40)))
        self.assertIn('cy="1080000"', zipfile.ZipFile(io.BytesIO(self.rendered(tall))).read('word/document.xml').decode())
        # Inputs are part of the data: changing one gives another report.
        other, _ = publish(run, 'alice', inputs=ReportInputs(finding_choices=full_for(run).finding_choices, checklist=FULL.checklist, site_name='Other', client_name='c', opinion='x', client_logo=png_bytes(1, 1), performer_logo=png_bytes(1, 1)))
        self.assertNotEqual(other.report_id, report.report_id)

    def test_missing_inputs_are_marked(self):
        run = make_run()
        with self.assertRaises(GateFailed) as cm:
            publish(run, 'alice')
        self.assertEqual(len(cm.exception.failures), 6)
        self.assertEqual(run.state, Run.State.INGESTED)
        report, snap = publish(run, 'alice', draft=True)
        self.assertEqual(snap['inputs'], {'site_name': '', 'client_name': '', 'opinion': '', 'checklist': '', 'client_logo': '',
                                         'performer_logo': ''})
        self.assertEqual(len(report.gate_failures), 6)
        data = self.rendered(report)
        self.assertEqual(docx_media(data), [])
        xml = zipfile.ZipFile(io.BytesIO(data)).read('word/document.xml').decode()
        for label in ('[입력 필요] 사이트 이름', '[이미지 필요] 고객사 로고', '[이미지 필요] 수행사 로고', '[입력 필요] 고객사', '[입력 필요] 점검 기준'):
            self.assertIn(label, xml)
        # In a template's own text, {{ inputs.site_name }} gives the value or the marked placeholder.
        Run.objects.filter(pk=run.pk).update(created_at=datetime(2026, 12, 14, 16, 30, tzinfo=UTC),
                                             finished_at=datetime(2026, 12, 15, 1, 0, tzinfo=UTC))
        run.refresh_from_db()
        d = self.template_dir(docx_bytes('Site: {{ inputs.site_name }} ({{ inspection_date }})'))
        report, _ = publish(run, 'alice', draft=True, template_dir=d)
        # The month the run ended, in the report time zone (Asia/Seoul): 01:00 UTC on 15 Dec is 10:00 there.
        self.assertEqual(docx_texts(self.rendered(report)), ['Site: [입력 필요] 사이트 이름 (2026. 12)'])
        report, _ = publish(run, 'alice', draft=True, template_dir=d, inputs=ReportInputs(site_name='a & <b>'))
        self.assertEqual(docx_texts(self.rendered(report)), ['Site: a & <b> (2026. 12)'])

    def test_cover_name_is_one_line_or_two(self):
        run = make_run()
        short, _ = publish(run, 'alice', draft=True, inputs=ReportInputs(client_name='ACME', site_name='쇼핑몰'))
        lines = [t for t in docx_texts(self.rendered(short)) if t]
        self.assertEqual(lines[:2], ['ACME 쇼핑몰', '취약점 점검 결과보고서'])
        long_site = '온라인 통합 쇼핑몰 및 고객 포털'
        long, _ = publish(run, 'alice', draft=True, inputs=ReportInputs(client_name='ACME', site_name=long_site))
        lines = [t for t in docx_texts(self.rendered(long)) if t]
        self.assertEqual(lines[:3], ['ACME', long_site, '취약점 점검 결과보고서'])

    def test_target_table_has_a_row_per_url_and_fits_widths(self):
        run = make_run()
        report, _ = publish(run, 'alice', inputs=full_for(run))
        doc = Document(io.BytesIO(self.rendered(report)))
        table = next(t for t in doc.tables if t.rows[0].cells[0].text == 'No')
        self.assertEqual([c.text for c in table.rows[0].cells], ['No', '구분', '대상', 'URL', '점검일정', '비고'])
        self.assertEqual(len(table.rows), 2)
        widths = [int(g.get(f'{{{docx_module.W}}}w')) for g in table._tbl.tblGrid]
        self.assertEqual(sum(widths), docx_module.TEXT_WIDTH)
        # A usual URL gets the room its text needs, so the row stays one line.
        long = [['1', '', 'ACME 쇼핑몰', 'https://shop.example.test', '2026.12.15 ~ 2026.12.15', '']]
        w = docx_module._fit_columns(['No', '구분', '대상', 'URL', '점검일정', '비고'], long, {0: 560, 1: 700, 5: 900})
        self.assertEqual(sum(w), docx_module.TEXT_WIDTH)
        self.assertGreaterEqual(w[3], round(docx_module._em(long[0][3]) * 200))

    def test_detail_names_the_finding_and_leaves_out_excluded_ones(self):
        run = make_run()
        make_finding(run, '1', 'high', 'confirmed', 1, True, name='SQLi one')
        make_finding(run, '2', 'low', 'false_positive', 1, True, name='Noise')
        report, snap = publish(run, 'alice', draft=True, inputs=full_for(run))
        self.assertTrue(snap['excluded'])
        doc = Document(io.BytesIO(self.rendered(report)))
        text = '\n'.join(p.text for t in doc.tables for c in t._cells for p in c.paragraphs)
        self.assertIn(f'[ARTEX task {snap["run"]["task_id"]}] #{snap["findings"][0]["id"]} SQLi one', text)
        self.assertNotIn('untrusted', '\n'.join(p.text for p in doc.paragraphs))
        self.assertNotIn('데이터 해시', '\n'.join(p.text for p in doc.paragraphs))
        self.assertNotIn('제외된', '\n'.join(p.text for p in doc.paragraphs))
        self.assertNotIn('Noise', text)

    def test_follow_up_chapter(self):
        base = make_run(key='0123456789abcdef')
        make_finding(base, '1', 'high', 'confirmed', 1, True, name='kept', vulnclass='a')
        make_finding(base, '3', 'low', 'confirmed', 1, True, name='gone', vulnclass='c')
        run = make_run()
        make_finding(run, '1', 'high', 'confirmed', 1, True, name='kept', vulnclass='a')
        make_finding(run, '2', 'medium', 'confirmed', 1, True, name='fresh', vulnclass='b')
        report, snap = publish(run, 'alice', draft=True, baseline=base, inputs=full_for(run))
        doc = Document(io.BytesIO(self.rendered(report)))
        self.assertIn(('Artexboard Heading 1', 'V. 이행점검 결과'), [(p.style.name, p.text) for p in doc.paragraphs])
        self.assertIn(('toc 1', 'V. 이행점검 결과'), [(p.style.name, p.text) for p in doc.paragraphs])
        self.assertNotIn('이전 점검', '\n'.join(p.text for p in doc.paragraphs))
        table = next(t for t in doc.tables if t.rows[0].cells[0].text == '대상' and t.rows[0].cells[-1].text == '점검\n결과')
        self.assertEqual([c.text for c in table.rows[0].cells], ['대상', '위험도', '발견된 취약점', '설명', '점검\n결과'])
        results = sorted((r.cells[3].text, r.cells[4].text) for r in table.rows[1:])
        self.assertEqual(results, [('fresh', '취약'), ('gone', '조치\n완료'), ('kept', '미조치')])
        texts = [p.text for p in doc.paragraphs]
        self.assertIn('『쇼핑몰』의 이전 취약점 점검 대비 1건의 신규 취약점이 발견되었으며, 1건이 이행조치 되었음.', texts)
        counts = next(t for t in doc.tables if t.rows[0].cells[0].text == 'Critical' and t.rows[1].cells[-1].text == '2')
        self.assertEqual([c.text for c in counts.rows[1].cells], ['0', '1', '1', '0', '2'])  # fixed ones are not counted
        # Without a baseline there is no such chapter.
        other, _ = publish(make_run(key='1111111111111111'), 'alice', draft=True, inputs=FULL)
        self.assertNotIn('V. 이행점검 결과', docx_texts(self.rendered(other)))

    def test_summary_page(self):
        run = make_run()
        make_finding(run, '1', 'high', 'confirmed', 1, True, name='SQLi one')
        make_finding(run, '2', 'low', 'confirmed', 1, True, name='SQLi two')
        make_finding(run, '3', 'low', 'confirmed', 1, True, name='XSS')
        ids = [f['id'] for f in build(run)['findings']]
        choices = {ids[0]: (1, True), ids[1]: (1, False)}  # the first two share a checklist item; the third has none
        inputs = replace(FULL, finding_choices=choices)
        report, snap = publish(run, 'alice', draft=True, inputs=inputs)
        self.assertEqual(snap['choices'][ids[0]], {'item': 1, 'leak': True})
        self.assertFalse(any('점검 항목' in g for g in report.gate_failures))  # no item is not a gate failure
        doc = Document(io.BytesIO(self.rendered(report)))
        table = next(t for t in doc.tables if t.rows[0].cells[0].text == '대상')
        self.assertEqual([c.text for c in table.rows[0].cells],
                         ['대상', '위험도', '발견된 취약점', '설명', '정보유출'])
        cells = [[c.text for c in r.cells] for r in table.rows[1:]]
        item = ITEMS[1]['name']
        self.assertEqual([c[2] for c in cells[:3]], [f'{item} (1)', f'{item} (2)', '기타'])
        self.assertEqual([c[1] for c in cells[:2]], ['High', 'Low'])
        self.assertEqual([c[4] for c in cells[:3]], ['취약', '-', '-'])
        self.assertEqual(len(cells), 3)  # no total row
        texts = [p.text for p in doc.paragraphs]
        self.assertIn('『쇼핑몰』 웹 취약점 점검 결과 총 2개 항목에서 3개의 취약점이 발견됨.', texts)  # the item and 기타
        with self.assertRaises(ReportError):
            ReportInputs(checklist=FULL.checklist, finding_choices={'1': (5, '노출')})
        with self.assertRaises(ReportError):
            ReportInputs(finding_choices={'1': (0, 'maybe')})

    def test_chapters_start_on_a_new_page_and_checklist_table(self):
        run = make_run()
        report, snap = publish(run, 'alice', inputs=full_for(run))
        z = zipfile.ZipFile(io.BytesIO(self.rendered(report)))
        self.assertIn('<w:pageBreakBefore/>', z.read('word/styles.xml').decode())
        doc = Document(io.BytesIO(z.read('word/document.xml') and self.rendered(report)))
        texts = [p.text for p in doc.paragraphs]
        self.assertIn('취약점 점검기준 웹 2개 항목을 기준으로 수행함', [t.replace('•\t', '') for t in texts])
        table = next(t for t in doc.tables if t.rows[0].cells[0].text == '순서')
        self.assertEqual([c.text for c in table.rows[1].cells],
                         ['1', 'WEB-SER001', 'SQL Injection', 'o SQL 질의 점검', '5'])
        self.assertEqual(snap['checklist']['name'], '점검기준')
        self.assertEqual(snap['inputs']['checklist'], FULL.checklist.sha256())
        target = next(t for t in doc.tables if t.rows[0].cells[0].text == 'No')
        self.assertEqual(target.rows[1].cells[1].text, 'WEB')

    def test_bad_inputs(self):
        for bad in (b'GIF89a', b'\x89PNG\r\n\x1a\nbroken', b'x' * (6 << 20)):
            with self.assertRaises(ReportError):
                ReportInputs(client_logo=bad)
        with self.assertRaises(ReportError):
            ReportInputs(site_name='x' * 201)
        self.assertEqual(ReportInputs(site_name=' a\nb\u202e ').site_name, 'a·b·')

    def test_performer_logo_is_not_a_template_default(self):
        d = self.template_dir(docx_bytes('{{p blocks.cover }}'))
        (d / 'performer-logo.png').write_bytes(png_bytes())
        report, snap = publish(make_run(), 'alice', draft=True, template_dir=d)
        self.assertEqual(snap['inputs']['performer_logo'], '')
        self.assertEqual(docx_media(self.rendered(report)), [])

    def test_inspection_month_uses_the_end(self):
        run = make_run()
        Run.objects.filter(pk=run.pk).update(created_at=datetime(2026, 11, 30, 1, 0, tzinfo=UTC),
                                             finished_at=datetime(2026, 12, 1, 1, 0, tzinfo=UTC))
        run.refresh_from_db()
        d = self.template_dir(docx_bytes('{{ inspection_date }}'))
        report, _ = publish(run, 'alice', draft=True, template_dir=d)
        self.assertEqual(docx_texts(self.rendered(report)), ['2026. 12'])

    def test_template_dir_setting(self):
        run = make_run()
        with override_settings(REPORT_TEMPLATE_DIR=str(self.template_dir(docx_bytes('{{ run.engagement }}')))):
            report, _ = publish(run, 'alice', inputs=full_for(run))
        self.assertEqual(report.template, 'corp@v1')


class DownloadTests(TempDataMixin, TestCase):
    def setUp(self):
        super().setUp()
        run = make_run()
        make_finding(run, '1', 'high', 'confirmed', 1, True)
        self.report, _ = publish(run, 'alice', inputs=full_for(run))
        self.user = User.objects.create_user('staff', is_staff=True)

    def url(self, name):
        return reverse('reports:download', args=[self.report.pk, name])

    def test_permission_required(self):
        self.client.force_login(self.user)
        self.assertEqual(self.client.get(self.url('report.md')).status_code, 403)
        self.user.is_staff = False
        self.user.save()
        self.assertEqual(self.client.get(self.url('report.md')).status_code, 403)
        self.client.logout()
        self.assertEqual(self.client.get(self.url('report.md')).status_code, 302)

    def test_download(self):
        self.user.user_permissions.add(Permission.objects.get(codename='view_run', content_type__app_label='runs'))
        self.client.force_login(self.user)
        r = self.client.get(self.url('report.html'))
        self.assertEqual(r.status_code, 200)
        self.assertTrue(r['Content-Disposition'].startswith('attachment;'))
        self.assertIn('sandbox', r['Content-Security-Policy'])
        self.assertEqual(self.client.get(self.url('manifest.json')).status_code, 200)
        r = self.client.get(self.url('report.docx'))
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r['Content-Type'], CONTENT_TYPES['report.docx'])
        from urllib.parse import quote
        self.assertIn(quote('ACME_쇼핑몰_웹 취약점 점검 결과보고서.docx'), r['Content-Disposition'])
        self.assertIn(self.report.report_id, self.client.get(self.url('report.md'))['Content-Disposition'])
        for bad in ('..', 'secret.txt', 'report.MD'):
            self.assertEqual(self.client.get(self.url(bad)).status_code, 404, bad)
        path = self.data_dir / 'reports' / self.report.run.key / self.report.report_id / 'report.md'
        path.write_text('tampered')
        self.assertEqual(self.client.get(self.url('report.md')).status_code, 404)


    def test_print_view(self):
        url = reverse('reports:print', args=[self.report.pk])
        self.client.force_login(self.user)
        self.assertEqual(self.client.get(url).status_code, 403)
        self.user.user_permissions.add(Permission.objects.get(codename='view_run', content_type__app_label='runs'))
        r = self.client.get(url)
        self.assertEqual(r.status_code, 200)
        self.assertNotIn('Content-Disposition', r)
        self.assertIn('sandbox', r['Content-Security-Policy'])
        self.assertIn("form-action 'none'", r['Content-Security-Policy'])
        self.assertIn(b'Security assessment report', r.content)
        self.assertContains(self.client.get(reverse('reports:detail', args=[self.report.pk])), url)
        path = self.data_dir / 'reports' / self.report.run.key / self.report.report_id / 'report.html'
        path.write_text('tampered')
        self.assertEqual(self.client.get(url).status_code, 404)


class StrictTemplateTests(TestCase):
    def snapshot(self, **kw):
        run = make_run(**kw)
        return run, build(run)

    def tpl(self, md='x', html='x'):
        from .render import ReportTemplate
        return ReportTemplate('t', 1, md, html)

    def test_unknown_variable_is_an_error(self):
        _, snap = self.snapshot()
        for t in (self.tpl(md='{{ run.engagment }}'), self.tpl(html='{{ findngs|length }}')):
            with self.assertRaisesMessage(ReportError, 'does not have'):
                render(snap, t)
        render(snap, self.tpl(md='{% if nothing %}{{ nothing }}{% endif %}{% for f in nothing %}{% endfor %}'))

    def test_html_cannot_opt_out_of_escaping(self):
        run, _ = self.snapshot()
        make_finding(run, '1', 'high', 'confirmed', 1, True, name='<script>x</script>')
        snap = build(run)
        for html in ('{% for f in findings %}{{ f.name|safe }}{% endfor %}',
                     '{{ findings|safeseq }}'):
            with self.subTest(html=html), self.assertRaisesMessage(ReportError, 'may not use'):
                render(snap, self.tpl(html=html))
        with self.assertRaisesMessage(ReportError, 'may not use'):
            self.tpl(html='{% autoescape off %}{{ run }}{% endautoescape %}')

    def test_default_template_renders_every_shape(self):
        run, snap = self.snapshot()
        render(snap, default_template())
        base = make_run(key='0123456789abcdef')
        make_finding(base, '1', 'high', 'confirmed', 1, True)
        make_finding(run, '2', 'low', 'unconfirmed', 0, False, cvss_vector='')
        run.state = Run.State.ACTIVE
        run.live = {}
        run.save()
        snap = build(run, baseline=base)
        snap.draft = True
        render(snap, default_template())


class ChecklistTests(TestCase):
    CSV = '순서,구분코드,항목명,설명,중요도\n1,WEB-A,"SQL, Injection",o 설명,5\n2,WEB-B,XSS,o 설명 2,4\n'

    def test_parse(self):
        items, left_out = parse_csv(self.CSV.encode('utf-8-sig'))
        self.assertEqual(left_out, ['순서'])
        self.assertEqual([i['code'] for i in items], ['WEB-A', 'WEB-B'])
        self.assertEqual(items[0], {'code': 'WEB-A', 'name': 'SQL, Injection', 'description': 'o 설명',
                                    'importance': '5'})
        self.assertEqual(parse_csv(self.CSV.encode('cp949')), (items, left_out))
        # Column order is free.
        reordered = '중요도,설명,항목명,구분코드\n5,d,n,C1\n'
        self.assertEqual(parse_csv(reordered.encode())[0], [{'code': 'C1', 'name': 'n', 'description': 'd',
                                                              'importance': '5'}])

    def test_the_column_sets_seen_so_far(self):
        for head, row, expected in (
                ('구분코드,항목명,설명,중요도', 'A,n,d,5', {'code': 'A', 'name': 'n', 'description': 'd', 'importance': '5'}),
                ('구분,항목명,설명', 'WEB,n,d', {'category': 'WEB', 'name': 'n', 'description': 'd'}),
                ('항목명,설명', 'n,d', {'name': 'n', 'description': 'd'}),
                # A column nobody asked for is left out.
                ('구분,항목명,설명,비고', 'W,n,d,x', {'category': 'W', 'name': 'n', 'description': 'd'})):
            items, _ = parse_csv(f'{head}\n{row}\n'.encode())
            self.assertEqual(items, [expected], head)

    def test_importance_goes_by_other_names(self):
        self.assertEqual(parse_csv('항목명,설명,위험도\nn,d,높음\n'.encode())[0][0]['importance'], '높음')
        items, left_out = parse_csv('항목명,설명,평가\nn,d,높음\n'.encode())
        self.assertEqual((items[0].get('importance'), left_out), (None, ['평가']))
        items, left_out = parse_csv('항목명,설명,평가\nn,d,높음\n'.encode(), importance_column='평가')
        self.assertEqual((items[0]['importance'], left_out), ('높음', []))
        with self.assertRaises(ReportError):
            parse_csv('항목명,설명\nn,d\n'.encode(), importance_column='평가')

    def table_text(self, *lines):
        items, _ = parse_csv('\n'.join(lines).encode())
        xml = docx_module.checklist_table(items)
        return xml, re.findall(r'<w:t[^>]*>([^<]*)</w:t>', xml.split('</w:tr>')[0])

    def test_table_has_the_columns_the_file_has(self):
        self.assertEqual(self.table_text('구분,항목명,설명,중요도', 'W,n,d,5')[1][-5:],
                         ['순서', '구분', '항목명', '설명', '중요도'])
        self.assertEqual(self.table_text('구분코드,항목명,설명', 'A,n,d')[1][-4:], ['순서', '구분코드', '항목명', '설명'])
        self.assertEqual(self.table_text('항목명,설명', 'n,d')[1][-3:], ['순서', '항목명', '설명'])

    def test_table_is_9pt_with_proportional_columns_and_no_repeated_header(self):
        xml, _ = self.table_text('구분코드,항목명,설명,중요도', 'A,n,d,5')
        self.assertNotIn('<w:tblHeader/>', xml)
        self.assertNotIn('ABTableText', xml.split('</w:tbl>')[0])  # 10 pt styles are not used inside the table
        grid = [int(w) for w in re.findall(r'<w:gridCol w:w="(\d+)"/>', xml)]
        self.assertEqual(sum(grid), docx_module.TEXT_WIDTH)
        share = [1.27, 1.75, 3.73, 8.75, 1.5]  # 순서, 구분코드, 항목명, 설명, 중요도
        self.assertEqual(len(grid), 5)
        for w, part in zip(grid, share):
            self.assertAlmostEqual(w / sum(grid), part / sum(share), places=3)
        self.assertEqual(xml.count('w:val="ABSmallerText"'), 1)  # the description's cell, 8 pt
        self.assertTrue(any(row[0] == 'ABSmallerText' and 'w:val="16"' in row[4] for row in docx_module.STYLES))
        self.assertTrue(any(row[0] == 'ABSmallText' and 'w:val="18"' in row[4] for row in docx_module.STYLES))

    def test_same_category_in_a_row_is_merged(self):
        xml, _ = self.table_text('구분,항목명,설명', 'W,a,d', 'W,b,d', 'X,c,d', 'W,e,d', ',f,d')
        self.assertEqual(xml.count('<w:vMerge w:val="restart"/>'), 3)  # W, X, then W again
        self.assertEqual(xml.count('<w:vMerge/>'), 1)  # only the second W joins the first

    def test_parse_errors(self):
        for bad in (b'', b'a,b\n1,2\n', b'\xff\xfe\x00', '구분코드,항목명,설명,중요도\nA,n,d\n'.encode(),
                    '항목명,설명,중요도,위험도\nn,d,5,5\n'.encode(), '구분,구분코드,항목명,설명\nW,A,n,d\n'.encode(), b'\xed\x95\xad\xeb\xaa\xa9\xeb\xaa\x85\n',
                    '구분코드,항목명,설명,중요도\nA,n,d,5\nA,m,e,5\n'.encode(),
                    '구분코드,항목명,설명,중요도\nA,,d,5\n'.encode(), '구분코드,항목명,설명,중요도\n'.encode(),
                    b'x' * ((1 << 20) + 1)):
            with self.assertRaises(ReportError, msg=bad[:30]):
                parse_csv(bad)

    def test_hash_depends_on_content(self):
        a = ChecklistData('x', tuple(ITEMS))
        b = ChecklistData('y', tuple(ITEMS[:1]))
        self.assertNotEqual(a.sha256(), b.sha256())
        self.assertEqual(a.sha256(), ChecklistData('other name', tuple(ITEMS)).sha256())


class ChecklistAdminTests(TestCase):
    def setUp(self):
        self.user = User.objects.create_superuser('boss', password='x')
        self.client.force_login(self.user)

    def test_templates_parse_and_download(self):
        for kind in ('code', 'category', 'minimal'):
            r = self.client.get(reverse('reports:checklist_template', args=[kind]))
            self.assertEqual(r.status_code, 200, kind)
            self.assertTrue(r.content.startswith(b'\xef\xbb\xbf'))
            items, left_out = parse_csv(r.content)
            self.assertEqual((len(items) >= 2, left_out), (True, []), kind)
        self.assertEqual(self.client.get(reverse('reports:checklist_template', args=['x'])).status_code, 404)
        self.assertContains(self.client.get(reverse('reports:checklist_new')), 'Template with 구분코드')

    def test_upload_saves_an_immutable_set(self):
        from django.core.files.uploadedfile import SimpleUploadedFile
        from .models import Checklist
        data = '구분,항목명,설명,비고\nW,n,d,x\n'.encode()
        r = self.client.post(reverse('reports:checklist_new'),
                             {'name': 'set1', 'csv': SimpleUploadedFile('c.csv', data)}, follow=True)
        self.assertContains(r, 'Columns left out: 비고')
        saved = Checklist.objects.get()
        self.assertEqual((saved.items, saved.created_by), ([{'category': 'W', 'name': 'n', 'description': 'd'}], 'boss'))
        self.assertEqual(saved.sha256, saved.data().sha256())
        bad = SimpleUploadedFile('c.csv', b'a,b\n1,2\n')
        r = self.client.post(reverse('reports:checklist_new'), {'name': 'set2', 'csv': bad})
        self.assertEqual(r.status_code, 400)
        self.assertEqual(Checklist.objects.count(), 1)
        same = self.client.post(reverse('reports:checklist_new'), {'name': 'set1', 'csv': SimpleUploadedFile('c.csv', data)})
        self.assertEqual(same.status_code, 400)  # a saved checklist never changes: a new upload needs a new name
        self.assertContains(self.client.get(reverse('reports:checklist', args=[saved.pk])), 'set1')
        self.assertEqual(self.client.get(reverse('reports:checklists')).status_code, 200)
        url = reverse('reports:checklist_delete', args=[saved.pk])
        self.assertContains(self.client.get(url), 'Delete checklist')
        self.assertEqual(Checklist.objects.count(), 1)  # asking does not delete
        self.client.post(url)
        self.assertEqual(Checklist.objects.count(), 0)


class PublishFormTests(TestCase):
    FINDINGS = [{'id': 'a', 'name': 'First', 'severity': 'high'}, {'id': 'b', 'name': 'Second', 'severity': 'low'}]

    def setUp(self):
        from .models import Checklist
        data = ChecklistData('set', tuple(ITEMS))
        self.cl = Checklist.objects.create(name='set', items=list(data.items), sha256=data.sha256(), created_by='x')

    def form(self, **post):
        from runs.forms import PublishForm
        base = {'docx': 'on', 'site_name': 's', 'client_name': 'c', 'opinion': 'o', 'checklist': self.cl.pk}
        return PublishForm({**base, **post}, {'client_logo': self.upload(), 'performer_logo': self.upload()},
                           findings=self.FINDINGS)

    def upload(self):
        from django.core.files.uploadedfile import SimpleUploadedFile
        return SimpleUploadedFile('l.png', png_bytes())

    def test_a_finding_without_an_item_is_listed_as_other(self):
        form = self.form(item_0='1', leak_0='on')
        self.assertTrue(form.is_valid())
        self.assertEqual(form.cleaned_data['inputs'].finding_choices, {'a': (1, True), 'b': (None, False)})

    def test_choices_reach_the_inputs_and_are_checked(self):
        form = self.form(item_0='1', leak_0='on', item_1='0')
        self.assertTrue(form.is_valid())
        self.assertEqual(form.cleaned_data['inputs'].finding_choices, {'a': (1, True), 'b': (0, False)})
        self.assertIn('item_0', self.form(item_0='9', leak_0='on', item_1='0').errors)
        # A draft needs none of them.
        self.assertTrue(self.form(draft='on').is_valid())
        # Without the Word report no input is read.
        plain = self.form(docx='', item_0='9')
        self.assertTrue(plain.is_valid())
        self.assertEqual(plain.cleaned_data['inputs'].finding_choices, {})
