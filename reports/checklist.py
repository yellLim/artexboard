# SPDX-FileCopyrightText: 2026 Leelsey
# SPDX-License-Identifier: MIT

"""The checklist a report says the assessment was run against: a name and a list of items (category, code, name,
description, importance). It comes from a CSV file a person uploads; the board keeps each uploaded set so a later
report can pick it again. A set never changes once saved, and a report records its name and SHA-256 and carries the
items, so the report stays reproducible after the set is deleted."""

import csv
import hashlib
import io
import json
from dataclasses import dataclass

from core.text import clean, line

from .snapshot import ReportError

MAX_CSV_BYTES = 1 << 20
MAX_ITEMS = 1000
MAX_NAME = 120
MAX_TEXT = 2000
# The columns a CSV may have, by title; the report's table shows the ones the file has. 항목명 and 설명 are needed, and
# 구분 and 구분코드 are alternatives: with 순서, 항목명, 설명 and the importance the table has at most five columns.
# Any other column, 순서 included, is left out. The importance goes by a few names and the upload form can name it.
COLUMNS = {'구분': 'category', '구분코드': 'code', '항목명': 'name', '설명': 'description'}
IMPORTANCE_NAMES = ('중요도', '위험도', '심각도', '등급', '우선순위')
REQUIRED = ('항목명', '설명')


@dataclass(frozen=True)
class ChecklistData:
    name: str
    items: tuple

    def __post_init__(self):
        object.__setattr__(self, 'name', line(self.name or '').strip())
        if not self.name or len(self.name) > MAX_NAME:
            raise ReportError(f'checklist name must be 1 to {MAX_NAME} characters')
        if not self.items or len(self.items) > MAX_ITEMS:
            raise ReportError(f'a checklist has 1 to {MAX_ITEMS} items')
        object.__setattr__(self, 'items', tuple(dict(i) for i in self.items))

    def sha256(self):
        return hashlib.sha256(json.dumps(self.items, ensure_ascii=False, sort_keys=True,
                                         separators=(',', ':')).encode()).hexdigest()

    def snapshot(self):
        """What the report's snapshot holds: the name, the hash and the items."""
        return {'name': self.name, 'sha256': self.sha256(), 'items': [dict(i) for i in self.items]}


def _decode(data):
    # Excel saves Korean CSV as UTF-8 with a BOM or as CP949 ("CSV (쉼표로 분리)"); accept both.
    for encoding in ('utf-8-sig', 'cp949'):
        try:
            return data.decode(encoding)
        except UnicodeDecodeError:
            continue
    raise ReportError('the CSV is neither UTF-8 nor CP949 text')


def parse_csv(data, importance_column=''):
    """(items, left out) for a CSV file whose first row names the columns; left out lists the titles of the columns
    that were not used. importance_column names the importance column when the file calls it something else.
    Raises ReportError saying which row or column is wrong."""

    if len(data) > MAX_CSV_BYTES:
        raise ReportError(f'the CSV exceeds {MAX_CSV_BYTES} bytes')
    try:
        rows = list(csv.reader(io.StringIO(_decode(data), newline=''), strict=True))
    except csv.Error as exc:
        raise ReportError(f'the CSV is not valid: {exc}') from exc
    rows = [r for r in rows if any(c.strip() for c in r)]
    if not rows:
        raise ReportError('the CSV is empty')
    head = [h.strip() for h in rows[0]]
    importance = (importance_column or '').strip()
    names = {**COLUMNS, **{n: 'importance' for n in IMPORTANCE_NAMES}}
    if importance:
        names[importance] = 'importance'
    keys = {h: names[h] for h in head if h in names}
    missing = [h for h in REQUIRED if h not in head]
    if missing:
        raise ReportError(f'the first CSV row needs the columns {" and ".join(REQUIRED)}; missing: {", ".join(missing)}')
    used = list(keys.values())
    if len(set(used)) != len(used):
        raise ReportError('the first CSV row names one kind of column twice: ' + ', '.join(
            h for h, k in keys.items() if used.count(k) > 1))
    if 'category' in used and 'code' in used:
        raise ReportError('the CSV has both 구분 and 구분코드; the table has room for one of them (at most five columns '
                          'with 순서): remove one')
    if importance and importance not in head:
        raise ReportError(f'the importance column {importance} is not in the CSV')
    if len(rows) < 2:
        raise ReportError('the CSV has a header row but no items')
    if len(rows) - 1 > MAX_ITEMS:
        raise ReportError(f'a checklist has at most {MAX_ITEMS} items')
    items, seen = [], set()
    for n, row in enumerate(rows[1:], start=2):
        if len(row) != len(head):
            raise ReportError(f'CSV row {n} has {len(row)} columns, not {len(head)}')
        item = {keys[h]: (clean(c) if keys[h] == 'description' else line(c)).strip()
                for h, c in zip(head, row) if h in keys}
        for key, value in item.items():
            if not value and key in ('name', 'description'):
                raise ReportError(f'CSV row {n}: {key} is empty')
            if len(value) > MAX_TEXT:
                raise ReportError(f'CSV row {n}: {key} exceeds {MAX_TEXT} characters')
        if item.get('code'):
            if item['code'] in seen:
                raise ReportError(f'CSV row {n}: the code {item["code"]} appears twice')
            seen.add(item['code'])
        items.append(item)
    return items, [h for h in head if h not in keys]
