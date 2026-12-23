# SPDX-FileCopyrightText: 2026 Leelsey
# SPDX-License-Identifier: MIT

"""Render a snapshot into report.docx from a Word template.

The template only places content: it holds docxtpl (Jinja2) tags such as {{ run.engagement }} and {{p blocks.findings }}.
Everything this module writes into the document (headings, body text, code, tables, severity colours) uses the
styles defined in STYLES below. Those styles are written into every rendered document and replace any style of the
same id the template already has, so the report looks the same whatever state the template's own styles are in.

Untrusted text stays inert: Jinja2 runs sandboxed with autoescape on, every value is XML-escaped, and the blocks build
their XML from escaped text only. Rendering is deterministic: the same snapshot and template give the same bytes."""

import copy
import io
import re
import unicodedata
import zipfile
from datetime import UTC, datetime
from functools import cache
from urllib.parse import parse_qsl, urlsplit
from zoneinfo import ZoneInfo

from docx import Document
from docx.shared import Mm
from docxtpl import DocxTemplate
from jinja2 import TemplateError, Undefined
from jinja2.sandbox import SandboxedEnvironment
from django.conf import settings
from lxml import etree
from markupsafe import Markup, escape

from .inputs import FIELDS, image_size
from .snapshot import (EVIDENCE_POINTER, PARTS, TIME_FORMAT, UNKNOWN, ReportError, _rank, block_label as _block_label,
                       is_pointer as _is_pointer)

MAX_DOCX_BYTES = 32 << 20
ZIP_TIME = (1980, 1, 1, 0, 0, 0)

# Fonts and colours of everything the code writes. Change them here, not in the template.
FONT = 'Malgun Gothic'  # every font in the report; body text is 10 pt
FONT_EAST_ASIA = 'Malgun Gothic'
FONT_CODE = FONT
ACCENT = '1F3864'
BORDER = 'BFBFBF'
LABEL_FILL = 'F2F2F2'
SEVERITY_COLOURS = {'critical': '7B0000', 'high': 'C00000', 'medium': 'E26B0A', 'low': '2E75B6'}
SEVERITY_OTHER = '7F7F7F'
INPUT_NEEDED = 'C00000'
TOTAL_FILL = '404040'
INPUT_NEEDED_FILL = 'FFF2CC'

# The cover. Sizes in centimetres; a logo keeps its aspect ratio and is scaled down if it would be taller than the
# slot, so a tall logo cannot push the title off the page.
COVER_ACCENT = '254B80'
COVER_FONT = 'Malgun Gothic Semilight'
COVER_INDENT = 160  # twentieths of a point: logo, title and date line up slightly inside the rules
CLIENT_LOGO = (5.0, 3.0)  # exactly 5 cm wide; the height follows the picture
PERFORMER_LOGO = (5.0, 3.0)  # exactly 5 cm wide; the height follows the picture
PERFORMER_TOP_MM = 225  # from the top of the page
HEADER_LOGO = (3.6, 1.4)  # the client logo in the page header: width, maximum height
PERFORMER_HEADER_LOGO = (3.96, 1.54)  # the performer's, 10% larger
HEADER_TAG = '{{pblocks.header}}'  # a header paragraph holding only this tag receives the page header
HEADER_SLOT = 'ABHEADERSLOT'
VERSION_LABEL = 'V1.0'
TARGET_KIND = 'WEB'  # the 구분 column of the target table

W = 'http://schemas.openxmlformats.org/wordprocessingml/2006/main'
_INVALID_XML = re.compile('[^\t\n\r\u0020-\ud7ff\ue000-\ufffd\U00010000-\U0010ffff]')


def _fonts(ascii_font, east_asia=FONT_EAST_ASIA):
    return f'<w:rFonts w:ascii="{ascii_font}" w:hAnsi="{ascii_font}" w:cs="{ascii_font}" w:eastAsia="{east_asia}"/>'


def _box(colour, size=4):
    return ''.join(f'<w:{side} w:val="single" w:sz="{size}" w:space="4" w:color="{colour}"/>'
                   for side in ('top', 'left', 'bottom', 'right'))


# (style id, display name, type, pPr, rPr). Sizes are in half-points, spacing and indents in twentieths of a point.
STYLES = (
    ('ABTitle', 'Artexboard Title', 'paragraph',
     '<w:keepNext/><w:spacing w:before="0" w:after="240"/>',
     f'{_fonts(FONT)}<w:b/><w:color w:val="{ACCENT}"/><w:sz w:val="44"/><w:szCs w:val="44"/>'),
    ('ABHeading1', 'Artexboard Heading 1', 'paragraph',
     '<w:keepNext/><w:keepLines/><w:pageBreakBefore/><w:spacing w:before="0" w:after="120"/><w:outlineLvl w:val="0"/>',
     f'{_fonts(FONT)}<w:b/><w:sz w:val="36"/><w:szCs w:val="36"/>'),
    ('ABHeading2', 'Artexboard Heading 2', 'paragraph',
     '<w:keepNext/><w:keepLines/><w:spacing w:before="280" w:after="80"/><w:outlineLvl w:val="1"/>',
     f'{_fonts(FONT)}<w:b/><w:sz w:val="28"/><w:szCs w:val="28"/>'),
    ('ABHeading3', 'Artexboard Heading 3', 'paragraph',
     '<w:keepNext/><w:keepLines/><w:spacing w:before="200" w:after="60"/><w:outlineLvl w:val="2"/>',
     f'{_fonts(FONT)}<w:b/><w:sz w:val="24"/><w:szCs w:val="24"/>'),
    ('ABHeadingMinor', 'Artexboard Minor Heading', 'paragraph',
     '<w:keepNext/><w:keepLines/><w:spacing w:before="160" w:after="40"/>',
     f'{_fonts(FONT)}<w:b/><w:sz w:val="22"/><w:szCs w:val="22"/>'),
    ('ABBody', 'Artexboard Body', 'paragraph',
     '<w:autoSpaceDE w:val="0"/><w:autoSpaceDN w:val="0"/><w:spacing w:before="0" w:after="120" w:line="276" w:lineRule="auto"/>',
     f'{_fonts(FONT)}<w:sz w:val="20"/><w:szCs w:val="20"/>'),
    ('ABBullet', 'Artexboard Bullet', 'paragraph',
     '<w:autoSpaceDE w:val="0"/><w:autoSpaceDN w:val="0"/><w:spacing w:before="0" w:after="60" w:line="276" w:lineRule="auto"/><w:ind w:left="680" w:hanging="280"/>',
     f'{_fonts(FONT)}<w:sz w:val="20"/><w:szCs w:val="20"/>'),
    ('ABCode', 'Artexboard Code', 'paragraph',
     f'<w:pBdr>{_box("D0D0D0")}</w:pBdr><w:shd w:val="clear" w:color="auto" w:fill="F3F3F3"/>'
     '<w:spacing w:before="0" w:after="0" w:line="240" w:lineRule="auto"/><w:ind w:left="113" w:right="113"/>',
     f'{_fonts(FONT_CODE)}<w:noProof/><w:sz w:val="20"/><w:szCs w:val="20"/>'),
    ('ABBoxText', 'Artexboard Box Text', 'paragraph',
     '<w:spacing w:before="0" w:after="0" w:line="240" w:lineRule="auto"/>',
     f'{_fonts(FONT_CODE)}<w:noProof/><w:sz w:val="20"/><w:szCs w:val="20"/>'),
    ('ABNotice', 'Artexboard Notice', 'paragraph',
     f'<w:pBdr>{_box("C00000", 8)}</w:pBdr><w:shd w:val="clear" w:color="auto" w:fill="FDECEA"/>'
     '<w:spacing w:before="0" w:after="0"/><w:ind w:left="113" w:right="113"/>',
     f'{_fonts(FONT)}<w:color w:val="C00000"/><w:sz w:val="20"/><w:szCs w:val="20"/>'),
    ('ABTableText', 'Artexboard Table Text', 'paragraph',
     '<w:spacing w:before="0" w:after="0"/>',
     f'{_fonts(FONT)}<w:sz w:val="20"/><w:szCs w:val="20"/>'),
    ('ABTableHeader', 'Artexboard Table Header', 'paragraph',
     '<w:keepNext/><w:spacing w:before="0" w:after="0"/>',
     f'{_fonts(FONT)}<w:b/><w:color w:val="FFFFFF"/><w:sz w:val="20"/><w:szCs w:val="20"/>'),
    ('ABNote', 'Artexboard Note', 'paragraph',
     '<w:spacing w:before="240" w:after="0"/>',
     f'{_fonts(FONT)}<w:i/><w:color w:val="595959"/><w:sz w:val="20"/><w:szCs w:val="20"/>'),
    ('ABCoverRule', 'Artexboard Cover Rule', 'paragraph',
     f'<w:pBdr><w:bottom w:val="single" w:sz="24" w:space="1" w:color="{COVER_ACCENT}"/></w:pBdr>'
     '<w:spacing w:before="0" w:after="0" w:line="240" w:lineRule="auto"/>',
     '<w:sz w:val="4"/><w:szCs w:val="4"/>'),
    ('ABCoverTitle', 'Artexboard Cover Title', 'paragraph',
     f'<w:spacing w:before="0" w:after="0" w:line="780" w:lineRule="exact"/>'
     f'<w:ind w:left="{COVER_INDENT}"/>',
     f'{_fonts(COVER_FONT, COVER_FONT)}<w:color w:val="{COVER_ACCENT}"/><w:spacing w:val="-30"/>'
     '<w:sz w:val="56"/><w:szCs w:val="56"/>'),
    ('ABCoverDate', 'Artexboard Cover Date', 'paragraph',
     f'<w:spacing w:before="0" w:after="0"/><w:ind w:left="{COVER_INDENT}"/>',
     f'{_fonts(FONT_EAST_ASIA)}<w:sz w:val="22"/><w:szCs w:val="22"/>'),
    ('ABHeaderText', 'Artexboard Page Header Text', 'paragraph',
     '<w:spacing w:before="0" w:after="0" w:line="240" w:lineRule="auto"/><w:jc w:val="center"/>',
     f'{_fonts(FONT_EAST_ASIA)}<w:sz w:val="20"/><w:szCs w:val="20"/>'),
    ('ABFooter', 'Artexboard Page Footer', 'paragraph',
     f'<w:pBdr><w:top w:val="single" w:sz="18" w:space="2" w:color="{ACCENT}"/></w:pBdr>'
     '<w:spacing w:before="0" w:after="0"/><w:jc w:val="center"/>',
     f'{_fonts(FONT_EAST_ASIA)}<w:sz w:val="20"/><w:szCs w:val="20"/>'),
    ('ABTocTitle', 'Artexboard Contents Title', 'paragraph',
     '<w:keepNext/><w:spacing w:before="240" w:after="240"/><w:jc w:val="center"/>',
     f'{_fonts(FONT_EAST_ASIA)}<w:b/><w:color w:val="{COVER_ACCENT}"/><w:spacing w:val="40"/>'
     '<w:sz w:val="40"/><w:szCs w:val="40"/>'),
    ('TOC1', 'toc 1', 'paragraph',
     f'<w:tabs><w:tab w:val="right" w:leader="dot" w:pos="{9638}"/></w:tabs><w:spacing w:before="60" w:after="20"/>',
     f'{_fonts(FONT_EAST_ASIA)}<w:b/><w:sz w:val="20"/><w:szCs w:val="20"/>'),
    ('TOC2', 'toc 2', 'paragraph',
     f'<w:tabs><w:tab w:val="right" w:leader="dot" w:pos="{9638}"/></w:tabs><w:spacing w:before="0" w:after="20"/>'
     '<w:ind w:left="240"/>',
     f'{_fonts(FONT_EAST_ASIA)}<w:sz w:val="20"/><w:szCs w:val="20"/>'),
    ('TOC3', 'toc 3', 'paragraph',
     f'<w:tabs><w:tab w:val="right" w:leader="dot" w:pos="{9638}"/></w:tabs><w:spacing w:before="0" w:after="20"/>'
     '<w:ind w:left="480"/>',
     f'{_fonts(FONT_EAST_ASIA)}<w:sz w:val="20"/><w:szCs w:val="20"/>'),
    ('ABDash', 'Artexboard Dash Heading', 'paragraph',
     '<w:keepNext/><w:spacing w:before="200" w:after="80"/><w:ind w:left="120"/>',
     f'{_fonts(FONT)}<w:b/><w:sz w:val="24"/><w:szCs w:val="24"/>'),
    ('ABCaption', 'Artexboard Table Caption', 'paragraph',
     '<w:keepNext/><w:spacing w:before="160" w:after="60"/><w:jc w:val="center"/>',
     f'{_fonts(FONT)}<w:sz w:val="20"/><w:szCs w:val="20"/>'),
    ('ABTableHead', 'Artexboard Table Column Head', 'paragraph',
     '<w:keepNext/><w:spacing w:before="0" w:after="0"/><w:jc w:val="center"/>',
     f'{_fonts(FONT)}<w:b/><w:color w:val="{COVER_ACCENT}"/><w:sz w:val="20"/><w:szCs w:val="20"/>'),
    ('ABTableHeadWhite', 'Artexboard Table Column Head White', 'paragraph',
     '<w:keepNext/><w:spacing w:before="0" w:after="0"/><w:jc w:val="center"/>',
     f'{_fonts(FONT)}<w:b/><w:color w:val="FFFFFF"/><w:sz w:val="20"/><w:szCs w:val="20"/>'),
    ('ABTableCentre', 'Artexboard Table Centred Text', 'paragraph',
     '<w:spacing w:before="0" w:after="0"/><w:jc w:val="center"/>',
     f'{_fonts(FONT)}<w:sz w:val="20"/><w:szCs w:val="20"/>'),
    ('ABSmallText', 'Artexboard Small Table Text', 'paragraph',
     '<w:spacing w:before="0" w:after="0"/>',
     f'{_fonts(FONT)}<w:sz w:val="18"/><w:szCs w:val="18"/>'),
    ('ABSmallerText', 'Artexboard Smaller Table Text', 'paragraph',
     '<w:spacing w:before="0" w:after="0"/>',
     f'{_fonts(FONT)}<w:sz w:val="16"/><w:szCs w:val="16"/>'),
    ('ABSmallCentre', 'Artexboard Small Table Centred Text', 'paragraph',
     '<w:spacing w:before="0" w:after="0"/><w:jc w:val="center"/>',
     f'{_fonts(FONT)}<w:sz w:val="18"/><w:szCs w:val="18"/>'),
    ('ABSmallHead', 'Artexboard Small Table Column Head', 'paragraph',
     '<w:keepNext/><w:spacing w:before="0" w:after="0"/><w:jc w:val="center"/>',
     f'{_fonts(FONT)}<w:b/><w:color w:val="{COVER_ACCENT}"/><w:sz w:val="18"/><w:szCs w:val="18"/>'),
    ('ABSlot', 'Artexboard Image Slot', 'paragraph',
     '<w:spacing w:before="0" w:after="0" w:line="240" w:lineRule="auto"/>',
     f'{_fonts(FONT_EAST_ASIA)}<w:sz w:val="18"/><w:szCs w:val="18"/>'),
    ('ABInputNeeded', 'Artexboard Input Needed', 'paragraph',
     '<w:spacing w:before="0" w:after="0"/><w:jc w:val="center"/>',
     f'{_fonts(FONT_EAST_ASIA)}<w:b/><w:color w:val="{INPUT_NEEDED}"/><w:sz w:val="18"/><w:szCs w:val="18"/>'),
    ('ABInputNeededChar', 'Artexboard Input Needed Text', 'character', '',
     f'<w:color w:val="{INPUT_NEEDED}"/><w:highlight w:val="yellow"/>'),
    ('ABCodeChar', 'Artexboard Inline Code', 'character', '',
     f'{_fonts(FONT_CODE)}<w:noProof/><w:sz w:val="20"/><w:szCs w:val="20"/>'),
    ('ABTable', 'Artexboard Table', 'table', '', ''),
)
_TABLE_STYLE_EXTRA = (
    '<w:tblPr><w:tblBorders>'
    + ''.join(f'<w:{s} w:val="single" w:sz="4" w:space="0" w:color="{BORDER}"/>'
              for s in ('top', 'left', 'bottom', 'right', 'insideH', 'insideV'))
    + '</w:tblBorders><w:tblCellMar><w:top w:w="40" w:type="dxa"/><w:left w:w="100" w:type="dxa"/>'
    '<w:bottom w:w="40" w:type="dxa"/><w:right w:w="100" w:type="dxa"/></w:tblCellMar></w:tblPr>'
)


def _style_xml(sid, name, kind, ppr, rpr):
    # Word's own contents styles ("toc 1") are built in: flagged as custom, Word would ignore them.
    custom = '' if sid.startswith('TOC') else ' w:customStyle="1"'
    parts = [f'<w:style xmlns:w="{W}" w:type="{kind}"{custom} w:styleId="{sid}"><w:name w:val="{name}"/>']
    if kind == 'paragraph':
        parts.append('<w:qFormat/>')
    if ppr:
        parts.append(f'<w:pPr>{ppr}</w:pPr>')
    if rpr:
        parts.append(f'<w:rPr>{rpr}</w:rPr>')
    if kind == 'table':
        parts.append(_TABLE_STYLE_EXTRA)
    parts.append('</w:style>')
    return ''.join(parts)


def apply_styles(document):
    """Write STYLES into the document, replacing any style with the same id or name."""
    root = document.styles.element
    ids = {s[0] for s in STYLES}
    names = {s[1] for s in STYLES}
    for el in list(root.findall(f'{{{W}}}style')):
        name = el.find(f'{{{W}}}name')
        if el.get(f'{{{W}}}styleId') in ids or (name is not None and name.get(f'{{{W}}}val') in names):
            root.remove(el)
    for spec in STYLES:
        root.append(etree.fromstring(_style_xml(*spec)))


# Building blocks. Every piece of text goes through _t, which escapes it.

def _text(s):
    s = _INVALID_XML.sub('\ufffd', str(s))
    # Braces are escaped too, so docxtpl's own post-processing of {_{ and similar never touches untrusted text.
    return str(escape(s)).replace('{', '&#123;').replace('}', '&#125;')


def _run(s, rpr=''):
    """Runs for s: tabs become tab elements and line breaks become breaks."""
    out = []
    for i, line in enumerate(str(s).replace('\r\n', '\n').replace('\r', '\n').split('\n')):
        if i:
            out.append('<w:br/>')
        for j, piece in enumerate(line.split('\t')):
            if j:
                out.append('<w:tab/>')
            if piece:
                out.append(f'<w:t xml:space="preserve">{_text(piece)}</w:t>')
    return f'<w:r>{f"<w:rPr>{rpr}</w:rPr>" if rpr else ""}{"".join(out)}</w:r>'


def _bold(s):
    return _run(s, '<w:b/>')


def _code(s):
    return _run(s if str(s) else '–', '<w:rStyle w:val="ABCodeChar"/>')


def _para(style, *runs, extra_ppr=''):
    return f'<w:p><w:pPr><w:pStyle w:val="{style}"/>{extra_ppr}</w:pPr>{"".join(runs)}</w:p>'


def _cell(content, width, fill='', header=False):
    shd = f'<w:shd w:val="clear" w:color="auto" w:fill="{fill}"/>' if fill else ''
    if isinstance(content, str) and content.startswith('<w:r'):
        content = _para('ABTableHeader' if header else 'ABTableText', content)
    return f'<w:tc><w:tcPr><w:tcW w:w="{width}" w:type="dxa"/>{shd}</w:tcPr>{content}</w:tc>'


def _table(widths, rows, header=None):
    """rows are lists of (runs XML, fill) or runs XML; header is a list of (label, fill)."""
    grid = ''.join(f'<w:gridCol w:w="{w}"/>' for w in widths)
    out = [f'<w:tbl><w:tblPr><w:tblStyle w:val="ABTable"/><w:tblW w:w="{sum(widths)}" w:type="dxa"/>'
           f'<w:tblLayout w:type="fixed"/><w:tblLook w:val="0020" w:firstRow="1" w:firstColumn="0" w:lastRow="0" '
           f'w:lastColumn="0" w:noHBand="1" w:noVBand="1"/></w:tblPr><w:tblGrid>{grid}</w:tblGrid>']
    if header:
        cells = ''.join(_cell(_run(label), w, fill or ACCENT, True) for (label, fill), w in zip(header, widths))
        out.append(f'<w:tr><w:trPr><w:cantSplit/><w:tblHeader/></w:trPr>{cells}</w:tr>')
    for row in rows:
        cells = []
        for c, w in zip(row, widths):
            content, fill = c if isinstance(c, tuple) else (c, '')
            # Dark fills (severity colours) take white header text; the light label fill keeps dark text.
            cells.append(_cell(content, w, fill, header=bool(fill) and fill != LABEL_FILL))
        out.append(f'<w:tr><w:trPr><w:cantSplit/></w:trPr>{"".join(cells)}</w:tr>')
    out.append('</w:tbl>')
    # A paragraph after a table keeps two adjacent tables from merging into one.
    out.append(_para('ABTableText'))
    return ''.join(out)


def severity_colour(sev):
    return SEVERITY_COLOURS.get(sev, SEVERITY_OTHER)


def _severity_cell(sev):
    return (_run(sev or 'unrated'), severity_colour(sev))


class Block:
    """Paragraphs and tables ready to drop in with {{p ... }}: they replace the paragraph that holds the tag."""

    def __init__(self, xml):
        self.xml = xml

    def __html__(self):
        return self.xml

    __str__ = __html__

    def __bool__(self):
        return bool(self.xml)

    def __add__(self, other):
        return Block(self.xml + other.xml)


TEXT_WIDTH = 9638  # A4 with 2 cm margins, in twentieths of a point


_PII = (
    (re.compile(r'(?<!\d)(\d{6})-?([1-4])\d{6}(?!\d)'), r'\1-\2******'),  # 주민등록번호
    (re.compile(r'(?<!\d)(\d{4})[- ]?\d{4}[- ]?\d{4}[- ]?(\d{4})(?!\d)'), r'\1-****-****-\2'),  # card number
    (re.compile(r'(?<!\d)(01[016-9])[-. ]?\d{3,4}[-. ]?(\d{4})(?!\d)'), r'\1-****-\2'),  # mobile number
    (re.compile(r'(?<![\w.+-])([\w.+-]{1,2})[\w.+-]*@([\w-]+(?:\.[\w-]+)+)'), r'\1***@\2'),  # e-mail address
)


def mask_pii(text):
    """text with personal data partly hidden: the middle of a resident registration number, card number and
    mobile number, and all but the first two characters of an e-mail address's name. Used on evidence and PoC."""
    for pattern, repl in _PII:
        text = pattern.sub(repl, text)
    return text


PAYLOAD = '<w:b/><w:color w:val="C00000"/>'
_PAYLOAD = re.compile(r'\*\*(.+?)\*\*')


def _marked(text, marks, mask=False):
    """Runs for text. With marks, a **span** is the payload and is set in bold red; otherwise nothing is markup.
    With mask, personal data is partly hidden (after the payload marks are read, as the mask itself uses *)."""
    hide = mask_pii if mask else (lambda t: t)
    if not marks:
        return _run(hide(text))
    out, last = [], 0
    for m in _PAYLOAD.finditer(text):
        if m.start() > last:
            out.append(_run(hide(text[last:m.start()])))
        out.append(_run(hide(m.group(1)), PAYLOAD))
        last = m.end()
    out.append(_run(hide(text[last:])))
    return ''.join(out)


_INLINE = re.compile(r'(\*\*.+?\*\*|`[^`\n]+`|(?<![\w*])\*(?![\s*])[^*\n]+?(?<![\s*])\*(?![\w*]))')
_LINK = re.compile(r'\[([^\]\n]+)\]\(([^)\s]+)\)')


def _inline(text, mask=False, base=''):
    """Runs for a line of ARTEX's Markdown: **bold**, *italic* and `code` are applied, a [link](url) reads 'link (url)'
    and no other markup is interpreted. base is added to every run (the bold of a table header, say)."""
    hide = mask_pii if mask else (lambda t: t)
    text = _LINK.sub(lambda m: f'{m.group(1)} ({m.group(2)})', text)
    out = []
    for piece in _INLINE.split(text):
        if not piece:
            continue
        if piece.startswith('**') and piece.endswith('**') and len(piece) > 4:
            out.append(_run(hide(piece[2:-2]), base + '<w:b/>'))
        elif piece.startswith('`') and piece.endswith('`') and len(piece) > 2:
            out.append(_run(hide(piece[1:-1]), base + '<w:rStyle w:val="ABCodeChar"/>'))
        elif piece.startswith('*') and piece.endswith('*') and len(piece) > 2:
            out.append(_run(hide(piece[1:-1]), base + '<w:i/>'))
        else:
            out.append(_run(hide(piece), base))
    return ''.join(out)


_TABLE_RULE = re.compile(r'^\|?\s*:?-{2,}:?\s*(\|\s*:?-{2,}:?\s*)*\|?$')


def _table_cells(line):
    return [c.strip() for c in line.strip().strip('|').split('|')]


def _md_table(rows, mask=False, width=TEXT_WIDTH - 200, plain=False, style='ABTableText'):
    """A Markdown table as a Word table: the first row is the header, in bold on grey (plain: in bold, without the
    fill, so only the rules show)."""
    cols = max(len(r) for r in rows)
    rows = [r + [''] * (cols - len(r)) for r in rows]
    widths = [width // cols] * cols
    widths[-1] += width - sum(widths)
    line = f'<w:{{}} w:val="single" w:sz="4" w:space="0" w:color="{BORDER}"/>'
    out = [f'<w:tbl><w:tblPr><w:tblW w:w="{width}" w:type="dxa"/><w:tblInd w:w="0" w:type="dxa"/><w:tblBorders>'
           + ''.join(line.format(side) for side in ('top', 'left', 'bottom', 'right', 'insideH', 'insideV'))
           + '</w:tblBorders><w:tblLayout w:type="fixed"/><w:tblCellMar><w:top w:w="40" w:type="dxa"/>'
           '<w:left w:w="80" w:type="dxa"/><w:bottom w:w="40" w:type="dxa"/><w:right w:w="80" w:type="dxa"/>'
           '</w:tblCellMar></w:tblPr><w:tblGrid>' + ''.join(f'<w:gridCol w:w="{w}"/>' for w in widths) + '</w:tblGrid>']
    for n, r in enumerate(rows):
        fill = '' if plain or n else LABEL_FILL
        cells = [(_inline(c, mask, '<w:b/>' if n == 0 else ''), '', fill) for c in r]
        out.append('<w:tr><w:trPr><w:cantSplit/></w:trPr>' + _cells_row(widths, cells, [style] * cols) + '</w:tr>')
    return ''.join(out) + '</w:tbl>'


def _prose(text, fallback='', marks=False, mask=False, markdown=True):
    """ARTEX's Markdown as paragraphs. Fenced code becomes code paragraphs (with marks, a **payload** in bold red).
    With markdown (the default) headings become bold lines, tables become Word tables, **bold**, *italic*, `code`
    and [links](url) are applied and list items become bullets; without it every line keeps its text as written and
    only fenced code and list items are recognised."""
    out, para, fence = [], [], ''
    lines = (text or '').replace('\r\n', '\n').split('\n')
    runs = (lambda t: _inline(t, mask)) if markdown else (lambda t: _marked(t, False, mask))

    def flush():
        if para:
            out.append(_para('ABBody', runs('\n'.join(para))))
            para.clear()

    n = 0
    while n < len(lines):
        line = lines[n]
        n += 1
        trimmed = line.strip()
        if fence:
            if trimmed.startswith(fence):
                fence = ''
                continue
            out.append(_para('ABCode', _marked(line, marks, mask) if line else ''))
            continue
        if trimmed.startswith('```') or trimmed.startswith('~~~'):
            flush()
            fence = trimmed[:3]
            continue
        if markdown and trimmed.startswith('|') and n < len(lines) and _TABLE_RULE.match(lines[n].strip()):
            flush()
            rows = [_table_cells(trimmed)]
            n += 1
            while n < len(lines) and lines[n].strip().startswith('|'):
                rows.append(_table_cells(lines[n]))
                n += 1
            out.append(_md_table(rows, mask))
            continue
        if not trimmed:
            flush()
        elif markdown and re.match(r'#{1,6}\s+\S', trimmed):
            flush()
            out.append(_para('ABBody', _inline(re.sub(r'^#+\s+|\s+#+$', '', trimmed), mask, '<w:b/>')))
        elif markdown and re.match(r'^([-*_])(\s*\1){2,}$', trimmed):
            flush()  # a horizontal rule
        elif markdown and trimmed.startswith('>'):
            para.append(trimmed.lstrip('>').strip())
        elif trimmed[:2] in ('- ', '* ', '+ '):
            flush()
            out.append(_para('ABBullet', _run('•\t') + runs(trimmed[2:])))
        else:
            para.append(line)
    flush()
    if out and out[-1].endswith('</w:tbl>'):
        out.append(_para('ABTableText'))  # a table cell, like any other, ends with a paragraph
    return ''.join(out) or (_para('ABBody', _run(fallback, '<w:i/>')) if fallback else _para('ABBody'))


def _bullet(*runs):
    return _para('ABBullet', _run('•\t'), *runs)


def draft_notice(s):
    if not s.get('draft'):
        return ''
    lines = [_para('ABNotice', _bold('DRAFT: not for release.'), _run(' The quality gate did not pass:'))]
    lines += [_para('ABNotice', _run('•\t' + g)) for g in s.get('gate_failures', [])]
    return ''.join(lines) + _para('ABBody')


def overview(s, data_sha256):
    r = s['run']
    rows = [
        ('점검 대상', _code(r['base_url'])),
        ('대상 호스트', ''.join(_code(h) + (_run(', ') if i < len(r['hosts']) - 1 else '')
                          for i, h in enumerate(r['hosts'])) or _run('–')),
        ('점검 일정', _run(schedule(r))),
        ('점검 프로파일', _code(r['profile'])),
        ('프로젝트', _code(r['engagement'])),
        ('점검 실행', _code(r['key']) + _run(', ARTEX task ') + _code(r['task_id']) + _run(', ARTEX ')
         + _code(r['artex_version'])),
        ('데이터 해시', _code(data_sha256)),
    ]
    return _table([2400, TEXT_WIDTH - 2400], [[(_bold(k), LABEL_FILL), v] for k, v in rows])


def _underlined(text):
    return _run(text, '<w:b/><w:u w:val="single"/>')


def _summary_heading():
    return _para('ABDash', _run('■', '<w:sz w:val="14"/><w:szCs w:val="14"/>'), _run('  총평'))


def followup_rows(s):
    """The rows of the follow-up table, one per finding compared with the baseline: (label, severity, ARTEX name,
    result) with the result 'new', 'open' (still there) or 'fixed'. New and still-open findings carry the checklist
    item chosen for them; a fixed one the item it had in the baseline's report, when that is known."""
    ch = s.get('changes')
    if not ch:
        return []
    items = dict(zip((f['id'] for f in s['findings']), finding_items(s)))
    rows = []
    for key, result in (('new', 'new'), ('persisting', 'open'), ('resolved', 'fixed')):
        for ref in ch[key]:
            rows.append([(items.get(ref['id']) or OTHER) if key != 'resolved' else ref.get('item'), ref['severity'], ref['name'],
                         result])
    # An item several rows share is numbered (1), (2), as in [표 3].
    bases = [r[0] for r in rows]
    seen, out = {}, []
    for r in rows:
        base = r[0]
        if base:
            seen[base] = seen.get(base, 0) + 1
            r = [f'{base} ({seen[base]})' if bases.count(base) > 1 else base, *r[1:]]
        out.append(r)
    return out


FOLLOWUP = {'new': ('취약', 'C00000'), 'open': ('미조치', 'E26B0A'), 'fixed': ('조치\n완료', '0070C0')}


def followup_table(s):
    """[표 4]: like [표 3], with 점검결과 in place of 정보유출: 취약 for a finding that is new since the baseline,
    미조치 for one that is still there and 조치완료 for one that has been fixed."""
    site, _ = _input_runs(s, 'site_name')
    widths = [1300, 1000, 2500, 0, 900]  # 점검결과 is narrow so that the two text columns get the room
    widths[3] = TEXT_WIDTH - sum(widths)
    styles = ['ABTableCentre', 'ABTableHeadWhite', 'ABTableCentre', 'ABTableText', 'ABTableCentre']
    body = []
    for i, (label, severity, name, result) in enumerate(followup_rows(s)):
        word, colour = FOLLOWUP[result]
        body.append([(site, 'restart') if i == 0 else ('', 'cont'),
                     (_bold(severity.capitalize() if severity else '–'), '', severity_colour(severity)),
                     _run(label) if label else _run(name), _run(name),
                     _run(word, f'<w:b/><w:color w:val="{colour}"/>')])
    if not body:
        body.append([(site, 'restart'), _run('–'), _run('–'), _run('비교할 취약점이 없습니다.'), _run('-')])
    return _grid_table('[표 4] 요약', ['대상', '위험도', '발견된 취약점', '설명', '점검\n결과'], body, widths, styles,
                       heavy_bottom=True)


def followup(s):
    """V. 이행점검 결과 under '1. 요약': the severity counts of the compared findings, then [표 4]."""
    levels = ('critical', 'high', 'medium', 'low')
    counts = {k: 0 for k in levels}
    rows = followup_rows(s)
    for _, severity, _, result in rows:
        if result != 'fixed' and severity in counts:  # the counts are of what is still vulnerable
            counts[severity] += 1
    site, _ = _input_runs(s, 'site_name')
    new = sum(1 for r in rows if r[3] == 'new')
    fixed = sum(1 for r in rows if r[3] == 'fixed')
    sentence = [_run('『'), site, _run('』의 이전 취약점 점검 대비 ')]
    if new:
        sentence += [_underlined(f'{new}건의 신규 취약점'), _run('이 발견되었으며, ')]
    sentence += [_underlined(f'{fixed}건'), _run('이 이행조치 되었음.')]
    return (summary(s, counts) + _summary_heading() + _para('ABBody', *sentence) + followup_table(s))


def summary_text(s):
    """■ 총평: how many checklist items [표 3] lists (an item shared by several findings, (1), (2), counts once) and
    how many vulnerabilities were found."""
    site, _ = _input_runs(s, 'site_name')
    cl = s.get('checklist')
    tested = _underlined(f'{len({item or OTHER for item in finding_items(s)})}개 항목') if cl else _needed_run('checklist')
    return (_para('ABDash', _run('■', '<w:sz w:val="14"/><w:szCs w:val="14"/>'), _run('  총평'))
            + _para('ABBody', _run('『'), site, _run('』 웹 취약점 점검 결과 총 '), tested, _run('에서 '),
                    _underlined(f'{len(s["findings"])}개의 취약점'), _run('이 발견됨.')))


OTHER = '기타'  # what a finding is listed under when no checklist item was chosen for it


def in_item_order(snapshot):
    """A copy of the snapshot whose findings run by severity (the order they already have) and, within one severity,
    by the checklist item chosen for them, in the checklist's own order, those without an item last. Findings of one
    item keep their order, so they sit together and get (1), (2) and so on. Only the Word report reorders; the
    snapshot itself, and so the HTML and Markdown reports, is left as it is."""
    cl, choices = snapshot.get('checklist'), snapshot.get('choices') or {}
    count = len(cl['items']) if cl else 0

    def position(f):
        c = choices.get(f['id'])
        item = c['item'] if c and c['item'] is not None else None
        return item if item is not None and item < count else count

    ordered = sorted(snapshot['findings'], key=lambda f: (_rank(f['severity']), position(f)))
    out = copy.copy(snapshot)
    out['findings'] = ordered
    return out


def finding_items(s):
    """For each finding, the name of the checklist item the person chose for it, or None."""
    cl, choices = s.get('checklist'), s.get('choices') or {}
    out = []
    for f in s['findings']:
        c = choices.get(f['id'])
        item = cl['items'][c['item']] if cl and c and c['item'] is not None and c['item'] < len(cl['items']) else None
        out.append(item['name'] if item else None)
    return out


def finding_labels(s):
    """For each finding, the checklist item the person chose for it, or 기타 when none. The name of an item chosen for
    several findings of the report gets (1), (2) and so on after it, in the order of the findings."""
    bases = [base or OTHER for base in finding_items(s)]
    seen = {}
    labels = []
    for base in bases:
        seen[base] = seen.get(base, 0) + 1
        labels.append(f'{base} ({seen[base]})' if bases.count(base) > 1 else base)
    return labels


# The columns of [표 3], left to right.
SUMMARY_COLUMNS = ('target', 'severity', 'item', 'description', 'leak')


def leak_cell(choice):
    """정보유출: a red bold 취약 when the person ticked the finding as leaking another person's data, else a black -."""
    if choice and choice.get('leak'):
        return _run('취약', f'<w:b/><w:color w:val="{severity_colour("critical")}"/>')
    return _run('-')


def summary_table(s):
    """[표 3]: one row per finding: the checklist item it was assigned to, its severity in a coloured cell, ARTEX's
    description and whether it leaked another person's data."""
    site, _ = _input_runs(s, 'site_name')
    choices = s.get('choices') or {}
    labels = finding_labels(s)
    spec = {  # column: (header, width, paragraph style)
        'target': ('대상', 1300, 'ABTableCentre'),
        'item': ('발견된 취약점', 2500, 'ABTableCentre'),
        'severity': ('위험도', 1000, 'ABTableHeadWhite'),
        'description': ('설명', 0, 'ABTableText'),
        'leak': ('정보유출', 1000, 'ABTableCentre'),
    }
    cols = [spec[k] for k in SUMMARY_COLUMNS]
    widths = [c[1] for c in cols]
    widths[SUMMARY_COLUMNS.index('description')] = TEXT_WIDTH - sum(widths)
    body = []
    for i, (f, label) in enumerate(zip(s['findings'], labels)):
        cells = {
            'target': (site, 'restart') if i == 0 else ('', 'cont'),
            'item': _run(label),
            'severity': (_bold(f['severity'].capitalize() if f['severity'] else '–'), '', severity_colour(f['severity'])),
            'description': _run(f['name']),
            'leak': leak_cell(choices.get(f['id'])),
        }
        body.append([cells[k] for k in SUMMARY_COLUMNS])
    if not body:
        cells = {'target': (site, 'restart'), 'item': _run('–'), 'severity': _run('–'),
                 'description': _run('발견된 취약점이 없습니다.'), 'leak': _run('-')}
        body.append([cells[k] for k in SUMMARY_COLUMNS])
    return _grid_table('[표 3] 요약', [c[0] for c in cols], body, widths, [c[2] for c in cols], heavy_bottom=True)


def summary(s, c=None):
    """The finding counts by severity and their total, as one row of coloured cells."""
    c = c or s['counts']
    levels = ('critical', 'high', 'medium', 'low')
    cols = [(k.capitalize(), severity_colour(k), c[k]) for k in levels] + [('합계', TOTAL_FILL, sum(c[k] for k in levels))]
    width = TEXT_WIDTH // len(cols)
    widths = [width] * (len(cols) - 1) + [TEXT_WIDTH - width * (len(cols) - 1)]
    head = ''.join(f'<w:tc><w:tcPr><w:tcW w:w="{w}" w:type="dxa"/><w:shd w:val="clear" w:color="auto" w:fill="{fill}"/>'
                   f'<w:vAlign w:val="center"/></w:tcPr>{_para("ABTableHeadWhite", _run(label))}</w:tc>'
                   for w, (label, fill, _) in zip(widths, cols))
    body = ''.join(f'<w:tc><w:tcPr><w:tcW w:w="{w}" w:type="dxa"/><w:vAlign w:val="center"/></w:tcPr>'
                   f'{_para("ABTableCentre", _bold(str(n)))}</w:tc>' for w, (_, _, n) in zip(widths, cols))
    grid = ''.join(f'<w:gridCol w:w="{w}"/>' for w in widths)
    out = (f'<w:tbl><w:tblPr><w:tblStyle w:val="ABTable"/><w:tblW w:w="{TEXT_WIDTH}" w:type="dxa"/>'
           '<w:tblLayout w:type="fixed"/><w:tblLook w:val="0020" w:firstRow="1" w:lastRow="0" w:firstColumn="0" '
           f'w:lastColumn="0" w:noHBand="1" w:noVBand="1"/></w:tblPr><w:tblGrid>{grid}</w:tblGrid>'
           f'<w:tr><w:trPr><w:cantSplit/></w:trPr>{head}</w:tr><w:tr><w:trPr><w:cantSplit/></w:trPr>{body}</w:tr>'
           '</w:tbl>' + _para('ABTableText'))
    return out


def scope(s):
    r = s['run']
    out = [_para('ABBody', _run(
        'The assessment was run by ARTEX under the check profile above, with automatic approval off and new hosts '
        'held for operator approval. Every approval was decided by a person and recorded in the board\'s audit log.'
        + (f' The run was limited to {r["timeout_seconds"]} seconds.' if r.get('timeout_seconds') else '')))]
    out.append(_para('ABHeadingMinor', _run('Operator-approved scope')))
    for sc in r['scope']:
        out.append(_bullet(_code(sc['kind']), _run(' '), _code(sc['value']),
                           _run('' if sc['added'] else ' (not registered in ARTEX)')))
    if not r['scope']:
        out.append(_bullet(_run('none beyond the target hosts')))
    out.append(_para('ABHeadingMinor', _run('Goals')))
    for g in r.get('goals', []):
        runs = [_run('['), _code(g['state']), _run('] '), _run(g['text'])]
        if g.get('waiver_reason'):
            runs += [_run(' (waived: '), _run(g['waiver_reason']), _run(')')]
        out.append(_bullet(*runs))
    if not r.get('goals'):
        out.append(_bullet(_run('none recorded')))
    return ''.join(out)


def changes(s):
    ch = s.get('changes')
    if not ch:
        return ''
    rows = []
    for label, key in (('New', 'new'), ('Persisting', 'persisting'), ('Resolved', 'resolved')):
        for c in ch[key]:
            rows.append([_run(label), _severity_cell(c['severity']), _run(c['name'])])
    out = [_para('ABBody', _run(f'Compared with run {ch["baseline"]}: {len(ch["new"])} new, '
                                f'{len(ch["persisting"])} persisting, {len(ch["resolved"])} resolved.'))]
    if rows:
        out.append(_table([1600, 1400, TEXT_WIDTH - 3000], rows,
                          header=[('Change', ''), ('Severity', ''), ('Finding', '')]))
    return ''.join(out)


def finding(f, number):
    out = [_para('ABHeading3', _run(f'2.{number}. {f["name"]}'))]
    cvss = f['cvss_score'] + (f' ({f["cvss_vector"]})' if f.get('cvss_vector') else '')
    verification = f['verification'] + ('' if f['verified'] else ' (unverified)')
    cls = f['vulnclass'] + (f'; {", ".join(f["cwe"])}' if f.get('cwe') else '') \
        + (f'; {", ".join(f["owasp"])}' if f.get('owasp') else '') + f' ({f["class_source"]})'
    rows = [
        ('Severity', _severity_cell(f['severity'])),
        ('CVSS v3.1', _run(cvss)),
        ('Verification', _run(f'{verification}; proof-of-exploit level {f["poe_level"]}')),
        ('Class', _run(cls)),
        ('ARTEX finding', _code(f['id']) + _run(f', revision {f["revision"]}')),
    ]
    if f.get('triage_note'):
        rows.append(('Reviewer note', _run(f['triage_note'])))
    out.append(_table([2400, TEXT_WIDTH - 2400], [[(_bold(k), LABEL_FILL), v] for k, v in rows]))
    out.append(_para('ABHeadingMinor', _run('Summary')))
    out.append(_prose(f['summary'], '(empty)'))
    for sec in f['sections']:
        out.append(_para('ABHeadingMinor', _run(sec['title'])))
        out.append(_prose(sec['body'], '(empty)'))
    out.append(_para('ABHeadingMinor', _run('Evidence')))
    ev = f.get('evidence')
    if ev:
        note = f' ({ev["verify_note"]})' if ev.get('verify_note') else ''
        out.append(_bullet(_run('Package SHA-256 '), _code(ev['sha256']),
                           _run(f' ({_human_bytes(ev["size"])}, evidence version {ev["evidence_version"]}); '
                                f'offline verification: {ev["verify"]}{note}')))
    else:
        out.append(_bullet(_run('No evidence package.')))
    for b in f.get('bindings', []):
        out.append(_bullet(_run(f'{b["role"]}: {b["method"]} '), _code(b['url']),
                           _run(f' returned {b["status"]} (snapshot '), _code(b['snapshot_id']), _run(')')))
    if f.get('retests'):
        out.append(_para('ABHeadingMinor', _run('Retests')))
        for r in f['retests']:
            when = f', {r["finished"]}' if r.get('finished') else ''
            out.append(_bullet(_run(f'{r["verdict"]} ({r["status"]}{when}): {r["summary"]}')))
    return ''.join(out)


def findings(s):
    out = [finding(f, i) for i, f in enumerate(s['findings'], start=1)]
    return ''.join(out) or _para('ABBody', _run('No findings are included in this report.'))


def excluded(s):
    ex = s.get('excluded')
    if not ex:
        return ''
    return _table([1800, TEXT_WIDTH - 4600, 2800], [[_code(e['id']), _run(e['name']), _run(e['reason'])] for e in ex],
                  header=[('Finding', ''), ('Name', ''), ('Reason', '')])


def _human_bytes(n):
    for unit in ('B', 'KiB', 'MiB', 'GiB'):
        if n < 1024 or unit == 'GiB':
            return f'{n} {unit}' if unit == 'B' else f'{n:.1f} {unit}'
        n /= 1024
    return f'{n} B'


# The cover and the inputs a person supplies. A missing input is always shown as a marked placeholder.

EMU_PER_CM = 360000
TWIPS_PER_CM = 1440 / 2.54


# Per-finding choices: they are not in the snapshot's inputs, but a missing one is marked the same way.
CHOICE_LABELS = {}


def _needed_label(field):
    label, kind = FIELDS.get(field) or CHOICE_LABELS[field]
    return f'[{"이미지 필요" if kind == "image" else "입력 필요"}] {label}'


def _needed_run(field):
    return _run(_needed_label(field), '<w:rStyle w:val="ABInputNeededChar"/>')


def input_value(s, field):
    """An input for a plain {{ }} tag: its text, or the marked placeholder. The placeholder closes the tag's run and
    opens a plain one after it, as docxtpl's {{r }} does, so text after the tag in the same run loses its run
    formatting only while the input is missing."""
    value = (s.get('inputs') or {}).get(field, '')
    if value:
        return value
    return Markup(f'</w:t></w:r>{_needed_run(field)}<w:r><w:t xml:space="preserve">')


def _image_run(part, data, width_cm, max_height_cm):
    """An inline picture without a border, width_cm wide unless that would make it taller than max_height_cm.
    Returns the run and its height in twentieths of a point."""
    px_w, px_h = image_size(data)
    cx = int(width_cm * EMU_PER_CM)
    cy = int(cx * px_h / px_w)
    max_cy = int(max_height_cm * EMU_PER_CM)
    if cy > max_cy:
        cy, cx = max_cy, int(max_cy * px_w / px_h)
    inline = part.new_pic_inline(io.BytesIO(data), cx, cy)
    return f'<w:r><w:drawing>{etree.tostring(inline, encoding="unicode")}</w:drawing></w:r>', cy // 635


def image_slot(field, images, part, size, align='left', floating=''):
    """A one-cell table holding the logo, or, while it is missing, a dashed placeholder of the same size."""
    width_cm, height_cm = size
    w, h = round(width_cm * TWIPS_PER_CM), round(height_cm * TWIPS_PER_CM)
    data = images.get(field)
    if data and part is not None:
        run, _ = _image_run(part, data, width_cm, height_cm)
        para = _para('ABSlot', run, extra_ppr=f'<w:jc w:val="{align}"/>')
        borders, shd, rule = '', '', ''  # the row is as tall as the picture
    else:
        para = _para('ABInputNeeded', _run(f'{_needed_label(field)} · 가로 {width_cm:g}cm'))
        borders = '<w:tcBorders>' + ''.join(
            f'<w:{side} w:val="dashed" w:sz="8" w:space="0" w:color="{INPUT_NEEDED}"/>'
            for side in ('top', 'left', 'bottom', 'right')) + '</w:tcBorders>'
        shd = f'<w:shd w:val="clear" w:color="auto" w:fill="{INPUT_NEEDED_FILL}"/>'
        rule = 'exact'
    place = floating or f'<w:tblInd w:w="{COVER_INDENT}" w:type="dxa"/>'
    none = ''.join(f'<w:{side} w:val="nil"/>' for side in ('top', 'left', 'bottom', 'right', 'insideH', 'insideV'))
    zero = ''.join(f'<w:{side} w:w="0" w:type="dxa"/>' for side in ('top', 'left', 'bottom', 'right'))
    # tblpPr (floating) comes before tblW and tblInd after it, as the schema orders them.
    before, after = (place, '') if floating else ('', place)
    return (f'<w:tbl><w:tblPr>{before}<w:tblW w:w="{w}" w:type="dxa"/>{after}<w:tblBorders>{none}</w:tblBorders>'
            f'<w:tblLayout w:type="fixed"/><w:tblCellMar>{zero}</w:tblCellMar>'
            f'<w:tblLook w:val="0000" w:firstRow="0" w:lastRow="0" w:firstColumn="0" w:lastColumn="0" w:noHBand="1" '
            f'w:noVBand="1"/></w:tblPr><w:tblGrid><w:gridCol w:w="{w}"/></w:tblGrid>'
            f'<w:tr><w:trPr><w:cantSplit/>' + (f'<w:trHeight w:val="{h}" w:hRule="{rule}"/>' if rule else '') + '</w:trPr>'
            f'<w:tc><w:tcPr><w:tcW w:w="{w}" w:type="dxa"/>{borders}{shd}<w:vAlign w:val="center"/></w:tcPr>'
            f'{para}</w:tc></w:tr></w:tbl>')


def _local_time(text):
    """A snapshot time in the report time zone, or None."""
    try:
        return datetime.strptime(text or '', TIME_FORMAT).replace(tzinfo=UTC).astimezone(
            ZoneInfo(settings.REPORT_TIME_ZONE))
    except ValueError:
        return None


def inspection_date(r):
    """The month the assessment ended, for the cover and page header: 2026. 12. Year and month only, from the end of
    the run (its start if it has no end yet), in the report time zone."""
    t = _local_time(r.get('finished')) or _local_time(r.get('started'))
    return f'{t.year}. {t.month:02d}' if t else ''


def schedule(r):
    """Start and end of the run to the minute in the report time zone, or just the start while it has no end."""
    start, end = _local_time(r.get('started')), _local_time(r.get('finished'))
    if not start:
        return '–'
    fmt = '%Y-%m-%d %H:%M'
    label = settings.REPORT_TIME_ZONE
    return f'{start.strftime(fmt)} ~ {end.strftime(fmt)} ({label})' if end else f'{start.strftime(fmt)} ~ ({label})'


def _page_break():
    tiny = '<w:rPr><w:sz w:val="2"/><w:szCs w:val="2"/></w:rPr>'
    return (f'<w:p><w:pPr><w:spacing w:before="0" w:after="0" w:line="240" w:lineRule="auto"/>{tiny}</w:pPr>'
            f'<w:r>{tiny}<w:br w:type="page"/></w:r></w:p>')


def _em(text):
    """A rough width of text in ems: wide (Korean) characters 1, digits 0.58, capitals 0.62, other letters 0.5,
    spaces and punctuation about 0.3."""
    def width(c):
        if unicodedata.east_asian_width(c) in 'WF':
            return 1.0
        if c.isdigit():
            return 0.58
        if c.isupper():
            return 0.62
        if c.isalpha():
            return 0.5
        return 0.4 if c in '/_-~' else 0.3
    return sum(width(c) for c in text)


COVER_LINE_EM = 16.0  # what fits on one cover title line (28 pt in 17 cm, with the tight letter spacing)


def _input_runs(s, field):
    """A text input as a run, or its marked placeholder; and the text its width is judged by."""
    value = (s.get('inputs') or {}).get(field, '')
    return (_run(value), value) if value else (_needed_run(field), _needed_label(field))


def _cover_name(s):
    """The customer and the site as 'client site' on one line, or the client above the site when that is too long
    for one line."""
    client, client_text = _input_runs(s, 'client_name')
    site, site_text = _input_runs(s, 'site_name')
    first = '<w:spacing w:before="120" w:after="0" w:line="780" w:lineRule="exact"/>'
    if _em(client_text) + _em(' ') + _em(site_text) <= COVER_LINE_EM:
        return [_para('ABCoverTitle', client, _run(' '), site, extra_ppr=first)]
    return [_para('ABCoverTitle', client, extra_ppr=first), _para('ABCoverTitle', site)]


def cover(s, images, part):
    """The cover page: rules, client logo, site name and title, inspection date, and the performer logo near the
    bottom of the page. Ends with a page break."""
    performer_y = round(PERFORMER_TOP_MM / 10 * TWIPS_PER_CM)
    floating = (f'<w:tblpPr w:leftFromText="0" w:rightFromText="0" w:vertAnchor="page" w:horzAnchor="page" '
                f'w:tblpXSpec="center" w:tblpY="{performer_y}"/>')
    return ''.join([
        _para('ABCoverRule', extra_ppr='<w:spacing w:before="253" w:after="360"/>'),
        image_slot('client_logo', images, part, CLIENT_LOGO),
        *_cover_name(s),
        _para('ABCoverTitle', _run('취약점 점검 결과보고서')),
        _para('ABCoverRule', extra_ppr='<w:spacing w:before="160" w:after="0"/>'),
        _para('ABCoverDate', _run(inspection_date(s['run'])), extra_ppr='<w:spacing w:before="560" w:after="0"/>'),
        image_slot('performer_logo', images, part, PERFORMER_LOGO, align='center', floating=floating),
        _page_break(),
    ])


ROMAN = ('I', 'II', 'III', 'IV', 'V', 'VI', 'VII', 'VIII', 'IX', 'X')


def _hdr_cell(width, paragraph, *, span=1, vmerge='', edge=''):
    """A page-header table cell; edge holds its tcBorders and shd."""
    grid = f'<w:gridSpan w:val="{span}"/>' if span > 1 else ''
    merge = {'restart': '<w:vMerge w:val="restart"/>', 'cont': '<w:vMerge/>'}.get(vmerge, '')
    return (f'<w:tc><w:tcPr><w:tcW w:w="{width}" w:type="dxa"/>{grid}{merge}{edge}<w:vAlign w:val="center"/></w:tcPr>'
            f'{paragraph}</w:tc>')


def _logo_cell(field, images, part, width, vmerge):
    data = images.get(field)
    if data and part is not None:
        run, _ = _image_run(part, data, *(PERFORMER_HEADER_LOGO if field == 'performer_logo' else HEADER_LOGO))
        return _hdr_cell(width, _para('ABSlot', run, extra_ppr='<w:jc w:val="center"/>'), vmerge=vmerge)
    dashed = '<w:tcBorders>' + ''.join(
        f'<w:{side} w:val="dashed" w:sz="8" w:space="0" w:color="{INPUT_NEEDED}"/>'
        for side in ('top', 'left', 'bottom', 'right')) + '</w:tcBorders>'
    shd = f'<w:shd w:val="clear" w:color="auto" w:fill="{INPUT_NEEDED_FILL}"/>'
    return _hdr_cell(width, _para('ABInputNeeded', _run(_needed_label(field))), vmerge=vmerge, edge=dashed + shd)


def page_header(s, images, part):
    """The header of every page after the cover: client logo, site name, report title, version and date, and the
    performer logo, between two heavy rules. The logos are added to part, the header's own document part."""
    images = images or {}
    site = (s.get('inputs') or {}).get('site_name')

    def grey(*sides):
        return '<w:tcBorders>' + ''.join(f'<w:{side} w:val="single" w:sz="4" w:space="0" w:color="{BORDER}"/>'
                                         for side in sides) + '</w:tcBorders>'

    logo, mid = 2400, 2419
    title = _para('ABHeaderText', _run(site) if site else _needed_run('site_name'), '<w:r><w:br/></w:r>',
                  _run('웹 취약점 점검 결과보고서'))
    cell = lambda text: _para('ABHeaderText', _run(text))
    rows = [
        _logo_cell('client_logo', images, part, logo, 'restart')
        + _hdr_cell(mid * 2, title, span=2, edge=grey('left', 'right', 'bottom'))
        + _logo_cell('performer_logo', images, part, logo, 'restart'),
        _hdr_cell(logo, _para('ABSlot'), vmerge='cont')
        + _hdr_cell(mid, cell(VERSION_LABEL), edge=grey('left', 'right'))
        + _hdr_cell(mid, cell(inspection_date(s['run'])), edge=grey('right'))
        + _hdr_cell(logo, _para('ABSlot'), vmerge='cont'),
    ]
    none = ''.join(f'<w:{side} w:val="nil"/>' for side in ('left', 'right', 'insideH', 'insideV'))
    rule = ''.join(f'<w:{side} w:val="single" w:sz="18" w:space="0" w:color="{ACCENT}"/>' for side in ('top', 'bottom'))
    table = (f'<w:tbl><w:tblPr><w:tblW w:w="{TEXT_WIDTH}" w:type="dxa"/><w:tblInd w:w="60" w:type="dxa"/>'
             f'<w:tblBorders>{rule}{none}</w:tblBorders>'
             '<w:tblLayout w:type="fixed"/><w:tblCellMar><w:top w:w="30" w:type="dxa"/><w:left w:w="60" w:type="dxa"/>'
             '<w:bottom w:w="30" w:type="dxa"/><w:right w:w="60" w:type="dxa"/></w:tblCellMar>'
             '<w:tblLook w:val="0000" w:firstRow="0" w:lastRow="0" w:firstColumn="0" w:lastColumn="0" w:noHBand="1" '
             f'w:noVBand="1"/></w:tblPr><w:tblGrid><w:gridCol w:w="{logo}"/><w:gridCol w:w="{mid}"/>'
             f'<w:gridCol w:w="{mid}"/><w:gridCol w:w="{logo}"/></w:tblGrid>'
             + ''.join(f'<w:tr><w:trPr><w:cantSplit/><w:trHeight w:val="{height}" w:hRule="atLeast"/></w:trPr>{r}</w:tr>'
                       for r, height in zip(rows, (800, 420))) + '</w:tbl>')
    return table + _para('ABSlot', extra_ppr='<w:spacing w:before="0" w:after="0" w:line="40" w:lineRule="exact"/>')


def toc(heads, notice=''):
    """The contents page: a Word TOC field over the headings, pre-filled with the
    headings so it reads sensibly; its page numbers appear when a person updates the field in Word (F9)."""
    out = [notice, _para('ABTocTitle', _run('목 차'))]
    begin = ('<w:r><w:fldChar w:fldCharType="begin"/></w:r>'
             '<w:r><w:instrText xml:space="preserve"> TOC \\u \\h \\z </w:instrText></w:r>'
             '<w:r><w:fldChar w:fldCharType="separate"/></w:r>')
    end = '<w:r><w:fldChar w:fldCharType="end"/></w:r>'
    for i, (level, text) in enumerate(heads):
        runs = (begin if i == 0 else '') + _run(text) + (end if i == len(heads) - 1 else '')
        out.append(_para(f'TOC{level}', runs))
    if not heads:
        out.append(_para('TOC1', begin + end))
    return ''.join(out)


# Chapter IV: the target table and, for each finding, a table of what ARTEX reported.

def detail_labels(s):
    """The heading of each finding in chapter IV: its checklist item, or the ARTEX name while none is chosen."""
    return [label or f['name'] for f, label in zip(s['findings'], finding_labels(s))]


def _section(f, *titles):
    """The body of the first of ARTEX's report sections whose title is one of titles (case and spacing ignored)."""
    wanted = {x.lower() for x in titles}
    for sec in f.get('sections', []):
        if ' '.join(sec['title'].lower().split()) in wanted:
            return sec['body']
    return ''


_STEP = re.compile(r'^\s*(?:(?:step|단계|步骤)\s*(\d+)\s*[.):：]?|(\d+)\s*[.):：])\s*(.*)$', re.I)


MAX_SHAPE_LINES = 35    # about two thirds of a page
ROUNDED = True          # boxes are rounded shapes; False draws them as ruled paragraphs
BOX_FILL, BOX_LINE = 'F3F3F3', 'D0D0D0'
_shape_ids = iter(())


def _reset_shape_ids():
    """Number the shapes of one report from the start, so the same report always gives the same file."""
    global _shape_ids
    _shape_ids = iter(range(9000, 10 ** 6))


def _box_lines(text):
    """Markdown as (kind, text) lines for a box. Lines inside a fence are 'code' (a **payload** is set in bold red);
    the others are 'text' with their Markdown applied (headings are 'head'). A table is one ('table', rows) entry,
    drawn with its rules only."""
    out, fence, table = [], '', []

    def close_table():
        if table:
            out.append(('table', [row for row in table]))
            table.clear()

    lines = (text or '').replace('\r\n', '\n').split('\n')
    for line in lines:
        trimmed = line.strip()
        if not trimmed.startswith('|') or fence:
            close_table()
        if fence:
            if trimmed.startswith(fence):
                fence = ''
            else:
                out.append(('code', line))
        elif trimmed.startswith(('```', '~~~')):
            fence = trimmed[:3]
        elif re.match(r'#{1,6}\s+\S', trimmed):
            out.append(('head', re.sub(r'^#+\s+|\s+#+$', '', trimmed)))
        elif not trimmed:
            out.append(('blank', ''))
        elif trimmed.startswith('|'):
            if not _TABLE_RULE.match(trimmed):
                table.append(_table_cells(trimmed))
        elif re.match(r'^([-*_])(\s*\1){2,}$', trimmed):
            continue
        elif trimmed[:2] in ('- ', '* ', '+ '):
            out.append(('text', '•  ' + trimmed[2:]))
        else:
            out.append(('text', trimmed.lstrip('>').strip() if trimmed.startswith('>') else line))
    close_table()
    while out and out[0][0] == 'blank':
        out.pop(0)
    while out and out[-1][0] == 'blank':
        out.pop()
    return out


def _box_paragraphs(label, lines, style, width=TEXT_WIDTH - 200 - 320):
    small = f'<w:b/><w:color w:val="{ACCENT}"/><w:sz w:val="16"/><w:szCs w:val="16"/>'
    out = [_para(style, _run(label, small))]
    for kind, text in lines:
        if kind == 'table':
            # Rules only, in the box's own text style (a ruled ABCode paragraph would draw its borders in the cells).
            out.append(_md_table(text, True, width, plain=True, style='ABBoxText'))
            out.append(_para('ABBoxText'))
        elif kind == 'head':
            out.append(_para(style, _inline(text, True, '<w:b/>')))
        elif kind == 'text':
            out.append(_para(style, _inline(text, True)))
        else:
            out.append(_para(style, _marked(text, True, True) if text else ''))
    return out


def _wrapped_lines(text, width_pt):
    """How many lines text takes in a box width_pt wide, counting wide characters as twice a narrow one."""
    w = sum(10.0 if unicodedata.east_asian_width(c) in 'WF' else 5.6 for c in text)
    return max(1, -(-int(w) // int(width_pt)))


def _table_lines(rows, width_pt):
    """How many text lines a table takes in a box: each row as tall as its longest cell, with room for the cell
    margins, and the empty paragraph that ends it."""
    cols = max(len(r) for r in rows)
    cell = width_pt / cols - 8
    return 1 + sum(max(_wrapped_lines(c, cell) for c in r) + 0.4 for r in rows)


def _box(label, lines):
    """A PoC or evidence box: a small bold label at the top left, then the lines. Rounded when ROUNDED."""
    width_pt = (TEXT_WIDTH - 200) / 20
    inner = width_pt - 16
    count = 1 + sum(_table_lines(t, inner) if k == 'table' else _wrapped_lines(t, inner) if k != 'blank' else 1
                    for k, t in lines)
    # A shape cannot break across pages, so a box too long for one stays a ruled paragraph box, which can.
    if not ROUNDED or count > MAX_SHAPE_LINES:
        return ''.join(_box_paragraphs(label, lines, 'ABCode'))
    cx, cy = int(width_pt * 12700), int((count * 13.6 + 12) * 12700)
    body = ''.join(_box_paragraphs(label, lines, 'ABBoxText'))
    n = next(_shape_ids)
    drawing = (
        '<w:r><w:drawing><wp:inline xmlns:wp="http://schemas.openxmlformats.org/drawingml/2006/wordprocessingDrawing" '
        f'distT="0" distB="0" distL="0" distR="0"><wp:extent cx="{cx}" cy="{cy}"/>'
        f'<wp:effectExtent l="0" t="0" r="0" b="0"/><wp:docPr id="{n}" name="Box {n}"/><wp:cNvGraphicFramePr/>'
        '<a:graphic xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main">'
        '<a:graphicData uri="http://schemas.microsoft.com/office/word/2010/wordprocessingShape">'
        '<wps:wsp xmlns:wps="http://schemas.microsoft.com/office/word/2010/wordprocessingShape"><wps:cNvSpPr/>'
        f'<wps:spPr><a:xfrm><a:off x="0" y="0"/><a:ext cx="{cx}" cy="{cy}"/></a:xfrm>'
        '<a:prstGeom prst="roundRect"><a:avLst><a:gd name="adj" fmla="val 5000"/></a:avLst></a:prstGeom>'
        f'<a:solidFill><a:srgbClr val="{BOX_FILL}"/></a:solidFill>'
        f'<a:ln w="9525"><a:solidFill><a:srgbClr val="{BOX_LINE}"/></a:solidFill></a:ln></wps:spPr>'
        f'<wps:txbx><w:txbxContent>{body}</w:txbxContent></wps:txbx>'
        '<wps:bodyPr rot="0" vert="horz" wrap="square" lIns="101600" tIns="50800" rIns="101600" bIns="50800" '
        'anchor="t" anchorCtr="0"><a:spAutoFit/></wps:bodyPr></wps:wsp></a:graphicData></a:graphic>'
        '</wp:inline></w:drawing></w:r>')
    return _para('ABTableText', drawing, extra_ppr='<w:spacing w:before="60" w:after="60"/>')


def _steps(text):
    """Reproduction text as paragraphs. A line that starts 'Step n.' (or 단계 n, 步骤 n, or just 'n.') becomes a bold
    'Step n.' followed by its text; a fenced block becomes a PoC and evidence area under the step it follows, and a
    **payload** in either is bold red."""
    if not (text or '').strip():
        return ''
    out, rest, code, fence, info, steps = [], [], [], '', '', 0

    def flush():
        if rest:
            out.append(_prose('\n'.join(rest), mask=True))
            rest.clear()

    def close():
        if code:
            out.append(_box(_block_label(info, '\n'.join(code)), [('code', c) for c in code]))
            code.clear()

    for line in (text or '').replace('\r\n', '\n').split('\n'):
        trimmed = line.strip()
        if fence:
            if trimmed.startswith(fence):
                fence = ''
                close()
            else:
                code.append(line)
            continue
        if trimmed.startswith(('```', '~~~')):
            flush()
            fence = trimmed[:3]
            info = trimmed[3:]
            continue
        m = _STEP.match(re.sub(r'^(\s*)\*\*((?:(?:step|단계|步骤)\s*)?\d+\s*[.):：]?)\*\*', r'\1\2', line, flags=re.I))
        if m:
            flush()
            # A blank line's worth of space before every step but the first.
            gap = '<w:spacing w:before="240" w:after="0"/>' if steps else ''
            steps += 1
            out.append(_para('ABTableText', _bold(f'Step {m.group(1) or m.group(2)}.'),
                             _inline(' ' + m.group(3), True), extra_ppr=gap))
        else:
            rest.append(line)
    close()  # a fence the text never closes still ends the area
    flush()
    return ''.join(out)


def _urls(f):
    """(path, parameters) of each distinct request ARTEX bound to the finding; the parameters are the names in the
    URL's query string."""
    seen, out = set(), []
    for b in f.get('bindings', []):
        parts = urlsplit(b['url'])
        path = f'{parts.scheme}://{parts.netloc}{parts.path}' if parts.netloc else parts.path
        params = ', '.join(dict.fromkeys(k for k, _ in parse_qsl(parts.query, keep_blank_values=True)))
        if (path, params) not in seen:
            seen.add((path, params))
            out.append((path, params))
    return out


def _detail_borders(widths):
    line = lambda side, sz, colour: f'<w:{side} w:val="single" w:sz="{sz}" w:space="0" w:color="{colour}"/>'
    return (f'<w:tbl><w:tblPr><w:tblW w:w="{sum(widths)}" w:type="dxa"/><w:tblInd w:w="100" w:type="dxa"/>'
            f'<w:tblBorders><w:top w:val="single" w:sz="12" w:space="0" w:color="{ACCENT}"/><w:left w:val="nil"/>'
            f'<w:bottom w:val="single" w:sz="12" w:space="0" w:color="{ACCENT}"/><w:right w:val="nil"/>'
            f'{line("insideH", 4, BORDER)}{line("insideV", 4, BORDER)}</w:tblBorders><w:tblLayout w:type="fixed"/>'
            '<w:tblCellMar><w:top w:w="40" w:type="dxa"/><w:left w:w="100" w:type="dxa"/><w:bottom w:w="40" '
            'w:type="dxa"/><w:right w:w="100" w:type="dxa"/></w:tblCellMar></w:tblPr><w:tblGrid>'
            + ''.join(f'<w:gridCol w:w="{w}"/>' for w in widths) + '</w:tblGrid>')


def target_info(s):
    """대상정보: the site and its URL under one merged label cell."""
    site, _ = _input_runs(s, 'site_name')
    widths = [1400, 1400, TEXT_WIDTH - 2800]
    label = lambda text: (_run(text), '', LABEL_FILL)
    styles = ['ABTableHead', 'ABTableHead', 'ABTableText']
    rows = [[(_run('대상정보'), 'restart', LABEL_FILL), label('사이트'), site],
            [('', 'cont', LABEL_FILL), label('URL'), _run(s['run'].get('base_url') or '')]]
    return (_detail_borders(widths)
            + ''.join('<w:tr><w:trPr><w:cantSplit/></w:trPr>' + _cells_row(widths, r, styles) + '</w:tr>'
                      for r in rows) + '</w:tbl>' + _para('ABTableText'))


def finding_table(f, item=None, task=''):
    """One finding as ARTEX reported it: its name, severity and description, the facts ARTEX gave in a table, the
    URLs and parameters where it occurs, the steps to reproduce it with the PoC and evidence, and the remediation."""
    # The last two columns, 위험도 and its value, are as wide together as the 파라미터 column below.
    widths = [1400, 560, TEXT_WIDTH - 4360, 1000, 1400]
    head = lambda text, merge='', span=None: (_para('ABTableHead', _run(text)), span or merge, LABEL_FILL)
    text = lambda content: _para('ABTableText', content)
    centre = lambda content: _para('ABTableCentre', content)
    full = lambda content: (content, ('span', 5))
    styles = ['ABTableHead', 'ABTableCentre', 'ABTableText', 'ABTableText', 'ABTableText']
    severity = f['severity'].capitalize() if f['severity'] else '-'
    tag = f'\n[ARTEX task {task}] #{f["id"]} {f["name"]}'
    rows = [
        [head('취약점 명'), (text(_run(item or OTHER)
                    + _run(tag, f'<w:b/><w:color w:val="{ACCENT}"/><w:sz w:val="16"/><w:szCs w:val="16"/>')),
          ('span', 2)), head('위험도'),
         centre(_run(severity, '<w:b/><w:color w:val="C00000"/>'))],
        [head('취약점 설명'), (_prose(_part(f, 'overview') or f.get('summary') or '', '-'), ('span', 4))],
    ]
    urls = _scope_urls(f) or _urls(f) or [('-', '-')]
    rows.append([head('URL 및 파라미터', 'restart'), head('No'), head('관련 URL 또는 경로'),
                 head('파라미터', span=('span', 2))])
    for n, (path, params) in enumerate(urls, start=1):
        rows.append([('', 'cont', LABEL_FILL), _run(str(n)), (centre(_run(path)) if path == '-' else text(_run(path)), ''), (centre(_run(params or '-')), ('span', 2))])
    detail = _facts_table(f) + _steps(_part(f, 'reproduction')) + _evidence_area(f)
    rows.append([head('상세설명', span=('span', 5))])
    rows.append([full((detail or text(_run('-'))) + text(''))])  # a blank line before 대응방안
    rows.append([head('대응방안', span=('span', 5))])
    rows.append([full(_prose(_part(f, 'remediation'), '-'))])
    out = [_detail_borders(widths)]
    for r in rows:
        out.append('<w:tr>' + _cells_row(widths, r, styles) + '</w:tr>')
    return ''.join(out) + '</w:tbl>' + _para('ABTableText')


FACTS_FILL = 'E8E4D2'  # a warm grey, apart from the light grey of the other label cells
FACTS_RULE = '7A7254'  # the same hue, darker, for the table's rules


def _facts_table(f):
    """상세설명's first block: a 핵심 정보 heading and a table of public API, login required, attack preconditions
    and the reason for the impact, as ARTEX gave them. Dark rules; each label is centred dark grey bold on a pale warm grey."""
    got = f.get('facts') or {}
    # ARTEX gave none of the four: the table only shows the defaults, so it is half the width, its two columns equal and
    # its values centred.
    bare = not any(got.get(k) for k in ('api_auth', 'login', 'preconditions', 'impact'))
    widths = [(TEXT_WIDTH - 200) // 4] * 2 if bare else [2000, TEXT_WIDTH - 200 - 2000]
    rule = lambda side: f'<w:{side} w:val="single" w:sz="4" w:space="0" w:color="{FACTS_RULE}"/>'
    items = [('API 인증 필요 여부', (f.get('facts') or {}).get('api_auth') or UNKNOWN),  # not stated: to be checked
             ('로그인 필요 여부', (f.get('facts') or {}).get('login') or UNKNOWN),
             ('공격 사전 조건', _fact(f, 'preconditions')), ('영향도', _fact(f, 'impact'))]
    label = lambda text: (_para('ABTableCentre', _run(text, '<w:b/><w:color w:val="404040"/>')), '', FACTS_FILL)
    value_style = 'ABTableCentre' if bare else 'ABTableText'
    rows = [[label(k), (_para(value_style, _inline(v, True)), '')] for k, v in items]
    heading = _para('ABBody', _run('■', '<w:sz w:val="14"/><w:szCs w:val="14"/>'), _bold(' 핵심 정보'),
                    extra_ppr='<w:spacing w:before="80" w:after="60"/>')
    out = [f'<w:tbl><w:tblPr><w:tblW w:w="{sum(widths)}" w:type="dxa"/><w:tblInd w:w="0" w:type="dxa"/><w:tblBorders>'
           + ''.join(rule(side) for side in ('top', 'left', 'bottom', 'right', 'insideH', 'insideV'))
           + '</w:tblBorders><w:tblLayout w:type="fixed"/><w:tblCellMar><w:top w:w="50" w:type="dxa"/>'
           '<w:left w:w="100" w:type="dxa"/><w:bottom w:w="50" w:type="dxa"/><w:right w:w="100" w:type="dxa"/>'
           '</w:tblCellMar></w:tblPr><w:tblGrid>' + ''.join(f'<w:gridCol w:w="{w}"/>' for w in widths) + '</w:tblGrid>']
    out += ['<w:tr><w:trPr><w:cantSplit/></w:trPr>' + _cells_row(widths, r, ['ABTableCentre', value_style]) + '</w:tr>'
            for r in rows]
    return heading + ''.join(out) + '</w:tbl>' + _para('ABTableText')


def _part(f, key):
    """One of ARTEX's report sections by name, found under its English, Korean or Chinese heading."""
    got = (f.get('part') or {}).get(key)
    return got if got is not None else _section(f, *PARTS[key])


def _evidence_area(f):
    """The evidence and PoC sections of the report, each in a box of its own under the steps. The evidence section
    that only points at the steps has nothing to show, so it gets no box."""
    out = ''
    for key, label in (('evidence', '증적'), ('poc', 'PoC')):
        body = _part(f, key)
        if key == 'evidence' and _is_pointer(body):
            continue
        if body.strip():
            out += _box(label, _box_lines(body))
    return out


_PARAM_MARK = re.compile(r'\s*(?:[|;,—–-]\s*)?(?:파라미터|매개변수|parameters?|params?|参数)\s*[:：]\s*(.+)$', re.I)
_URLISH = re.compile(r'(?:https?://|/)\S')


def _scope_urls(f):
    """(url, parameters) for each line of the 영향 범위 section that names a URL or path. The parameters are only the
    names in that URL's query string (`/api/orders?id=1&sort=x` gives id, sort), and the URL is shown without the
    query; a '파라미터: ...' note on the line is not read. Other lines are not URLs."""
    out = []
    for line in _part(f, 'affected_scope').splitlines():
        line = line.strip().lstrip('-*+•').strip()
        m = _PARAM_MARK.search(line)
        if m:
            line = line[:m.start()]
        url = line.strip(' `*|;,—–-')
        if _URLISH.match(url.lstrip('`')) or re.search(r'https?://', url):
            m2 = re.search(r'(?:https?://|/)[^\s`]+', url)
            full = (m2.group(0).rstrip('.,;)') if m2 else url)
            parts = urlsplit(full)
            params = ', '.join(dict.fromkeys(k for k, _ in parse_qsl(parts.query, keep_blank_values=True)))
            out.append((full.split('?', 1)[0].split('#', 1)[0], params))
    return out


def _fact(f, key):
    return (f.get('facts') or {}).get(key) or '-'


def detail(s):
    """Chapter IV under '1. site': the target table and one heading and table per finding."""
    out = [target_info(s)]
    items = finding_items(s)
    for i, (f, label) in enumerate(zip(s['findings'], detail_labels(s)), start=1):
        # The first finding follows the target table; each later one starts a page.
        out.append(_para('ABHeading3', _run(f'1.{i}. {label}'), extra_ppr='<w:pageBreakBefore/>' if i > 1 else ''))
        out.append(finding_table(f, items[i - 1], s['run'].get('task_id', '')))
    if not s['findings']:
        out.append(_para('ABBody', _run('점검 결과 확인된 취약점이 없습니다.')))
    return ''.join(out)


def opinion(s):
    """The inspector's opinion, entered for each report, or the marked placeholder."""
    text = (s.get('inputs') or {}).get('opinion')
    return _prose(text, markdown=False) if text else _para('ABBody', _needed_run('opinion'))


def purpose(s):
    site, _ = _input_runs(s, 'site_name')
    client, _ = _input_runs(s, 'client_name')
    return ''.join([
        _bullet(_run('『'), site, _run('』 웹 취약점 점검을 통해 잠재되어 있는 보안 취약점 도출')),
        _bullet(_run('도출된 취약점에 대한 개선방안 수립 및 조치')),
        _bullet(_run('사이버 침해사고의 위협요인 사전 차단 및 '), client, _run('에 대한 신뢰도 향상')),
    ])


def benefits(s):
    return ''.join([
        _bullet(_run('취약점 점검을 통해 운영중인 시스템에 존재하는 취약점을 조기 발견 및 제거')),
        _bullet(_run('취약점에 대한 개선조치를 통하여 웹 어플리케이션의 보안성 강화 및 안정성 확보')),
    ])


def provenance(s, data_sha256):
    r = s['run']
    text = (f'점검 실행 {r["key"]} · ARTEX task {r["task_id"]} · ARTEX {r["artex_version"]} · '
            f'점검 프로파일 {r["profile"]} · 데이터 해시 {data_sha256}')
    return text


def inspection_days(r):
    """First and last day of the run as 2026.12.15, in the report time zone; the end is empty while it runs."""
    start, end = _local_time(r.get('started')), _local_time(r.get('finished'))
    day = lambda t: t.strftime('%Y.%m.%d') if t else ''
    return day(start), day(end)


def _fit_columns(heads, rows, fixed, total=TEXT_WIDTH):
    """Column widths, in twentieths of a point, that keep rows on one line where they can: each text column gets
    the width its longest text needs at 10 pt; when they do not all fit together, the free columns shrink in
    proportion, and when there is room they grow in proportion."""
    pad = 220
    need = []
    for i, head in enumerate(heads):
        longest = max([_em(head)] + [_em(row[i]) for row in rows])
        need.append(round(longest * 200) + pad)
    widths = [fixed.get(i) or need[i] for i in range(len(heads))]
    free = [i for i in range(len(heads)) if i not in fixed]
    spare = total - sum(widths)
    base = sum(widths[i] for i in free)
    for i in free:
        widths[i] += round(spare * widths[i] / base)
    widths[free[-1]] += total - sum(widths)
    return widths


def _cells_row(widths, cells, styles, borders='', fill=''):
    """One table row. A cell is runs XML, or (runs XML, merge) where merge is 'restart' or 'cont' for a vertical
    merge, or ('span', n) for a cell across the next n columns (a spanning cell takes the place of those columns);
    a third item is the cell's own fill colour."""
    shd = f'<w:shd w:val="clear" w:color="auto" w:fill="{fill}"/>' if fill else ''
    styles = [styles] * len(widths) if isinstance(styles, str) else styles
    out, col = [], 0
    for c in cells:
        content, merge, own_fill = (c + ('', ''))[:3] if isinstance(c, tuple) else (c, '', '')
        cell_shd = f'<w:shd w:val="clear" w:color="auto" w:fill="{own_fill}"/>' if own_fill else shd
        span = 1
        if isinstance(merge, tuple):
            span, merge = merge[1], ''
        vmerge = {'restart': '<w:vMerge w:val="restart"/>', 'cont': '<w:vMerge/>'}.get(merge, '')
        grid = f'<w:gridSpan w:val="{span}"/>' if span > 1 else ''
        out.append(f'<w:tc><w:tcPr><w:tcW w:w="{sum(widths[col:col + span])}" w:type="dxa"/>{grid}{vmerge}{borders}'
                   f'{cell_shd}<w:vAlign w:val="center"/></w:tcPr>'
                   f'{content if content.startswith(("<w:p>", "<w:tbl>")) else _para(styles[col], content)}</w:tc>')
        col += span
    return ''.join(out)


def _grid_table(caption, heads, rows, widths, styles, heavy_bottom=False, head_style='ABTableHead', repeat_head=True):
    """A captioned table in the report's list style: a heavy rule and a grey, bold blue header row, thin rules
    between rows and columns. rows hold runs XML, one per column, laid out in the paragraph style of its column."""
    top = f'<w:top w:val="single" w:sz="12" w:space="0" w:color="{ACCENT}"/>'
    low = f'<w:bottom w:val="single" w:sz="6" w:space="0" w:color="{ACCENT}"/>'
    head = _cells_row(widths, [_run(h) for h in heads], head_style, f'<w:tcBorders>{top}{low}</w:tcBorders>',
                      LABEL_FILL)
    body = ''.join('<w:tr><w:trPr><w:cantSplit/></w:trPr>' + _cells_row(widths, row, styles) + '</w:tr>'
                   for row in rows)
    line = lambda side: f'<w:{side} w:val="single" w:sz="4" w:space="0" w:color="{BORDER}"/>'
    closing = f'<w:bottom w:val="single" w:sz="12" w:space="0" w:color="{ACCENT}"/>' if heavy_bottom else line('bottom')
    grid = ''.join(f'<w:gridCol w:w="{w}"/>' for w in widths)
    # Word needs a paragraph after a table. After one that closes its page's content it is a hairline, so a table that
    # fills the page does not push an empty paragraph, and an empty page, after it.
    after = _para('ABTableText', extra_ppr='<w:spacing w:before="0" w:after="0" w:line="20" w:lineRule="exact"/>'
                  ) if heavy_bottom else _para('ABTableText')
    return (_para('ABCaption', _run(caption))
            + f'<w:tbl><w:tblPr><w:tblW w:w="{sum(widths)}" w:type="dxa"/><w:tblInd w:w="100" w:type="dxa"/>'
            f'<w:tblBorders><w:left w:val="nil"/><w:right w:val="nil"/>{closing}{line("insideH")}'
            f'{line("insideV")}</w:tblBorders><w:tblLayout w:type="fixed"/><w:tblCellMar>'
            '<w:top w:w="40" w:type="dxa"/><w:left w:w="100" w:type="dxa"/><w:bottom w:w="40" w:type="dxa"/>'
            '<w:right w:w="100" w:type="dxa"/></w:tblCellMar><w:tblLook w:val="0420" w:firstRow="1" w:lastRow="0" '
            'w:firstColumn="0" w:lastColumn="0" w:noHBand="1" w:noVBand="1"/></w:tblPr>'
            f'<w:tblGrid>{grid}</w:tblGrid><w:tr><w:trPr><w:cantSplit/>{"<w:tblHeader/>" if repeat_head else ""}</w:trPr>{head}</w:tr>'
            f'{body}</w:tbl>' + after)


def target_table(s):
    """[표 1]: the URL under test. Columns are sized to their text so a long URL or site name does not make the
    row taller."""
    r = s['run']
    site, site_text = _input_runs(s, 'site_name')
    start, end = inspection_days(r)
    when = f'{start} ~ {end}'
    heads = ['No', '구분', '대상', 'URL', '점검일정', '비고']
    url = r.get('base_url') or ''
    rows = [['1', TARGET_KIND, site_text, url, when, '']]
    widths = _fit_columns(heads, rows, fixed={0: 560, 1: 700, 5: 900})
    body = [[_run('1'), _run(TARGET_KIND), site, _run(url), _run(when), '']]
    return _grid_table('[표 1] 점검 대상 및 일정', heads, body, widths, 'ABTableCentre')


def checklist_table(items):
    """[표 2]: the checklist, with the columns its file had, in this order: 순서, 구분, 구분코드, 항목명, 설명, 중요도.
    Rows that follow each other with the same 구분 share one merged 구분 cell. The code and importance columns are as
    narrow as their text allows, the name gets what it needs up to a limit, and the description the rest, so only long
    descriptions take a second line."""
    def has(key):
        return any(i.get(key) for i in items)
    def need(key, floor, cap):
        return min(max(round(max(_em(i.get(key, '')) for i in items) * 200) + 240, floor), cap)
    # Column shares (1.27 : 1.75 : 3.73 : 8.75 : 1.5, the 17 cm text width in the layout it was drawn for), not fixed
    # sizes, so they follow the page; a column the file does not have leaves its share to the others.
    cols = [('순서', None, 1.27, 'ABSmallCentre')]
    if has('category'):
        cols.append(('구분', 'category', 1.75, 'ABSmallCentre'))
    if has('code'):
        cols.append(('구분코드', 'code', 1.75, 'ABSmallCentre'))
    cols += [('항목명', 'name', 3.73, 'ABSmallText'), ('설명', 'description', 8.75, 'ABSmallerText')]
    if has('importance'):
        cols.append(('중요도', 'importance', 1.5, 'ABSmallCentre'))
    total = sum(c[2] for c in cols)
    widths = [round(TEXT_WIDTH * c[2] / total) for c in cols]
    widths[-1] += TEXT_WIDTH - sum(widths)
    body = []
    for n, item in enumerate(items, start=1):
        row = []
        for title, key, _, _ in cols:
            if key is None:
                row.append(_run(str(n)))
            elif key == 'category':
                same = n > 1 and item['category'] and items[n - 2].get('category') == item['category']
                row.append(('', 'cont') if same else (_run(item['category']), 'restart') if item['category'] else '')
            else:
                row.append(_run(item.get(key, '')))
        body.append(row)
    return _grid_table('[표 2] 웹 취약점 점검 항목', [c[0] for c in cols], body, widths, [c[3] for c in cols],
                       head_style='ABSmallHead', repeat_head=False)


def checklist_section(s):
    """The bullet and [표 2] under 'II. 1.1. 웹 취약점 점검항목', from the checklist chosen for the report."""
    cl = s.get('checklist')
    if not cl:
        return _para('ABBody', _needed_run('checklist'))
    return (_bullet(_run(f'취약점 {cl["name"]} 웹 {len(cl["items"])}개 항목을 기준으로 수행함'))
            + checklist_table(cl['items']))


def target_section(s):
    """The bullets and [표 1] under 'I. 3. 취약점 점검 대상 및 일정'."""
    site, _ = _input_runs(s, 'site_name')
    start, end = inspection_days(s['run'])
    return (_bullet(_run('점검 대상: '), site) + _bullet(_run(f'점검 일정: {start} ~ {end}'))
            + target_table(s))


def blocks(s, data_sha256, images=None, part=None):
    """The ready-made pieces a template can place. blocks.report is the whole report in the fixed outline
    (I. 개요 to IV. 점검결과 상세); blocks.cover is the cover page and blocks.toc the contents page, built from the
    report's headings. Logos need the document part they are added to."""
    _reset_shape_ids()
    images = images or {}
    heads = []
    _, site_text = _input_runs(s, 'site_name')

    def heading(level, text):
        heads.append((level, text))
        return _para(f'ABHeading{level}', _run(text))

    b = {
        'cover': cover(s, images, part),
        'client_logo': image_slot('client_logo', images, part, CLIENT_LOGO),
        'performer_logo': image_slot('performer_logo', images, part, PERFORMER_LOGO, align='center'),
        'draft_notice': draft_notice(s),
        'title': _para('ABTitle', _run('Security assessment report')),
        'overview': overview(s, data_sha256),
        'purpose': purpose(s),
        'benefits': benefits(s),
        'target': target_section(s),
        'checklist': checklist_section(s),
        'provenance': _para('ABNote', _run(provenance(s, data_sha256))),
        'summary': summary(s),
        'opinion': opinion(s),
        'detail': detail(s),
        'summary_text': summary_text(s),
        'followup': followup(s) if s.get('changes') else '',
        'summary_table': summary_table(s),
        'scope': scope(s),
        'changes': changes(s),
        'findings': findings(s),
        'excluded': excluded(s),
        'trust': _para('ABNote', _run(s['trust'])),
    }
    report = [heading(1, 'I. 개요'),
              heading(2, '1. 목적'), b['purpose'],
              heading(2, '2. 기대효과'), b['benefits'],
              heading(2, '3. 취약점 점검 대상 및 일정'), b['target'],
              heading(1, 'II. 수행방안'),
              heading(2, '1. 점검 항목'),
              heading(3, '1.1. 웹 취약점 점검항목'), b['checklist'],
              heading(1, 'III. 점검결과 요약'),
              heading(2, '1. 요약'), b['summary'], b['summary_text'], b['summary_table'],
              heading(1, 'IV. 점검결과 상세'),
              heading(2, f'1. {site_text}'), b['detail']]
    heads.extend((3, f'1.{i}. {label}') for i, label in enumerate(detail_labels(s), start=1))
    if b['followup']:
        report += [heading(1, 'V. 이행점검 결과'), heading(2, '1. 요약'), b['followup']]
    b['report'] = ''.join(report)
    b['toc'] = toc(heads, b['draft_notice'])
    out = {k: Block(v) for k, v in b.items()}
    out['finding'] = [Block(finding(f, i)) for i, f in enumerate(s['findings'], start=1)]
    out['heading1'] = lambda text: Block(_para('ABHeading1', _run(text)))
    out['heading2'] = lambda text: Block(_para('ABHeading2', _run(text)))
    out['heading3'] = lambda text: Block(_para('ABHeading3', _run(text)))
    out['text'] = lambda text: Block(_prose(text, '', markdown=False))
    out['code'] = lambda text: Block(''.join(_para('ABCode', _run(line) if line else '')
                                             for line in str(text).split('\n')))
    return out


# Jinja2 environment and the document template.

class _Missing(Undefined):
    """Printing a name the report data does not have is an error, so a typo cannot silently drop text.
    {% if %} and {% for %} still treat it as empty, as in the Markdown and HTML templates."""

    def __str__(self):
        self._fail_with_undefined_error()

    __html__ = __str__


def _finalize(value):
    if isinstance(value, Undefined):
        str(value)
    if hasattr(value, '__html__'):
        return Markup(value.__html__())
    if value is None:
        return Markup('')
    return Markup(_text(value))


def _env():
    return SandboxedEnvironment(autoescape=True, undefined=_Missing, finalize=_finalize, keep_trailing_newline=True)


def _header_paragraphs(document, text):
    """(header part, paragraph) for every header paragraph whose text, without spaces, is text."""
    seen = set()
    for section in document.sections:
        for header in (section.header, section.first_page_header, section.even_page_header):
            if header.is_linked_to_previous or id(header.part) in seen:
                continue
            seen.add(id(header.part))
            for para in header.paragraphs:
                if para.text.replace(' ', '') == text:
                    yield header.part, para


def _hide_header_tags(document):
    """Before docxtpl runs: swap each {{p blocks.header }} tag for plain text, so the header's own XML, which holds
    the site name, never passes through the template engine."""
    for _, para in list(_header_paragraphs(document, HEADER_TAG)):
        for run in para.runs[1:]:
            run._r.getparent().remove(run._r)
        para.runs[0].text = HEADER_SLOT


def _place_headers(document, snapshot, images):
    """After docxtpl: put the page header in place of the paragraph that holds HEADER_SLOT."""
    for part, para in list(_header_paragraphs(document, HEADER_SLOT)):
        xml = f'<w:root xmlns:w="{W}">{page_header(snapshot, images, part)}</w:root>'
        for el in etree.fromstring(xml):
            para._p.addprevious(el)
        para._p.getparent().remove(para._p)


class DocxReport:
    """A Word template, checked when loaded and rendered into fresh bytes each time."""

    def __init__(self, data, label):
        if len(data) > MAX_DOCX_BYTES:
            raise ReportError(f'report template {label}: report.docx exceeds {MAX_DOCX_BYTES} bytes')
        self.data, self.label = data, label
        tpl = self._open()
        sources = [tpl.patch_xml(tpl.get_xml())]
        for uri in (tpl.HEADER_URI, tpl.FOOTER_URI):
            for _, part in tpl.get_headers_footers(uri):
                sources.append(tpl.patch_xml(tpl.get_part_xml(part)))
        env = _env()
        for src in sources:
            try:
                env.parse(src)
            except TemplateError as exc:
                raise ReportError(f'report template {label}: docx: {exc}') from exc

    def _open(self):
        try:
            tpl = DocxTemplate(io.BytesIO(self.data))
            tpl.init_docx()
        except Exception as exc:  # python-docx raises many kinds for a file that is not a Word document
            raise ReportError(f'report template {self.label}: report.docx is not a readable Word document') from exc
        return tpl

    def render(self, snapshot, data_sha256):
        snapshot = in_item_order(snapshot)
        tpl = self._open()
        apply_styles(tpl.docx)
        _hide_header_tags(tpl.docx)
        images = getattr(snapshot, 'images', None)
        ctx = {
            **snapshot,
            'excluded': snapshot.get('excluded', []),
            'gate_failures': snapshot.get('gate_failures', []),
            'changes': snapshot.get('changes'),
            'data_sha256': data_sha256,
            'blocks': blocks(snapshot, data_sha256, images, tpl.docx.part),
            'inputs': {field: input_value(snapshot, field) for field in FIELDS if FIELDS[field][1] == 'text'},
            'inspection_date': inspection_date(snapshot['run']),
            'severity_colour': severity_colour,
        }
        try:
            tpl.render(ctx, jinja_env=_env())
        except TemplateError as exc:
            raise ReportError(f'report template {self.label}: docx: {exc}') from exc
        buf = io.BytesIO()
        tpl.save(buf)
        # docxtpl hands back its own copy of the package, so the page header goes in on a fresh read of the output.
        document = Document(io.BytesIO(buf.getvalue()))
        _place_headers(document, snapshot, images)
        _fix_properties(document, snapshot)
        buf = io.BytesIO()
        document.save(buf)
        return _normalize_zip(buf.getvalue())


def _fix_properties(document, snapshot):
    """Fixed document properties, so the bytes depend only on the snapshot and the template."""
    try:
        when = datetime.strptime(snapshot['run']['started'], TIME_FORMAT).replace(tzinfo=UTC)
    except (KeyError, ValueError):
        when = datetime(1980, 1, 1, tzinfo=UTC)
    cp = document.core_properties
    cp.created = cp.modified = when
    cp.last_printed = when
    if not cp.title:
        cp.title = 'Security assessment report'


def _normalize_zip(data):
    """Rewrite the package with fixed timestamps; zipfile stamps entries with the current time."""
    out = io.BytesIO()
    with zipfile.ZipFile(io.BytesIO(data)) as src, zipfile.ZipFile(out, 'w', zipfile.ZIP_DEFLATED) as dst:
        for info in src.infolist():
            fixed = zipfile.ZipInfo(info.filename, date_time=ZIP_TIME)
            fixed.compress_type = zipfile.ZIP_DEFLATED
            fixed.external_attr = 0o644 << 16
            dst.writestr(fixed, src.read(info))
    return out.getvalue()


@cache
def default_docx():
    """The built-in Word template: A4, a cover with no header or footer, then the page header (logos, site name, title,
    version and date), a contents page and the whole report. Every page after the cover has the page number out of
    the page count in its footer."""
    doc = Document()
    for section in doc.sections:
        section.page_width, section.page_height = Mm(210), Mm(297)
        section.left_margin = section.right_margin = Mm(20)
        section.top_margin, section.bottom_margin = Mm(42), Mm(20)
        section.header_distance = section.footer_distance = Mm(10)
        section.different_first_page_header_footer = True
        section.header.paragraphs[0].text = '{{p blocks.header }}'
        footer = section.footer.paragraphs[0]
        footer.style = None
        footer._p.get_or_add_pPr().append(etree.fromstring(f'<w:pStyle xmlns:w="{W}" w:val="ABFooter"/>'))
        for instr in ('PAGE', 'NUMPAGES'):
            footer._p.append(etree.fromstring(
                f'<w:fldSimple xmlns:w="{W}" w:instr="{instr}"><w:r><w:t>1</w:t></w:r></w:fldSimple>'))
            if instr == 'PAGE':
                footer._p.append(etree.fromstring(f'<w:r xmlns:w="{W}"><w:t>/</w:t></w:r>'))
    doc.add_paragraph('{{p blocks.cover }}')
    doc.add_paragraph('{{p blocks.toc }}')
    doc.add_paragraph('{{p blocks.report }}')
    cp = doc.core_properties
    cp.created = cp.modified = datetime(1980, 1, 1, tzinfo=UTC)
    buf = io.BytesIO()
    doc.save(buf)
    return _normalize_zip(buf.getvalue())
