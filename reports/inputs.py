# SPDX-FileCopyrightText: 2026 Leelsey
# SPDX-License-Identifier: MIT

"""What a person supplies for each report and ARTEX does not: the site name, the two logos and the inspector's opinion.

They are kept apart from the ARTEX data so a report can show which parts still need someone: a missing input is
rendered as a marked placeholder, never left blank. The snapshot records the site name and the SHA-256 of each logo,
so the data hash, and with it the report id, changes when an input does."""

import hashlib
from dataclasses import dataclass

from docx.image.image import Image

from core.text import clean, line

from .checklist import ChecklistData
from .snapshot import ReportError

MAX_IMAGE_BYTES = 5 << 20
MAX_SITE_NAME = 200
MAX_OPINION = 5000
IMAGE_TYPES = ('image/png', 'image/jpeg')

# Field: (label shown in a placeholder, kind).
FIELDS = {
    'site_name': ('사이트 이름', 'text'),
    'client_name': ('고객사', 'text'),
    'client_logo': ('고객사 로고', 'image'),
    'performer_logo': ('수행사 로고', 'image'),
    'opinion': ('점검자 의견', 'text'),
    'checklist': ('점검 기준', 'checklist'),
}


@dataclass(frozen=True)
class ReportInputs:
    site_name: str = ''
    client_name: str = ''
    client_logo: bytes | None = None
    performer_logo: bytes | None = None
    opinion: str = ''
    checklist: ChecklistData | None = None
    # ARTEX finding id -> (index of its checklist item, whether another person's personal data leaked): what the
    # person chose for each finding.
    finding_choices: dict | None = None

    def __post_init__(self):
        object.__setattr__(self, 'site_name', line(self.site_name or '').strip())
        if len(self.site_name) > MAX_SITE_NAME:
            raise ReportError(f'site name exceeds {MAX_SITE_NAME} characters')
        object.__setattr__(self, 'client_name', line(self.client_name or '').strip())
        if len(self.client_name) > MAX_SITE_NAME:
            raise ReportError(f'client name exceeds {MAX_SITE_NAME} characters')
        object.__setattr__(self, 'opinion', clean(self.opinion or '').strip())
        if len(self.opinion) > MAX_OPINION:
            raise ReportError(f'inspector opinion exceeds {MAX_OPINION} characters')
        chosen = {}
        for fid, (item, leak) in (self.finding_choices or {}).items():
            if item is not None and (type(item) is not int or item < 0
                                     or (self.checklist and item >= len(self.checklist.items))):
                raise ReportError(f'finding {fid}: not an item of the checklist')
            if type(leak) is not bool:
                raise ReportError(f'finding {fid}: the information leak must be true or false')
            chosen[str(fid)] = (item, leak)
        object.__setattr__(self, 'finding_choices', chosen)
        for name in ('client_logo', 'performer_logo'):
            data = getattr(self, name)
            if data is not None:
                check_image(data, FIELDS[name][0])

    def record(self):
        """The snapshot's 'inputs': the site name, the opinion and each logo's SHA-256 ('' when not given)."""
        return {
            'site_name': self.site_name,
            'client_name': self.client_name,
            'opinion': self.opinion,
            'checklist': self.checklist.sha256() if self.checklist else '',
            'client_logo': hashlib.sha256(self.client_logo).hexdigest() if self.client_logo else '',
            'performer_logo': hashlib.sha256(self.performer_logo).hexdigest() if self.performer_logo else '',
        }

    def choices(self):
        """The snapshot's 'choices': finding id to {'item': checklist item index, 'leak': bool}."""
        return {fid: {'item': item, 'leak': leak} for fid, (item, leak) in sorted(self.finding_choices.items())}

    def images(self):
        return {k: getattr(self, k) for k in ('client_logo', 'performer_logo') if getattr(self, k)}


def check_image(data, label='image'):
    """A PNG or JPEG of at most MAX_IMAGE_BYTES."""
    if len(data) > MAX_IMAGE_BYTES:
        raise ReportError(f'{label}: the image exceeds {MAX_IMAGE_BYTES} bytes')
    try:
        image = Image.from_blob(data)
    except Exception as exc:  # python-docx's image parsers raise many kinds on a truncated or odd file
        raise ReportError(f'{label}: not a readable PNG or JPEG image') from exc
    if image.content_type not in IMAGE_TYPES or not image.px_width or not image.px_height:
        raise ReportError(f'{label}: only PNG and JPEG images are accepted')
    return image


def missing(record):
    """Labels of the inputs a snapshot's 'inputs' lacks."""
    return [FIELDS[k][0] for k in FIELDS if not (record or {}).get(k)]


def missing_fields(inputs):
    """(field, label) for each input a ReportInputs lacks."""
    record = inputs.record()
    return [(k, FIELDS[k][0]) for k in FIELDS if not record.get(k)]


def image_size(data):
    image = Image.from_blob(data)
    return image.px_width, image.px_height
