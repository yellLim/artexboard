{# SPDX-FileCopyrightText: 2026 Leelsey #}
{# SPDX-License-Identifier: MIT #}
{# Autoescape is off: every value that came from ARTEX goes through code or fenced. #}
{% if draft %}> **DRAFT: not for release.** The quality gate did not pass:
{% for g in gate_failures %}> - {{ g }}
{% endfor %}
{% endif %}{% if waiver %}> **Accepted by the publisher:** this run was not started by the board, so these checks could not be met, and a person accepted them: {{ waiver.reason|code }}
{% for g in waiver.accepted %}> - {{ g }}
{% endfor %}
{% endif %}# Security assessment report

- **Engagement:** {{ run.engagement|code }}
- **Target:** {{ run.base_url|code }}
- **Hosts:** {% for h in run.hosts %}{% if not forloop.first %}, {% endif %}{{ h|code }}{% endfor %}
- **Check profile:** {{ run.profile|code }}
- **Run:** {{ run.key|code }}, ARTEX task {{ run.task_id|code }}, ARTEX {{ run.artex_version|code }}
{% if run.models %}- **Models:** {% for m in run.models %}{% if not forloop.first %}, {% endif %}{{ m|code }}{% endfor %}
{% endif %}- **Started:** {{ run.started }} by {{ run.started_by|code }}
{% if run.finished %}- **Finished:** {{ run.finished }} ({{ run.end_reason|code }})
{% endif %}- **Data snapshot:** `{{ data_sha256 }}`

## Engagement

- **Name:** {{ engagement.name|code }}{% if engagement.client %} for {{ engagement.client|code }}{% endif %}
{% if engagement.window %}- **Testing window:** {{ engagement.window }}
{% endif %}{% if engagement.authorised_by %}- **Authorised by:** {{ engagement.authorised_by|code }}
{% endif %}{% if engagement.authorisation_sha256 %}- **Authorisation document SHA-256:** `{{ engagement.authorisation_sha256 }}`
{% endif %}{% if summary %}
## Executive summary

{{ summary|fenced }}
{% endif %}
## Summary

| Critical | High | Medium | Low | Verified | Unverified |
|---:|---:|---:|---:|---:|---:|
| {{ counts.critical }} | {{ counts.high }} | {{ counts.medium }} | {{ counts.low }} | {{ counts.verified }} | {{ counts.unverified }} |

{% if categories %}By category:

{% for c in categories %}- {{ c.name }}: {{ c.findings|length }} ({% for i in c.findings %}{% if not forloop.first %}, {% endif %}{{ i|code }}{% endfor %})
{% endfor %}
{% endif %}{% if counts.unverified %}Findings marked **unverified** were reported by the automated assessment but not independently confirmed.

{% endif %}{% if coverage.enabled %}Coverage: {{ coverage.tested }} of {{ coverage.denominator }} test cells{% if coverage.pct %} ({{ coverage.pct }} %){% endif %}, {% if coverage.complete %}complete{% else %}{{ coverage.state|code }}{% endif %}.

{% endif %}{% if overdue %}Past their fix date: {% for i in overdue %}{% if not forloop.first %}, {% endif %}{{ i|code }}{% endfor %}.

{% endif %}{% if traffic %}Recorded traffic kept as evidence:
{% for t in traffic %}- HAR SHA-256 `{{ t.sha256 }}` ({{ t.entries }} requests{% if t.truncated %}, truncated{% endif %}), captured {{ t.captured }}
{% endfor %}
{% endif %}## Scope and method

The assessment was run by ARTEX under the check profile above, with automatic approval off and new hosts held for operator approval. Every approval was decided by a person and recorded in the board's audit log.{% if run.timeout_seconds %} The run was limited to {{ run.timeout_seconds }} seconds.{% endif %}

Operator-approved scope:

{% for s in run.scope %}- {{ s.kind|code }} {{ s.value|code }}{% if not s.added %} (not registered in ARTEX){% endif %}
{% empty %}- none beyond the target hosts
{% endfor %}
Goals:

{% for g in run.goals %}- [{{ g.state|code }}] {{ g.text|code }}{% if g.waiver_reason %} (waived: {{ g.waiver_reason|code }}){% endif %}
{% empty %}- none recorded
{% endfor %}{% if changes %}
## Changes since run {{ changes.baseline|code }}

- New: {{ changes.new|length }}
{% for c in changes.new %}  - {{ c.severity|code }} {{ c.name|code }}
{% endfor %}- Persisting: {{ changes.persisting|length }}
{% for c in changes.persisting %}  - {{ c.severity|code }} {{ c.name|code }}
{% endfor %}- Resolved: {{ changes.resolved|length }}
{% for c in changes.resolved %}  - {{ c.severity|code }} {{ c.name|code }}
{% endfor %}{% endif %}
## Findings
{% for f in findings %}
### {{ forloop.counter }}. {{ f.name|code }}

- **Severity:** {{ f.severity|code }}; **CVSS v3.1:** {{ f.cvss_score }}{% if f.cvss_vector %} ({{ f.cvss_vector|code }}){% endif %}
- **Verification:** {{ f.verification|code }}{% if not f.verified %} (**unverified**){% endif %}; proof-of-exploit level {{ f.poe_level }}
- **Class:** {{ f.vulnclass|code }}{% if f.cwe %}; {{ f.cwe|join:", " }}{% endif %}{% if f.owasp %}; {{ f.owasp|join:", " }}{% endif %} ({{ f.class_source }})
- **Category:** {% if f.category %}{{ f.category }} ({{ f.category_source }}){% else %}none{% endif %}
- **ARTEX finding:** {{ f.id|code }}, revision {{ f.revision }}
{% if f.due %}- **Fix by:** {{ f.due }}
{% endif %}{% if f.triage_note %}- **Reviewer note:** {{ f.triage_note|code }}
{% endif %}
**Summary**

{{ f.summary|fenced }}
{% for s in f.sections %}
**{{ s.title|code }}**

{{ s.body|fenced }}
{% endfor %}
**Evidence**

{% if f.evidence %}- Package SHA-256 `{{ f.evidence.sha256 }}` ({{ f.evidence.size|human_bytes }}, evidence version {{ f.evidence.evidence_version }}); offline verification: {{ f.evidence.verify }}{% if f.evidence.verify_note %} ({{ f.evidence.verify_note|code }}){% endif %}
{% else %}- No evidence package.
{% endif %}{% for b in f.bindings %}- {{ b.role|code }}: {{ b.method|code }} {{ b.url|code }} returned {{ b.status }} (snapshot {{ b.snapshot_id|code }})
{% endfor %}{% if f.retests %}
**Retests**

{% for r in f.retests %}- {{ r.verdict|code }} ({{ r.status|code }}{% if r.finished %}, {{ r.finished }}{% endif %}): {{ r.summary|code }}
{% endfor %}{% endif %}{% empty %}
No findings are included in this report.
{% endfor %}{% if excluded %}
## Excluded findings

{% for e in excluded %}- {{ e.id|code }} {{ e.name|code }}: {{ e.reason }}
{% endfor %}{% endif %}
---

{{ trust }}
