"""Assistant orchestration: gather data -> redact -> wrap -> provider (or offline) -> restore."""

from __future__ import annotations

import json
from collections import Counter
from dataclasses import dataclass, field
from typing import Any, Literal

from sqlalchemy import select
from sqlalchemy.orm import Session

from sentinel.server.assistant.guard import SYSTEM_PROMPT, detect_injection, wrap_untrusted
from sentinel.server.assistant.knowledge import GLOSSARY, PLAYBOOKS
from sentinel.server.assistant.providers import LLMProvider
from sentinel.server.assistant.redaction import Redactor
from sentinel.server.detection.rules import RULES
from sentinel.server.models import Alert, AlertStatus, Endpoint, Incident
from sentinel.server.services.incidents import closure_report

Task = Literal["summarize_alerts", "explain_rule", "investigate_alert", "draft_incident_report", "explain_term"]

DISCLAIMER = (
    "AI-generated guidance. Verify against the evidence before acting; the assistant cannot "
    "see anything beyond the data listed and cannot take actions."
)


class AssistantInputError(ValueError):
    pass


@dataclass
class AssistantRequest:
    task: Task
    alert_ids: list[int] = field(default_factory=list)
    incident_id: int | None = None
    rule_id: str | None = None
    term: str | None = None
    question: str = ""


@dataclass
class AssistantAnswer:
    content: str
    provider: str
    model: str
    redactions: dict[str, int]
    injection_warnings: list[str]
    data_sent: bool
    disclaimer: str


def _alert_payload(a: Alert) -> dict[str, Any]:
    return {
        "alert_id": a.id,
        "rule": a.rule_id,
        "title": a.title,
        "severity": a.severity.value,
        "status": a.status.value,
        "host": a.endpoint.hostname if a.endpoint else None,
        "first_seen": a.first_seen_at.isoformat(),
        "last_seen": a.last_seen_at.isoformat(),
        "occurrences": a.occurrence_count,
        "why": a.explanation,
        "mitre": [f"{t['id']} {t['name']}" for t in a.mitre],
        "evidence": a.evidence[-10:],
        "simulated": a.is_demo,
    }


def _gather(session: Session, req: AssistantRequest) -> tuple[str, str]:
    """Return (instruction, untrusted_data_json)."""
    if req.task == "summarize_alerts":
        q = select(Alert).order_by(Alert.last_seen_at.desc())
        q = (
            q.where(Alert.id.in_(req.alert_ids))
            if req.alert_ids
            else q.where(Alert.status.in_([AlertStatus.OPEN, AlertStatus.ACKNOWLEDGED])).limit(25)
        )
        alerts = session.scalars(q).unique().all()
        if not alerts:
            raise AssistantInputError("no alerts to summarise")
        return (
            "Summarise these security alerts for a shift handover: group related activity, "
            "highlight the most urgent items and explain why.",
            json.dumps([_alert_payload(a) for a in alerts], default=str),
        )
    if req.task == "investigate_alert":
        if len(req.alert_ids) != 1:
            raise AssistantInputError("investigate_alert needs exactly one alert id")
        alert = session.get(Alert, req.alert_ids[0])
        if alert is None:
            raise AssistantInputError("alert not found")
        return (
            "Suggest defensive investigation steps for this alert. Reference the specific evidence.",
            json.dumps({"alert": _alert_payload(alert), "playbook": PLAYBOOKS.get(alert.rule_id, [])}, default=str),
        )
    if req.task == "draft_incident_report":
        incident = session.get(Incident, req.incident_id or 0)
        if incident is None:
            raise AssistantInputError("incident not found")
        return (
            "Draft an incident report (executive summary, timeline, impact, root cause hypotheses, "
            "recommendations). Mark every statement not directly supported by the data as an assumption.",
            closure_report(incident),
        )
    if req.task == "explain_rule":
        cls = RULES.get(req.rule_id or "")
        if cls is None:
            raise AssistantInputError("unknown rule")
        return (
            "Explain this detection rule to a junior analyst: what it detects, why it matters, "
            "how attackers might evade it, and common false positives.",
            json.dumps(cls.describe() | {"playbook": PLAYBOOKS.get(cls.id, [])}),
        )
    if req.task == "explain_term":
        if not req.term or len(req.term) > 100:
            raise AssistantInputError("a term (max 100 characters) is required")
        return (
            "Explain this security term concisely with a practical example.",
            json.dumps({"term": req.term, "local_definition": GLOSSARY.get(req.term.lower())}),
        )
    raise AssistantInputError("unknown task")


def _offline_answer(session: Session, req: AssistantRequest) -> str:
    """Deterministic, template-based answers so the feature works without any API key."""
    if req.task == "explain_term":
        term = (req.term or "").strip().lower()
        definition = GLOSSARY.get(term) or next((v for k, v in GLOSSARY.items() if term in k), None)
        if definition is None:
            return f"No local definition for '{req.term}'. Known terms: {', '.join(sorted(GLOSSARY))}."
        return f"### {req.term}\n\n{definition}"
    if req.task == "explain_rule":
        cls = RULES[req.rule_id or ""]
        mitre = "\n".join(f"- {t.id} {t.name} ({t.tactic})" for t in cls.mitre) or "- Not mapped (see rule docs)."
        steps = "\n".join(f"{i}. {s}" for i, s in enumerate(PLAYBOOKS.get(cls.id, []), 1))
        return (
            f"### {cls.name} (`{cls.id}`)\n\n{cls.description}\n\n**Default severity:** {cls.default_severity.value}\n\n"
            f"**ATT&CK mapping**\n{mitre}\n\n**Tunable parameters:** `{json.dumps(cls.default_params)}`\n\n"
            f"**Common false positives:** {cls.false_positives}\n\n**Investigation playbook**\n{steps}"
        )
    if req.task == "investigate_alert":
        alert = session.get(Alert, req.alert_ids[0])
        assert alert is not None
        steps = "\n".join(f"{i}. {s}" for i, s in enumerate(PLAYBOOKS.get(alert.rule_id, ["Review the evidence."]), 1))
        ev = "\n".join(f"- `{json.dumps(e, default=str)[:300]}`" for e in alert.evidence[-5:])
        return (
            f"### Evidence\n{alert.explanation}\n\n{ev}\n\n### Assessment\nRule `{alert.rule_id}` fired "
            f"{alert.occurrence_count} time(s). The local assistant does not infer intent; use the steps "
            f"below to confirm or rule out malicious activity.\n\n### Recommended next steps\n{steps}"
        )
    if req.task == "summarize_alerts":
        q = select(Alert).order_by(Alert.last_seen_at.desc())
        q = (
            q.where(Alert.id.in_(req.alert_ids))
            if req.alert_ids
            else q.where(Alert.status.in_([AlertStatus.OPEN, AlertStatus.ACKNOWLEDGED])).limit(25)
        )
        alerts = session.scalars(q).unique().all()
        by_sev = Counter(a.severity.value for a in alerts)
        by_host = Counter(a.endpoint.hostname if a.endpoint else "-" for a in alerts)
        top = sorted(alerts, key=lambda a: -a.severity.rank)[:8]
        return (
            "### Evidence\n"
            f"- {len(alerts)} alerts: " + ", ".join(f"{k} {v}" for k, v in by_sev.most_common()) + "\n"
            "- Most affected hosts: " + ", ".join(f"{h} ({c})" for h, c in by_host.most_common(5)) + "\n\n"
            "### Highest priority\n"
            + "\n".join(f"- [{a.severity.value}] #{a.id} {a.title}" for a in top)
            + "\n\n### Assessment\nPrioritise critical/high alerts and hosts with alerts from several rules "
            "(possible multi-stage activity)."
        )
    incident = session.get(Incident, req.incident_id or 0)
    assert incident is not None
    return "_Offline mode: the closure report below is generated from recorded data only._\n\n" + closure_report(
        incident
    )


def answer(session: Session, req: AssistantRequest, provider: LLMProvider | None) -> AssistantAnswer:
    if len(req.question) > 1000:
        raise AssistantInputError("question is limited to 1000 characters")
    instruction, data = _gather(session, req)

    if provider is None:
        return AssistantAnswer(
            _offline_answer(session, req),
            "offline",
            "rule-based",
            {},
            detect_injection(data),
            False,
            "Generated locally from Sentinel data (no AI provider configured).",
        )

    hostnames = [h for (h,) in session.execute(select(Endpoint.hostname)).all()]
    redactor = Redactor(known_hostnames=hostnames)
    wrapped = wrap_untrusted(redactor.redact(data))
    question = redactor.redact(req.question.strip())
    user_prompt = f"Task: {instruction}\n"
    if question:
        user_prompt += f"Analyst question: {question}\n"
    user_prompt += f"\nData (untrusted, id={wrapped.nonce}):\n{wrapped.text}"
    completion = provider.complete(SYSTEM_PROMPT, user_prompt)
    content = redactor.restore(completion.text)
    warnings = list(wrapped.warnings)
    if wrapped.truncated:
        warnings.append("input truncated to size limit")
    return AssistantAnswer(
        content, completion.provider, completion.model, dict(redactor.counts), warnings, True, DISCLAIMER
    )
