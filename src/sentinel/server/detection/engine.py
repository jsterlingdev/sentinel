"""Detection engine: loads configured rules, evaluates them, and hands results to the
alert manager for suppression, deduplication and persistence."""

from __future__ import annotations

import logging
from datetime import timedelta

from sqlalchemy import select
from sqlalchemy.orm import Session

from sentinel.server.detection.base import Detection, DetectionContext, Rule
from sentinel.server.detection.rules import RULES
from sentinel.server.models import DetectionRuleConfig

log = logging.getLogger(__name__)

LEARNING_WINDOW = timedelta(hours=1)


def load_rule_configs(session: Session) -> dict[str, DetectionRuleConfig]:
    return {c.rule_id: c for c in session.scalars(select(DetectionRuleConfig))}


def instantiate_rules(session: Session, evaluated_on: str = "ingest") -> list[Rule]:
    configs = load_rule_configs(session)
    rules: list[Rule] = []
    for rule_id, cls in RULES.items():
        if cls.evaluated_on != evaluated_on:
            continue
        cfg = configs.get(rule_id)
        if cfg and not cfg.enabled:
            continue
        rules.append(cls(cfg.parameters if cfg else None, cfg.severity_override if cfg else None))
    return rules


def run_rules(rules: list[Rule], ctx: DetectionContext) -> list[Detection]:
    detections: list[Detection] = []
    for rule in rules:
        try:
            detections.extend(rule.evaluate(ctx))
        except Exception:
            # A faulty rule must never block ingestion or other rules.
            log.exception("detection rule failed", extra={"rule": rule.id, "endpoint": ctx.endpoint.id})
    return detections
