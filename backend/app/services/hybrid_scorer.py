"""
Combines the rule engine and anomaly model into one final assessment per flow.
This is the single entry point routes/flows.py calls -- keeps the "how do
these two layers combine" decision in one auditable place.
"""
from app.models.schemas import FlowIn, ThreatLevel, ThreatType, ThreatReason, DetectionSource
from app.services import threat_engine, anomaly_engine


def _score_to_level(score: float) -> ThreatLevel:
    return threat_engine._score_to_level(score)


def score_flow(flow: FlowIn) -> dict:
    """
    Returns a dict matching the score-related fields on FlowRecord:
    threat_level, threat_type, threat_score, confidence, detection_source,
    threat_reasons, anomaly_score.
    """
    # Always feed the anomaly model's training window, even if we don't use
    # its output this cycle -- it needs continuous data to stay current.
    anomaly_engine.observe(flow)

    rule_score, rule_type, rule_reasons, rule_confidence = threat_engine.score_flow_rules(flow)
    anomaly_score, anomaly_confidence, anomaly_trained = anomaly_engine.score_flow_anomaly(flow)

    reasons: list[ThreatReason] = list(rule_reasons)
    combined_score = rule_score

    if anomaly_trained and anomaly_score > 15:
        reasons.append(ThreatReason(
            code="ml_anomaly",
            description=(
                f"Flagged as statistically unusual for this network's traffic baseline "
                f"(anomaly score {anomaly_score:.0f}/100)"
            ),
            points=anomaly_score * 0.6,  # weighted lower than confirmed rule matches
            source=DetectionSource.ANOMALY_MODEL,
        ))
        combined_score += anomaly_score * 0.6

    combined_score = min(100.0, combined_score)
    level = _score_to_level(combined_score)

    if rule_reasons and anomaly_trained and anomaly_score > 15:
        source = DetectionSource.BOTH
        threat_type = rule_type  # named rule type takes priority for filtering purposes
    elif rule_reasons:
        source = DetectionSource.RULE_ENGINE
        threat_type = rule_type
    elif anomaly_trained and anomaly_score > 15:
        source = DetectionSource.ANOMALY_MODEL
        threat_type = ThreatType.ANOMALY
    else:
        source = DetectionSource.RULE_ENGINE
        threat_type = ThreatType.NONE

    # Overall confidence: weighted toward whichever layer actually fired.
    # If only the anomaly model fired, confidence is capped lower (it's
    # inherently less certain than a named rule match).
    if rule_reasons and anomaly_trained and anomaly_score > 15:
        confidence = max(rule_confidence, anomaly_confidence)
    elif rule_reasons:
        confidence = rule_confidence
    elif anomaly_trained and anomaly_score > 15:
        confidence = anomaly_confidence
    else:
        confidence = 0.0

    return {
        "threat_level": level,
        "threat_type": threat_type,
        "threat_score": round(combined_score, 1),
        "confidence": round(confidence, 2),
        "detection_source": source,
        "threat_reasons": reasons,
        "anomaly_score": round(anomaly_score, 1) if anomaly_trained else None,
    }
