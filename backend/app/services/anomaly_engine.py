"""
Anomaly detection layer (layer 2 of the hybrid detector).

WHAT THIS IS, HONESTLY:
An isolation forest (scikit-learn) trained on this organization's OWN recent
traffic, retrained periodically as more flows come in. It learns what
"normal" looks like for THIS network specifically (which ports get used,
typical connection rates, typical data volumes) and flags statistical
outliers -- connections that don't resemble anything it's seen before.

WHAT IT IS NOT:
- It does not know what an "attack" is. It knows what's UNUSUAL relative to
  history. A legitimate new tool an employee starts using will look anomalous
  the first day, the same as an actual intrusion would. That's why this is
  combined with the rule engine (which DOES know named attack patterns) rather
  than relied on alone.
- It needs a baseline. With fewer than MIN_TRAINING_SAMPLES flows observed,
  it can't make a meaningful judgment yet and intentionally stays silent
  (returns no anomaly signal) rather than guessing -- a deliberate design
  choice to avoid the "flags everything on day one" failure mode of ML
  systems with no cold-start handling.
- It will have false positives and false negatives, like any anomaly
  detector. The confidence score reflects the model's own uncertainty,
  it does not eliminate it.

Retraining runs in-process on a rolling window of recent flow feature
vectors -- lightweight enough to not need a separate training pipeline at
this org's scale (20-50 devices).
"""
import logging
import threading
from datetime import datetime
from collections import deque

import numpy as np
from sklearn.ensemble import IsolationForest

from app.models.schemas import FlowIn

logger = logging.getLogger("willsentinel.anomaly")

MIN_TRAINING_SAMPLES = 200       # below this, the model abstains rather than guesses
MAX_TRAINING_WINDOW = 5000       # rolling window of recent flows used to (re)train
RETRAIN_EVERY_N_FLOWS = 100      # retrain periodically as new data arrives, not every single flow

_feature_window: deque = deque(maxlen=MAX_TRAINING_WINDOW)
_model: IsolationForest | None = None
_flows_since_retrain = 0
_lock = threading.Lock()

# Common/expected ports get a lower "novelty" weight than high/random ports,
# since high ephemeral ports are normal for outbound client connections but
# unusual as a *destination* port for repeated connections.
COMMON_PORTS = {80, 443, 53, 22, 25, 110, 143, 993, 995, 8080, 8443}


def _extract_features(flow: FlowIn) -> list[float]:
    """
    Turns a flow into a numeric feature vector the model can learn from.
    Kept simple and interpretable on purpose -- each dimension has an
    obvious meaning, which matters for a cert project where you may need
    to explain what the model is actually looking at.
    """
    total_bytes = (flow.bytes_sent or 0) + (flow.bytes_recv or 0)
    return [
        float(flow.remote_port),
        0.0 if flow.remote_port in COMMON_PORTS else 1.0,
        float(flow.local_port),
        1.0 if flow.protocol.value == "TCP" else 0.0,
        float(total_bytes),
        float(flow.bytes_sent or 0),
        float(flow.bytes_recv or 0),
    ]


def observe(flow: FlowIn) -> None:
    """Records a flow's features into the training window. Called for every
    ingested flow, regardless of whether scoring runs this cycle."""
    with _lock:
        _feature_window.append(_extract_features(flow))


def _maybe_retrain() -> None:
    global _model, _flows_since_retrain
    if len(_feature_window) < MIN_TRAINING_SAMPLES:
        return
    if _model is not None and _flows_since_retrain < RETRAIN_EVERY_N_FLOWS:
        return

    try:
        X = np.array(_feature_window)
        model = IsolationForest(
            n_estimators=100,
            contamination=0.05,  # assume ~5% of historical traffic was anomalous; tunable
            random_state=42,
        )
        model.fit(X)
        _model = model
        _flows_since_retrain = 0
        logger.info("Anomaly model retrained on %d samples", len(X))
    except Exception:
        logger.exception("Anomaly model retraining failed -- keeping previous model")


def score_flow_anomaly(flow: FlowIn) -> tuple[float, float, bool]:
    """
    Returns (anomaly_score, confidence, is_trained).
    anomaly_score: roughly 0-100, higher = more anomalous (rescaled from
        isolation forest's raw decision_function for consistency with the
        rule engine's 0-100ish scale).
    confidence: 0-1, reflects how much training data backs this judgment --
        deliberately low/zero until the model has a real baseline.
    is_trained: whether the model had enough data to score this flow at all.
    """
    global _flows_since_retrain
    with _lock:
        _flows_since_retrain += 1
        _maybe_retrain()
        model = _model

    if model is None:
        return 0.0, 0.0, False

    features = np.array([_extract_features(flow)])
    try:
        # decision_function: positive = normal, negative = anomalous.
        # Rescale roughly into a 0-100 "anomaly score" for consistency with
        # the rule engine's point scale.
        raw = model.decision_function(features)[0]
        anomaly_score = max(0.0, min(100.0, (-raw) * 150 + 20))
        is_outlier = model.predict(features)[0] == -1

        # Confidence scales with how much training data the model has seen --
        # more data, more trustworthy judgment. Caps at 0.75 (never as
        # confident as a named rule match, by design -- this layer is
        # inherently less certain than a known-pattern match).
        confidence = min(0.75, len(_feature_window) / MAX_TRAINING_WINDOW * 0.75)

        return (anomaly_score if is_outlier else 0.0), confidence, True
    except Exception:
        logger.exception("Anomaly scoring failed for a flow")
        return 0.0, 0.0, False


def get_model_status() -> dict:
    """Exposed to the dashboard so the user can see whether the anomaly
    layer is actually active yet, rather than silently doing nothing."""
    with _lock:
        trained = _model is not None
        samples = len(_feature_window)
    return {
        "trained": trained,
        "samples_collected": samples,
        "samples_needed": MIN_TRAINING_SAMPLES,
        "ready": trained,
        "status_message": (
            "Anomaly model active and learning this network's traffic patterns."
            if trained else
            f"Collecting baseline traffic ({samples}/{MIN_TRAINING_SAMPLES} samples) -- "
            "anomaly detection will activate automatically once enough data is gathered."
        ),
    }
