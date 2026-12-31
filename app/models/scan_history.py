"""URL scan history SQLAlchemy model for PHISHGUARD AI."""

import json

from app.models.base import db, utc_now


class URLScanHistory(db.Model):
    """Stores auditable records of URL submissions and local ML assessments.

    Keeps model decision, raw score, calibrated probability, and risk score
    strictly separated in accordance with research and calibration standards.
    """

    __tablename__ = "url_scan_history"

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(
        db.Integer,
        db.ForeignKey("users.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )

    submitted_url = db.Column(db.Text, nullable=False)
    normalized_url = db.Column(db.Text, nullable=True)
    domain = db.Column(db.String(255), nullable=True, index=True)
    scan_status = db.Column(db.String(40), nullable=False, default="pending")

    # Separate scoring outputs (never fabricate or conflate raw scores with probabilities)
    model_decision = db.Column(db.String(32), nullable=True)
    raw_model_score = db.Column(db.Float, nullable=True)
    calibrated_probability = db.Column(db.Float, nullable=True)
    risk_score = db.Column(db.Float, nullable=True)
    risk_level = db.Column(db.String(32), nullable=True)

    # Local model & feature schema provenance
    model_name = db.Column(db.String(120), nullable=True)
    model_version = db.Column(db.String(64), nullable=True)
    feature_schema_version = db.Column(db.String(64), nullable=True)

    # Explainability & request context
    explanation_json = db.Column(db.Text, nullable=True)
    source = db.Column(db.String(32), nullable=False, default="web")
    created_at = db.Column(
        db.DateTime(timezone=True), nullable=False, default=utc_now, index=True
    )

    user = db.relationship("User", back_populates="scans")

    def get_important_signals(self, limit: int = 4) -> list[dict]:
        """Return compact important detection signals stored in explanation_json."""
        if not self.explanation_json:
            return []
        try:
            parsed = json.loads(self.explanation_json)
        except (TypeError, ValueError):
            return []
        if not isinstance(parsed, dict):
            return []
        stored = parsed.get("important_detection_signals")
        if isinstance(stored, list) and stored:
            return stored[:limit]
        signals: list[dict] = []
        rules = parsed.get("rule_assessment")
        if isinstance(rules, dict):
            for sig in rules.get("triggered_signals") or []:
                signals.append(
                    {
                        "source": "rule",
                        "label": str(sig.get("name") or sig.get("rule_id") or ""),
                        "severity": str(sig.get("severity") or "medium").lower(),
                    }
                )
                if len(signals) >= limit:
                    return signals
        expl = parsed.get("explanation")
        if isinstance(expl, dict):
            for feat in expl.get("top_5_influential_features") or []:
                fname = str(feat.get("feature") or "")
                c = float(feat.get("shap_contribution") or 0.0)
                if fname:
                    signals.append(
                        {
                            "source": "shap",
                            "label": f"{fname} ({'+' if c >= 0 else ''}{c:.2f} SHAP)",
                            "severity": "high" if c > 0.5 else ("low" if c < 0 else "medium"),
                        }
                    )
                if len(signals) >= limit:
                    return signals
        return signals

    def to_dict(self, *, include_signals: bool = False) -> dict:
        """Serialize scan history record for JSON responses."""
        payload = {
            "id": self.id,
            "user_id": self.user_id,
            "submitted_url": self.submitted_url,
            "normalized_url": self.normalized_url,
            "domain": self.domain,
            "scan_status": self.scan_status,
            "model_decision": self.model_decision,
            "raw_model_score": self.raw_model_score,
            "calibrated_probability": self.calibrated_probability,
            "risk_score": self.risk_score,
            "risk_level": self.risk_level,
            "model_name": self.model_name,
            "model_version": self.model_version,
            "feature_schema_version": self.feature_schema_version,
            "source": self.source,
            "created_at": self.created_at.isoformat() if self.created_at else None,
        }
        if include_signals:
            payload["important_detection_signals"] = self.get_important_signals()
        return payload

    def __repr__(self) -> str:  # pragma: no cover - debug representation
        return f"<URLScanHistory id={self.id} status={self.scan_status!r}>"
