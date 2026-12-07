"""LLM classifier v1: fills the OWASP category only where the rule classifier was inconclusive (ADR-004).

Detection, matching, zero-day flags and severity stay deterministic. Only the public title + summary are sent.
"""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field

from app.adapters.llm.gateway import LlmGateway, untrusted
from app.core.models import Advisory, Confidence


class AdvisoryClassification(BaseModel):
    owasp_id: Literal["A01", "A02", "A03", "A04", "A05", "A06", "A07", "A08", "A09", "A10"] | None
    confidence: Literal["high", "medium", "low"]
    rationale: str = Field(max_length=400)


def classify_with_llm(advisories: list[Advisory], gateway: LlmGateway) -> int:
    """Returns the number of advisories classified by the LLM."""
    if not gateway.enabled:
        return 0
    prompt = gateway.prompt("classify_advisory", 1)
    classified = 0
    for adv in advisories:
        if adv.owasp_id is not None:
            continue
        result = gateway.structured(
            AdvisoryClassification, purpose="classify_advisory", model=gateway.settings.llm_classify_model,
            prompt=prompt,
            messages=[{"role": "user", "content": untrusted("advisory", adv.url_hash[:12],
                                                            f"Title: {adv.title}\nSummary: {adv.summary}")}])
        if result is None or result.owasp_id is None or result.confidence == "low":
            continue
        adv.owasp_id = result.owasp_id
        adv.classified_by = "llm"
        adv.classification_confidence = Confidence(result.confidence)
        adv.classification_evidence["owasp"] = {"by": "llm", "prompt": f"{prompt.id}@v{prompt.version}",
                                                "model": gateway.settings.llm_classify_model,
                                                "rationale": result.rationale[:200]}
        classified += 1
    return classified
