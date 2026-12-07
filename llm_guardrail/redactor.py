"""Policy engine and deterministic redactor for LLM prompts and responses."""

from dataclasses import dataclass
import re
from typing import Dict, Iterable, List, Optional

from llm_guardrail.detectors import Detection, detect_sensitive_content


@dataclass(frozen=True)
class GuardrailOutcome:
    action: str  # ALLOW, REDACT, BLOCK
    sanitized_text: str
    detections: List[Detection]

    def to_dict(self) -> Dict[str, object]:
        return {
            "action": self.action,
            "sanitized_text": self.sanitized_text,
            "detection_count": len(self.detections),
            "categories": sorted({d.category for d in self.detections}),
        }


class GuardrailEngine:
    """Applies FSI DLP redaction and blocks prompt-injection attempts."""

    def __init__(
        self,
        block_on_injection: bool = True,
        allowlist_patterns: Optional[Iterable[str]] = None,
    ) -> None:
        self.block_on_injection = block_on_injection
        self.allowlist = [re.compile(p) for p in (allowlist_patterns or ())]

    def evaluate(self, text: str) -> GuardrailOutcome:
        raw_detections = detect_sensitive_content(text)
        detections = [
            d
            for d in raw_detections
            if not any(p.fullmatch(d.matched_text) for p in self.allowlist)
        ]
        if not detections:
            return GuardrailOutcome("ALLOW", text, [])

        has_injection = any(d.category == "PROMPT_INJECTION" for d in detections)
        if self.block_on_injection and has_injection:
            return GuardrailOutcome("BLOCK", "[BLOCKED BY FSI LLM GUARDRAIL]", detections)

        sanitized = self._redact(text, detections)
        return GuardrailOutcome("REDACT", sanitized, detections)

    @staticmethod
    def _redact(text: str, detections: List[Detection]) -> str:
        redacted = text
        # Replace from right to left to preserve character offsets.
        for d in sorted(detections, key=lambda x: x.span_start, reverse=True):
            redacted = (
                redacted[: d.span_start]
                + f"[REDACTED:{d.category}]"
                + redacted[d.span_end :]
            )
        return redacted


def summarize_outcomes(outcomes: Iterable[GuardrailOutcome]) -> Dict[str, int]:
    """Aggregate ALLOW/REDACT/BLOCK counts for telemetry dashboards."""
    counts = {"ALLOW": 0, "REDACT": 0, "BLOCK": 0}
    for o in outcomes:
        counts[o.action] = counts.get(o.action, 0) + 1
    return counts
