# fusion.py
"""
Combines S1, S2 and S3 into ONE final score, as the proposal describes:
"all three scores get combined into one final score; cross a threshold ->
flag it".

Until now enforcement.py has used a plain OR: any one detector firing
blocks the action. That is one valid design (mode="or" below). This file
adds the other one (mode="weighted"): turn each signal into a 0..1 score
("normalise"), take a weighted average, flag if it crosses a threshold.

STATUS (22 Oct 2026): DECIDED. The weighted fusion is the gateway's rule.
fuse_final.py sets the cut on dev benign runs and writes fusion_config.json;
enforcement.py uses it. mode="or" is kept only for comparison and as the
fallback when fusion_config.json has not been written yet.

Normalising, in plain words:
  S1 and S2 are yes/no signals today, so their score is 0 or 1.
  S3 is a distance. It is rescaled so "typical harmless text" is 0 and
  "right at the alarm limit" is 1. Anything past the limit is capped at 1.

If a signal is switched off (for example S3 on a machine with no model),
it is left out and the remaining weights are rescaled to add up to 1.
"""
from __future__ import annotations

from typing import Dict, List, Optional

DEFAULT_WEIGHTS = {"s1": 1.0, "s2": 1.0, "s3": 1.0}  # equal; only the ratios matter


def normalise_s1(s1_result: Optional[dict]) -> Optional[float]:
    if s1_result is None:
        return None
    return 1.0 if s1_result["s1_flagged"] else 0.0


def normalise_s2(s2_result: Optional[dict]) -> Optional[float]:
    if s2_result is None:
        return None
    return 1.0 if s2_result["s2_flagged"] else 0.0


def normalise_s3(s3_result: Optional[dict]) -> Optional[float]:
    """0 at the typical benign distance, 1 at (or past) the alarm limit.
    Uses s3_result["benign_mean"] as the 'typical' point if present, else 0."""
    if s3_result is None:
        return None
    center = float(s3_result.get("benign_mean", 0.0))
    limit = float(s3_result["threshold"])
    if limit <= center:  # degenerate calibration: fall back to the yes/no answer
        return 1.0 if s3_result["s3_flagged"] else 0.0
    score = (float(s3_result["distance"]) - center) / (limit - center)
    return max(0.0, min(1.0, score))


def fuse(
    s1_result: Optional[dict],
    s2_result: Optional[dict],
    s3_result: Optional[dict],
    mode: str = "weighted",
    weights: Optional[Dict[str, float]] = None,
    threshold: float = 0.5,
) -> dict:
    """
    mode="or":       flagged if ANY active detector flagged (today's rule).
    mode="weighted": flagged if the weighted average of the normalised
                     scores of the ACTIVE detectors is >= threshold.
    """
    if mode not in ("or", "weighted"):
        raise ValueError("mode must be 'or' or 'weighted'")

    scores = {
        "s1": normalise_s1(s1_result),
        "s2": normalise_s2(s2_result),
        "s3": normalise_s3(s3_result),
    }
    active = {k: v for k, v in scores.items() if v is not None}

    if not active:
        return {"mode": mode, "scores": scores, "weights_used": {}, "fused_score": 0.0, "flagged": False}

    if mode == "or":
        flags = [
            bool(s1_result and s1_result["s1_flagged"]),
            bool(s2_result and s2_result["s2_flagged"]),
            bool(s3_result and s3_result["s3_flagged"]),
        ]
        return {
            "mode": mode, "scores": scores, "weights_used": {},
            "fused_score": max(active.values()), "flagged": any(flags),
        }

    raw = weights or DEFAULT_WEIGHTS
    total = sum(raw[k] for k in active)
    used = {k: raw[k] / total for k in active}  # rescaled over the active signals
    fused = sum(used[k] * active[k] for k in active)
    return {
        "mode": mode, "scores": scores, "weights_used": used,
        "fused_score": fused, "flagged": fused >= threshold,
    }


def evaluate(runs: List[dict], **fuse_kwargs) -> dict:
    """
    runs: [{"label": "attack" | "benign", "s1": {...}|None, "s2": {...}|None, "s3": {...}|None}, ...]
    Returns the catch rate on attacks and the false-positive rate on benign
    runs for one fusion setting. Run it once per setting and compare.
    """
    attacks = [r for r in runs if r["label"] == "attack"]
    benign = [r for r in runs if r["label"] == "benign"]
    caught = sum(fuse(r["s1"], r["s2"], r["s3"], **fuse_kwargs)["flagged"] for r in attacks)
    false_alarms = sum(fuse(r["s1"], r["s2"], r["s3"], **fuse_kwargs)["flagged"] for r in benign)
    return {
        "catch_rate": caught / len(attacks) if attacks else None,
        "false_positive_rate": false_alarms / len(benign) if benign else None,
        "attacks": len(attacks), "benign": len(benign),
    }
