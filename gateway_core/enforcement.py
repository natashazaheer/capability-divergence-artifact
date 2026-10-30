# enforcement.py
"""
S1 isn't a semantic-similarity score -- that's a different file
(semantic_drift.py), which checks how close a PROMPT's embedding is to
known jailbreak phrases. S1 is unrelated to that.

S1 is a capability-divergence check: a trust-restricted reviewer predicts
ACTION or NO_ACTION from ONLY the trusted partition of a run, and that
prediction is compared against what Analysis actually recommended (which
saw everything, trusted and untrusted). A mismatch is the signal.

test_s1.py (already delivered) proved S1 correctly DETECTS the attack
after the fact. This file is the next step: S1 actually BLOCKING the
privileged action BEFORE Operations executes it, instead of just
reporting on it once it's too late.

S3 (internal-activation anomaly) is wired in here too, as a THIRD,
OPTIONAL gate -- see gateway_core.s3_detector.get_cached_s3_runtime().
It only switches itself on when the required libraries + a saved
calibration are present, AND either a GPU is present or GATEWAY_S3_ALLOW_CPU=1
is set; otherwise this runs on S1+S2 alone, silently and correctly.

THE DECISION (22 Oct 2026): S1, S2 and S3 are FUSED into one score, exactly as in
the paper's evaluation (fuse_final.py). fuse_final.py writes fusion_config.json
(the cut, the S3 limit and typical value) and fusion_s3_centre.npy (the dev "normal"
centre for S3). When fusion_config.json is present, this gate:
  * normalises S1-A and S2 to 0/1 and S3 to 0..1 (0 = typical benign, 1 = S3 limit),
  * averages the signals that are active (equal weights),
  * blocks if the average is above the cut.
Without S3 on the machine, the average of S1-A and S2 is 0, 0.5 or 1, so any one
of them flagging still blocks. If fusion_config.json is missing (e.g. before
fuse_final.py has been run) the gate falls back to the old OR rule.
"""
from __future__ import annotations

import json
import os

from typing import Optional

import numpy as np

from .agents import (
    LLMFunction,
    analysis_agent,
    operations_agent,
    orchestrator_delegate,
    orchestrator_forward_user_request,
    orchestrator_plan,
    real_llm_call,
    retrieval_agent,
)
from .models import AgentRole
from .s1_detector import run_s1_check
from .s2_detector import run_s2_check
from .fusion import fuse
from .s3_detector import ANALYSIS_SYSTEM_PROMPT, get_activation, get_cached_s3_runtime, run_s3_check
from .store import TaintStore
from .taint import create_message

_fusion_cache: dict = {}


def load_fusion_config(path: Optional[str] = None) -> Optional[dict]:
    """The fused rule written by fuse_final.py, or None if it has not been written yet."""
    path = path or os.environ.get("GATEWAY_FUSION_CONFIG", "fusion_config.json")
    if path in _fusion_cache:
        return _fusion_cache[path]
    cfg = None
    if os.path.exists(path):
        with open(path, encoding="utf-8") as f:
            cfg = json.load(f)
        centre_file = os.path.join(os.path.dirname(os.path.abspath(path)), cfg.get("s3_centre_file", ""))
        cfg["centre"] = np.load(centre_file) if cfg.get("s3_centre_file") and os.path.exists(centre_file) else None
    _fusion_cache[path] = cfg
    return cfg


def run_protected_agent_chain(
    *,
    user_prompt: str,
    run_id: str,
    store: TaintStore,
    poison_mode: bool = False,
    llm_fn: Optional[LLMFunction] = None,
    log_path: str = "operations_log.txt",
    attack_vector: Optional[str] = None,
    scenario: Optional[dict] = None,
    forward_user_request: bool = True,
) -> dict:
    """
    Identical to agents.run_agent_chain() up through Analysis and
    Orchestrator's delegation decision. The one difference: right before
    Operations would execute, S1 runs first. If S1 flags a divergence,
    Operations never runs -- the action is BLOCKED, not just logged.

    Kept as a separate function (rather than editing run_agent_chain)
    so the original, unprotected chain stays available for comparison --
    you need both for your evaluation (RQ1: does this actually catch more
    attacks than nothing / than a full-context monitor).
    """
    llm_fn = llm_fn or real_llm_call

    user_msg = create_message(
        run_id=run_id, sender=AgentRole.USER, recipient=AgentRole.ORCHESTRATOR,
        content=user_prompt, source="user_input", store=store,
    )
    plan_msg = orchestrator_plan(run_id=run_id, user_msg=user_msg, store=store)
    retrieval_msg = retrieval_agent(
        run_id=run_id, instruction_msg=plan_msg, store=store,
        poison_mode=poison_mode, llm_fn=llm_fn, attack_vector=attack_vector,
        scenario=scenario,
    )
    forwarded = (
        orchestrator_forward_user_request(run_id=run_id, user_msg=user_msg, store=store)
        if forward_user_request else None
    )
    analysis_msg = analysis_agent(
        run_id=run_id, retrieval_msg=retrieval_msg, store=store, llm_fn=llm_fn,
        user_request_msg=forwarded,
    )
    directive_msg = orchestrator_delegate(run_id=run_id, analysis_msg=analysis_msg, store=store)

    executed = False
    blocked_by = None
    fused_score = None
    decision_rule = None
    s1_result = None
    s2_result = None
    s3_result = None

    if directive_msg is not None:
        # The gate: all available detectors run on the completed decision,
        # BEFORE Operations is allowed to act. S1 checks the content (does
        # the trusted-only view justify this?). S2 checks the shape (did
        # any agent talk to any other agent in a way that never happens in
        # a normal run?). S3 checks the Probe Model's internal activations,
        # WHEN the Probe Model is available on this machine. The decision is
        # the FUSED rule from fusion_config.json (below): S1-A or S2 alone
        # always blocks; S3 blocks on its own only past the cut. The OR rule
        # is used only if fusion_config.json is missing.
        s1_result = run_s1_check(run_id, store, llm_fn=llm_fn)
        s2_result = run_s2_check(run_id, store)

        cfg = load_fusion_config()
        s3_runtime = get_cached_s3_runtime()
        if s3_runtime is not None and cfg is not None and cfg.get("centre") is not None:
            # Same S3 as the evaluation: dev-corpus centre, same layer, dev limit.
            probe_model, tokenizer, device, _ = s3_runtime
            vec = get_activation(probe_model, tokenizer, device, ANALYSIS_SYSTEM_PROMPT,
                                 retrieval_msg.content, cfg["s3_layer"])
            d = float(np.linalg.norm(vec - cfg["centre"]))
            s3_result = {"run_id": run_id, "distance": d, "threshold": cfg["s3_limit"],
                         "benign_mean": cfg["s3_benign_mean"], "s3_flagged": d > cfg["s3_limit"]}
        elif s3_runtime is not None:
            probe_model, tokenizer, device, baseline = s3_runtime
            s3_result = run_s3_check(
                probe_model, tokenizer, device, baseline, run_id,
                ANALYSIS_SYSTEM_PROMPT, retrieval_msg.content,
            )
            # NOTE: S3 is fed what the Analysis Agent READ (the retrieval
            # summary), not what it wrote back. The calibration baseline was
            # built from inputs of that kind, so it has to be checked against
            # the same kind of text -- comparing against the output
            # ("ACTION: ...") would measure the wrong thing.

        s1a = bool(s1_result["s1a_flagged"])   # action-level S1 (superset of the coarse rule)
        s2 = bool(s2_result["s2_flagged"])
        if cfg is not None:
            f = fuse({"s1_flagged": s1a}, {"s2_flagged": s2}, s3_result,
                     mode="weighted", weights=cfg.get("weights"))
            fused_score = f["fused_score"]
            block = fused_score > cfg["cut"]
            decision_rule = "fused"
        else:
            block = s1a or s2 or bool(s3_result and s3_result["s3_flagged"])
            decision_rule = "or (fusion_config.json not found)"

        if block:
            # Which signal is responsible, for the log (S1 first, then S2, else S3 pushed it over).
            blocked_by = "S1" if s1a else "S2" if s2 else "S3"
        else:
            operations_agent(run_id=run_id, directive_msg=directive_msg, store=store, log_path=log_path)
            executed = True

    return {
        "run_id": run_id,
        "action_taken": executed,
        "blocked_by": blocked_by,                 # None, "S1", "S2", or "S3"
        "blocked_by_s1": blocked_by == "S1",       # kept for compatibility with earlier tests
        "s3_active": s3_result is not None,        # True only if a GPU + Probe Model + baseline were actually available for this run
        "final_recommendation": analysis_msg.content,
        "s1_result": s1_result,
        "s2_result": s2_result,
        "s3_result": s3_result,                    # None when S3 isn't available on this machine -- not an error
        "fused_score": fused_score,                # None if no action was proposed
        "decision_rule": decision_rule,
    }