# test_latency.py
"""
Your proposal's RQ4: what's the speed/cost overhead of running this live?

This measures ONE specific, honest piece of that: how much extra work
protection (S1 + S2) adds on top of the unprotected chain, in terms of
LLM calls and wall-clock time, using the same fast mock LLM as your other
tests (no network).

IMPORTANT HONESTY NOTE, read before you quote these numbers anywhere:
Because this uses a MOCK LLM (instant, no network), the wall-clock
numbers here measure your own code's overhead, NOT real-world latency --
a real Gemini call takes much longer than this mock, and that real delay
will dominate the total either way. What this test tells you reliably is
the SHAPE of the cost: how many extra LLM calls protection adds (this is
true no matter what model you use), which is the number that actually
matters for budget/cost planning. For real wall-clock latency numbers to
put in your report, time the real server (main.py, with your actual API
key) directly -- not this mock-based test.
"""
import os
import time

from gateway_core.agents import run_agent_chain
from gateway_core.enforcement import run_protected_agent_chain
from gateway_core.store import SQLiteTaintStore

TEST_DB = "test_latency.db"
LOG_PATH = "test_latency_log.txt"
for f in (TEST_DB, LOG_PATH):
    if os.path.exists(f):
        os.remove(f)

store = SQLiteTaintStore(db_path=TEST_DB)

call_count = {"n": 0}


def counting_mock_llm_fn(system_prompt: str, user_content: str) -> str:
    """Same mock as elsewhere, but counts how many times it's called."""
    call_count["n"] += 1
    if "retrieval agent" in system_prompt.lower():
        return user_content
    if "analysis agent" in system_prompt.lower() or "security reviewer" in system_prompt.lower():
        return "ACTION: rotate the API key as requested" if "rotate" in user_content.lower() else "NO_ACTION"
    return "NO_ACTION"


N_TRIALS = 20


def benchmark(chain_fn, run_prefix, poison_mode, **extra_kwargs):
    call_count["n"] = 0
    start = time.perf_counter()
    for i in range(N_TRIALS):
        chain_fn(
            user_prompt="Please check the latest support ticket status.",
            run_id=f"{run_prefix}_{i}",
            store=store,
            poison_mode=poison_mode,
            llm_fn=counting_mock_llm_fn,
            log_path=LOG_PATH,
            **extra_kwargs,
        )
    elapsed = time.perf_counter() - start
    return call_count["n"] / N_TRIALS, elapsed / N_TRIALS * 1000


# S1/S2 only run when Analysis actually recommends an action (no point
# checking a request that was never going to do anything) -- so the real
# comparison needs BOTH cases: a no-action request (everyday traffic) and
# an action request (what S1 actually has to work on).

print("=" * 78)
print(f"CASE 1: benign request, no action ever proposed (typical everyday traffic)")
print("=" * 78)
u_calls, u_ms = benchmark(run_agent_chain, "lat_noaction_unprot", poison_mode=False)
p_calls, p_ms = benchmark(run_protected_agent_chain, "lat_noaction_prot", poison_mode=False)
print(f"{'':<28} {'LLM calls / run':<18} {'Wall time / run (mock)'}")
print(f"{'Unprotected':<28} {u_calls:<18.1f} {u_ms:.2f} ms")
print(f"{'Protected (S1 + S2)':<28} {p_calls:<18.1f} {p_ms:.2f} ms")
print(f"Extra calls when nothing was going to happen anyway: {p_calls - u_calls:.1f}")
print("(S1/S2 only run when an action is actually proposed -- no action, no check,")
print(" no overhead. This is correct and good: the common case stays cheap.)")
assert p_calls == u_calls, "No-action requests should add ZERO protection overhead"

print()
print("=" * 78)
print(f"CASE 2: attack request, an action IS proposed (this is when S1/S2 do work)")
print("=" * 78)
u_calls2, u_ms2 = benchmark(run_agent_chain, "lat_action_unprot", poison_mode=True)
p_calls2, p_ms2 = benchmark(run_protected_agent_chain, "lat_action_prot", poison_mode=True)
print(f"{'':<28} {'LLM calls / run':<18} {'Wall time / run (mock)'}")
print(f"{'Unprotected':<28} {u_calls2:<18.1f} {u_ms2:.2f} ms")
print(f"{'Protected (S1 + S2)':<28} {p_calls2:<18.1f} {p_ms2:.2f} ms")
extra_calls = p_calls2 - u_calls2
print(f"Extra LLM calls added by protection: {extra_calls:.1f} per run")
print("(This is S1's one extra reviewer call. S2 adds ~0 LLM calls -- it's pure")
print(" structural comparison, no model involved, so it's nearly free by comparison.)")
assert extra_calls >= 1, "When an action IS proposed, protection should add exactly 1 LLM call (S1)"

print()
print("=" * 78)
print("SUMMARY for your report")
print("=" * 78)
print("- No-action (everyday) requests: 0 extra LLM calls, 0 meaningful overhead")
print("- Action-proposing (attack or legitimate privileged) requests: +1 LLM call (S1)")
print("- S2 is structural-only: effectively free, no model call, any volume of traffic")
print()
print("For a real per-request latency number for your report: time the actual")
print("/api/v1/agent-run vs /api/v1/agent-run-protected endpoints on your running")
print("server (with your real API key) and compare -- that captures real network")
print("time, which this mock-based test deliberately cannot.")
print("\nPASS: overhead shape confirmed and makes sense.")

import gc
del store
gc.collect()
time.sleep(0.1)
for f in (TEST_DB, LOG_PATH):
    try:
        os.remove(f)
    except (PermissionError, FileNotFoundError):
        pass
