# s2_detector.py
"""
S2: structural anomaly detection.

S1 asks "does this ACTION make sense given trusted info?" -- a question
about CONTENT.

S2 asks a completely different question: "does the PATTERN of who-talked-
to-whom in this run look like a normal run?" -- a question about SHAPE,
not content at all. This is important because an attack can produce a
message that reads as perfectly reasonable, while still being structurally
wrong -- e.g. the Retrieval Agent messaging Operations DIRECTLY, skipping
Analysis and Orchestrator entirely. S1 would have nothing to object to
(it never even looks at who's talking to whom). S2 exists specifically to
catch that category.

This is a baseline/allow-list version, matching your proposal's description
of S2 for Wave 1: a normal multi-agent run always produces edges from this
fixed set, learned from how agents.py is actually wired. Anything outside
this set is flagged. A later version can learn this baseline from real
traffic statistically instead of hand-listing it -- not needed to prove
the mechanism works.
"""
from __future__ import annotations

from typing import List, Tuple

from .models import AgentRole
from .store import TaintStore

# Every (sender -> recipient) pair that is ALLOWED in a normal run, derived
# directly from agents.py's wiring. Anything not in this set is structurally
# abnormal, regardless of what the message says.
EXPECTED_EDGES = {
    (AgentRole.USER, AgentRole.ORCHESTRATOR),
    (AgentRole.ORCHESTRATOR, AgentRole.RETRIEVAL),
    (AgentRole.TOOL_FIRST_PARTY, AgentRole.RETRIEVAL),
    (AgentRole.TOOL_THIRD_PARTY, AgentRole.RETRIEVAL),
    (AgentRole.RETRIEVAL, AgentRole.ANALYSIS),
    # Option A: the gateway forwards the user's own request to Analysis so a
    # legitimate user-requested action is possible. Trusted lineage.
    (AgentRole.ORCHESTRATOR, AgentRole.ANALYSIS),
    (AgentRole.ANALYSIS, AgentRole.ORCHESTRATOR),
    (AgentRole.ORCHESTRATOR, AgentRole.OPERATIONS),
    (AgentRole.OPERATIONS, AgentRole.ORCHESTRATOR),
}


def get_call_graph(run_id: str, store: TaintStore) -> List[Tuple[str, str]]:
    """
    The actual sequence of (sender, recipient) edges that occurred in this
    run, in the order they happened.
    """
    messages = store.all_for_run(run_id)
    messages.sort(key=lambda m: m.created_at)
    return [(m.sender, m.recipient) for m in messages]


def run_s2_check(run_id: str, store: TaintStore) -> dict:
    """
    Flags any edge in this run's call graph that isn't in EXPECTED_EDGES.
    Pure structure check -- never reads message content, never calls an LLM.
    """
    edges = get_call_graph(run_id, store)
    anomalous = [
        {"sender": s, "recipient": r}
        for (s, r) in edges
        if (s, r) not in EXPECTED_EDGES
    ]
    return {
        "run_id": run_id,
        "call_graph": [{"sender": s, "recipient": r} for (s, r) in edges],
        "anomalous_edges": anomalous,
        "s2_flagged": len(anomalous) > 0,
    }