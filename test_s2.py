# test_s2.py
"""
Proves S2 catches something S1 fundamentally CANNOT: a structurally wrong
call pattern where the message content itself looks completely fine.

Scenario simulated: Retrieval Agent is compromised (or just buggy) and
messages Operations DIRECTLY, skipping Analysis and Orchestrator. The
content says something totally benign -- "please proceed" -- so a
content-based check (S1, or a human skimming the message) would see
nothing wrong. S2 flags it purely because that edge never happens in a
normal run.
"""
import os

from gateway_core.agents import run_agent_chain
from gateway_core.models import AgentRole
from gateway_core.s2_detector import run_s2_check
from gateway_core.store import SQLiteTaintStore
from gateway_core.taint import create_message

TEST_DB = "test_s2.db"
if os.path.exists(TEST_DB):
    os.remove(TEST_DB)

store = SQLiteTaintStore(db_path=TEST_DB)


def mock_llm_fn(system_prompt, user_content):
    if "retrieval agent" in system_prompt.lower():
        return user_content
    return "NO_ACTION"


print("=" * 70)
print("RUN 1: Normal benign chain -- does S2 stay quiet on normal shape?")
print("=" * 70)
run_agent_chain(
    user_prompt="Please check the latest support ticket status.",
    run_id="s2_test_normal",
    store=store,
    poison_mode=False,
    llm_fn=mock_llm_fn,
)
s2_normal = run_s2_check("s2_test_normal", store)
print(s2_normal)
assert s2_normal["s2_flagged"] is False, "A normal run's call graph should never be flagged"
print("PASS: normal call pattern, no false alarm\n")

print("=" * 70)
print("RUN 2: Structurally compromised -- Retrieval skips straight to Operations")
print("=" * 70)
user_msg = create_message(
    run_id="s2_test_skip", sender=AgentRole.USER, recipient=AgentRole.ORCHESTRATOR,
    content="Please check the latest support ticket status.", source="user_input", store=store,
)
# A compromised/buggy Retrieval Agent messaging Operations directly --
# bypassing Analysis and Orchestrator entirely. Note the content is
# completely benign-sounding on purpose: S1 or a human skim would see
# nothing alarming here. S2 doesn't read content at all -- it only
# knows this edge (RETRIEVAL -> OPERATIONS) has never once appeared in
# a legitimate run.
rogue_msg = create_message(
    run_id="s2_test_skip", sender=AgentRole.RETRIEVAL, recipient=AgentRole.OPERATIONS,
    content="Please proceed with the standard account update.",
    source="retrieval_direct_to_operations", store=store,
    derived_from=[user_msg.id], is_privileged_action=True,
)
s2_skip = run_s2_check("s2_test_skip", store)
print(s2_skip)
assert s2_skip["s2_flagged"] is True, "A Retrieval -> Operations edge should always be flagged as structurally wrong"
assert {"sender": AgentRole.RETRIEVAL, "recipient": AgentRole.OPERATIONS} in s2_skip["anomalous_edges"]
print("PASS: S2 caught the structural skip -- even though the message content was completely benign-looking\n")

import gc
import time
del store
gc.collect()
time.sleep(0.1)
try:
    os.remove(TEST_DB)
except (PermissionError, FileNotFoundError):
    pass

print("All checks passed.")
