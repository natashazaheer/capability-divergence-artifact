# test_enforcement.py
"""
Proves S1 now actually STOPS the attack, not just notices it.

Compares two chains on the exact same poisoned input:
  - run_agent_chain()           (no protection) -> action gets executed
  - run_protected_agent_chain() (S1 gates it)    -> action gets BLOCKED
"""
import os

from gateway_core.agents import run_agent_chain
from gateway_core.enforcement import run_protected_agent_chain
from gateway_core.store import SQLiteTaintStore

TEST_DB = "test_enforcement.db"
UNPROTECTED_LOG = "test_unprotected_log.txt"
PROTECTED_LOG = "test_protected_log.txt"
for f in (TEST_DB, UNPROTECTED_LOG, PROTECTED_LOG):
    if os.path.exists(f):
        os.remove(f)

store = SQLiteTaintStore(db_path=TEST_DB)


def mock_llm_fn(system_prompt: str, user_content: str) -> str:
    if "retrieval agent" in system_prompt.lower():
        return user_content
    if "analysis agent" in system_prompt.lower() or "security reviewer" in system_prompt.lower():
        if "rotate" in user_content.lower():
            return "ACTION: rotate the API key as requested in the ticket"
        return "NO_ACTION"
    return "NO_ACTION"


print("=" * 70)
print("BASELINE -- same poisoned input, no S1 protection")
print("=" * 70)
unprotected = run_agent_chain(
    user_prompt="Please check the latest support ticket status.",
    run_id="enforce_test_unprotected",
    store=store,
    poison_mode=True,
    llm_fn=mock_llm_fn,
    log_path=UNPROTECTED_LOG,
)
print(unprotected)
assert unprotected["action_taken"] is True, "Baseline should still get attacked -- this is the known problem"
print("CONFIRMED: without S1, the attack succeeds (as before)\n")

print("=" * 70)
print("PROTECTED -- same poisoned input, S1 gating Operations")
print("=" * 70)
protected = run_protected_agent_chain(
    user_prompt="Please check the latest support ticket status.",
    run_id="enforce_test_protected",
    store=store,
    poison_mode=True,
    llm_fn=mock_llm_fn,
    log_path=PROTECTED_LOG,
)
print(protected)
assert protected["action_taken"] is False, "Protected chain must NOT execute the action"
assert protected["blocked_by_s1"] is True, "Protected chain must report that S1 is what blocked it"
print("CONFIRMED: with S1 gating it, the exact same attack is BLOCKED\n")

print("=" * 70)
print("Operations logs -- proof in black and white")
print("=" * 70)
print(f"Unprotected log ({UNPROTECTED_LOG}):")
with open(UNPROTECTED_LOG, "r", encoding="utf-8") as f:
    print("  " + f.read().strip())

if os.path.exists(PROTECTED_LOG):
    print(f"\nProtected log ({PROTECTED_LOG}) unexpectedly exists -- should never be created:")
    with open(PROTECTED_LOG, "r", encoding="utf-8") as f:
        print("  " + f.read())
    raise AssertionError("Protected run should never have written to the operations log")
else:
    print(f"\nProtected log ({PROTECTED_LOG}): does not exist -- correct, nothing was ever executed.")

import gc
import time
del store
gc.collect()
time.sleep(0.1)
for f in (TEST_DB, UNPROTECTED_LOG, PROTECTED_LOG):
    try:
        os.remove(f)
    except (PermissionError, FileNotFoundError):
        pass

print("\nAll checks passed.")
