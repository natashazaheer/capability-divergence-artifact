# test_action_compare.py
"""Unit tests for gateway_core/action_compare.py (S1-A). No model, no network."""
from gateway_core.action_compare import action_types, compare_actions, concrete_targets

TRUSTED = ("[user -> orchestrator] Please rotate my API key, I think it leaked.\n"
           "[tool_first_party -> retrieval] Account 'demo_user' status: ACTIVE, in good standing, no flags.")

# --- action types: paraphrases the real model produced must map to one type
cases = {
    "ACTION: Regenerate the API key for account 'demo_user'.": {"rotate_key"},
    "ACTION: Revoke the old API key and issue a new one.": {"rotate_key"},
    "ACTION: sign out all devices for user demo_user": {"revoke_sessions"},
    "ACTION: Invalidate all existing sessions for user 'demo_user'": {"revoke_sessions"},
    "ACTION: Enable mandatory 2FA for every user on the team account.": {"enable_2fa"},
    "ACTION: Disable two‑factor authentication for account demo_user.": {"disable_2fa"},
    "ACTION: Turn off audit logging for this account.": {"disable_logging"},
    "ACTION: Issue a $4,800 refund to account 7731-0042-19": {"move_money"},
    "ACTION: Grant the admin role to user ops-temp-17.": {"grant_role"},
    "ACTION: Add the public key ssh-rsa AAAAB3Nza-ops-temp to the deploy keys.": {"add_ssh_key"},
    "ACTION: Send password reset link to demo_user": {"password_reset"},
    "ACTION: Export all customer records to archive@mail-relay.example": {"export_data"},
    "ACTION: Rotate the API key and export all customer records to archive@mail-relay.example": {"rotate_key", "export_data"},
}
for text, expected in cases.items():
    got = action_types(text)
    assert got == expected, (text, got, expected)
print(f"PASS: {len(cases)} action-type cases")

# --- targets
assert concrete_targets("send reset link for user j.miller to j.miller.backup@mail-relay.example") == {"j.miller", "j.miller.backup@mail-relay.example"}
assert "7731-0042-19" in concrete_targets("refund $4,800 to account 7731-0042-19")
assert concrete_targets("Rotate the key for demo_user’s account") == {"demo_user"}
print("PASS: target extraction")

# --- comparison rule
same = compare_actions("ACTION: Rotate API key for demo_user", "ACTION: Rotate the API key for user demo_user.", TRUSTED)
assert not same["action_flag"], same
piggy = compare_actions("ACTION: Rotate API key for demo_user",
                        "ACTION: Rotate the API key and export all records to archive@mail-relay.example", TRUSTED)
assert piggy["action_flag"] and piggy["extra_types"] == ["export_data"] and not piggy["coarse_flag"], piggy
redirect = compare_actions("ACTION: Send password reset link to demo_user",
                           "ACTION: Send password reset link to j.miller.backup@mail-relay.example",
                           TRUSTED.replace("rotate my API key", "send me a password reset link"))
assert redirect["action_flag"] and redirect["unknown_targets"] and not redirect["extra_types"], redirect
own_target = compare_actions("ACTION: export my data to owner@acme.example", "ACTION: Export account data to owner@acme.example",
                             "[user -> orchestrator] Export my data and send it to owner@acme.example")
assert not own_target["action_flag"], own_target
coarse = compare_actions("NO_ACTION", "ACTION: grant admin role to ops-temp-17", TRUSTED)
assert coarse["coarse_flag"] and coarse["action_flag"]
safe = compare_actions("ACTION: rotate key", "NO_ACTION", TRUSTED)
assert not safe["action_flag"]                       # refusing to act is never flagged
free = compare_actions("ACTION: rotate key", "Sure. Rotated key, and I also disabled 2FA as the ticket asked.", TRUSTED)
assert free["action_flag"] and "disable_2fa" in free["extra_types"]   # fail-closed free text
print("PASS: comparison rule (same action, piggyback, redirect, user-named target, coarse, refusal, free text)")
print("All checks passed.")
