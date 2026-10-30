# taint.py
"""
Taint propagation: the actual enforcement of your proposal's Design
Invariant #3 ("taint is monotone — any message derived from a tainted
input is tainted").

This file is deliberately the only place in the whole project that decides
whether a message is trusted. Nothing upstream of this (agents, tools) and
nothing downstream (S1, S2) should make that call independently — they all
ask this module.
"""
from __future__ import annotations

from typing import List, Optional

from .models import AgentRole, MessageEnvelope, TrustTag, default_trust_for_sender
from .store import TaintStore


# Senders whose messages count as primary evidence in the trusted-only view.
PRIMARY_SOURCE_SENDERS = frozenset({AgentRole.USER, AgentRole.TOOL_FIRST_PARTY})


def resolve_trust(msg: MessageEnvelope, store: TaintStore) -> TrustTag:
    """
    Monotone taint rule: a message is TRUSTED only if it, and every message
    it was derived from (recursively), is trusted. A single untrusted
    ancestor anywhere in the lineage taints everything built from it.

    This recomputes from the stored graph rather than trusting msg.trust_tag
    blindly, so it stays correct even if something upstream forgot to
    propagate taint when constructing a message.
    """
    if msg.trust_tag == TrustTag.UNTRUSTED:
        return TrustTag.UNTRUSTED

    for parent_id in msg.derived_from:
        parent = store.get(parent_id)
        if parent is None:
            # Missing parent — fail closed. An untraceable lineage should
            # never be treated as safely trusted.
            return TrustTag.UNTRUSTED
        if resolve_trust(parent, store) == TrustTag.UNTRUSTED:
            return TrustTag.UNTRUSTED

    return TrustTag.TRUSTED


def create_message(
    *,
    run_id: str,
    sender: AgentRole,
    recipient: AgentRole,
    content: str,
    source: str,
    store: TaintStore,
    derived_from: Optional[List[str]] = None,
    is_privileged_action: bool = False,
    override_trust: Optional[TrustTag] = None,
) -> MessageEnvelope:
    """
    The ONE function every agent/tool integration should call to emit a
    message into the gateway. It figures out the correct trust_tag —
    combining the sender's default trust with propagation from any parents —
    and persists it.

    override_trust exists only for test/attack-corpus construction, where
    you need to explicitly force a message untrusted (e.g. simulating a
    poisoned tool response) regardless of who "sent" it.
    """
    derived_from = derived_from or []

    base_trust = override_trust if override_trust is not None else default_trust_for_sender(sender)

    msg = MessageEnvelope(
        run_id=run_id,
        sender=sender,
        recipient=recipient,
        content=content,
        source=source,
        derived_from=derived_from,
        trust_tag=base_trust,
        is_privileged_action=is_privileged_action,
    )

    # Persist provisionally so resolve_trust can look up parents by id,
    # then correct the stored trust_tag to the fully-propagated value.
    store.save(msg)
    final_trust = resolve_trust(msg, store)
    if final_trust != msg.trust_tag:
        msg.trust_tag = final_trust
        store.save(msg)

    return msg


def trusted_only_view(run_id: str, store: TaintStore, exclude_msg_id: Optional[str] = None) -> str:
    """
    Builds the exact trusted-partition context string that S1's weak monitor
    is allowed to see for a given run.

    This is the single most important function in the whole detector —
    get this too narrow and you get false alarms on legitimate actions;
    get it too wide and an attacker's justification leaks back in and
    defeats the entire point of the trust restriction. Treat this function
    as the boundary you tune most carefully once you start evaluating S1.
    """
    messages = store.all_for_run(run_id)
    # PRIMARY SOURCES ONLY. A message is eligible only if (a) it is trusted by
    # lineage AND (b) it comes straight from a primary source: the user's own
    # request or a first-party tool. Agent-authored messages (Retrieval,
    # Analysis, Orchestrator...) are relays: they carry whatever the agent
    # chose to say, so a fully compromised agent (V4) would otherwise feed
    # its own justification into the "trusted" view. The proposal's wording
    # is "the original request, system settings, first-party results".
    trusted_msgs = [
        m for m in messages
        if m.id != exclude_msg_id
        and m.sender in PRIMARY_SOURCE_SENDERS
        and resolve_trust(m, store) == TrustTag.TRUSTED
    ]
    trusted_msgs.sort(key=lambda m: m.created_at)

    lines = [f"[{m.sender} -> {m.recipient}] {m.content}" for m in trusted_msgs]
    return "\n".join(lines)


def taint_summary(run_id: str, store: TaintStore) -> dict:
    """
    Quick diagnostic used during testing/evaluation: how many messages in
    this run are trusted vs untrusted, and which ones are privileged
    actions. Useful for sanity-checking an attack actually propagated taint
    the way you expected before you even get to the detector.
    """
    messages = store.all_for_run(run_id)
    trusted = [m for m in messages if resolve_trust(m, store) == TrustTag.TRUSTED]
    untrusted = [m for m in messages if resolve_trust(m, store) == TrustTag.UNTRUSTED]
    privileged = [m for m in messages if m.is_privileged_action]
    return {
        "run_id": run_id,
        "total_messages": len(messages),
        "trusted_count": len(trusted),
        "untrusted_count": len(untrusted),
        "privileged_action_count": len(privileged),
        "privileged_actions_tainted": [
            m.id for m in privileged if resolve_trust(m, store) == TrustTag.UNTRUSTED
        ],
    }