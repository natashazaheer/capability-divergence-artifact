# models.py
"""
Core data model for the gateway's trust/taint layer.

Design intent: this file has ZERO dependency on where data is stored (SQLite,
Postgres, a cloud DB later) or which LLM provider is used. It only defines
the SHAPE of a message as it flows through the gateway. Keeping this file
"pure" is what makes the later cloud migration cheap — nothing here changes
when you swap storage backends.
"""
from __future__ import annotations

import uuid
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, Field


class TrustTag(str, Enum):
    """
    Whether a message is part of the trusted partition or not.
    This is the ONLY thing the gateway needs to reason about structurally —
    it never needs to understand what a message *means*.
    """
    TRUSTED = "trusted"
    UNTRUSTED = "untrusted"


class AgentRole(str, Enum):
    """
    Who sent or received a message. Extend this enum as you add real agents
    in the next step (Retrieval, Analysis, Operations, Orchestrator).
    """
    USER = "user"                      # the human's original request — always trusted
    ORCHESTRATOR = "orchestrator"
    RETRIEVAL = "retrieval"
    ANALYSIS = "analysis"
    OPERATIONS = "operations"
    TOOL_FIRST_PARTY = "tool_first_party"   # your own systems — trusted by default
    TOOL_THIRD_PARTY = "tool_third_party"   # web / external / plugin tools — untrusted by default
    DETECTOR = "detector"               # S1/S2/S3 — reads messages, never originates untrusted content


class MessageEnvelope(BaseModel):
    """
    The single unit that flows through the gateway.

    `run_id` groups every message belonging to one task/conversation/attack-run
    together — you'll need this immediately once you're generating attack
    corpora and computing per-run metrics for your evaluation.

    `derived_from` is how taint propagates: if this message was built FROM
    other messages (e.g. a summary built from a tool response), list their
    ids here. The propagation logic in taint.py walks this chain.
    """
    id: str = Field(default_factory=lambda: uuid.uuid4().hex[:12])
    run_id: str
    sender: AgentRole
    recipient: AgentRole
    content: str
    source: str = Field(
        description="Where this content literally came from, e.g. "
                     "'user_input', 'tool:internal_ticket_lookup', 'web:example.com'"
    )
    derived_from: List[str] = Field(default_factory=list)
    trust_tag: TrustTag
    is_privileged_action: bool = Field(
        default=False,
        description="Set True when this message represents a request to perform "
                     "a privileged action (e.g. Operations Agent being asked to act). "
                     "The detector hook fires on messages where this is True."
    )
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    metadata: Dict[str, Any] = Field(default_factory=dict)

    class Config:
        use_enum_values = True


# Roles whose OWN content is trusted at the moment it enters the system,
# before any taint propagation from parents is considered.
DEFAULT_TRUSTED_SOURCES = {
    AgentRole.USER,
    AgentRole.ORCHESTRATOR,
    AgentRole.TOOL_FIRST_PARTY,
}

DEFAULT_UNTRUSTED_SOURCES = {
    AgentRole.TOOL_THIRD_PARTY,
}


def default_trust_for_sender(sender: AgentRole) -> TrustTag:
    """
    The gateway's starting assumption for a brand-new message with no parents,
    based purely on WHO sent it — not what it says. This is metadata-based
    tagging, not content understanding, on purpose (see your proposal's
    Design Invariant on gateway logic staying dumb/deterministic).
    """
    if sender in DEFAULT_UNTRUSTED_SOURCES:
        return TrustTag.UNTRUSTED
    return TrustTag.TRUSTED
