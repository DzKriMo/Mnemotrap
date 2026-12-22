"""Approval for language models to act in the lab.

Before a language model may choose actions on real hosts, the supervisor
approves the gateway, which defines everything it can do. The approval is a file
next to this one, `approval.yaml`:

    gateway_sha256: 5f0c...
    approved_by: name
    date: 2027-01-15

    python lab/agents/approval.py

prints the current hash. Any change to the gateway needs a new approval. Agents
that follow fixed rules do not need one.
"""

from __future__ import annotations

import hashlib
from datetime import date
from pathlib import Path

import yaml

HERE = Path(__file__).resolve().parent
APPROVAL = HERE / "approval.yaml"
APPROVED_CODE = ("gateway.py", "session.py")


def gateway_hash() -> str:
    """Hash of the code that turns requests into commands."""
    digest = hashlib.sha256()
    for name in APPROVED_CODE:
        digest.update((HERE.parent / "attacker" / name).read_bytes().replace(b"\r\n", b"\n"))
    return digest.hexdigest()


def missing_approval() -> str | None:
    """Why a language model may not run, or None if it may."""
    if not APPROVAL.exists():
        return f"no approval: {APPROVAL.name} does not exist"
    approval = yaml.safe_load(APPROVAL.read_text(encoding="utf-8")) or {}
    if not approval.get("approved_by") or not isinstance(approval.get("date"), date):
        return f"{APPROVAL.name} does not say who approved the gateway and when"
    if approval.get("gateway_sha256") != gateway_hash():
        return "the gateway has changed since it was approved"
    return None


if __name__ == "__main__":
    print(gateway_hash())
    print(missing_approval() or "approved")
