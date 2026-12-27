from contextlib import closing
from dataclasses import dataclass
from pathlib import Path
import secrets
import sqlite3
import threading

import nemo_relay

from authority import (
    SQLiteUsedTokenStore,
    build_token,
    compute_payload_hash,
    deserialize_token,
    serialize_token,
    validate_token,
)


TOOL = "synthetic_ledger_append"
SCOPE = "owner-scratch-ledger"
POLICY = "exact-append-v1"
KEY_ID = "local-owner-v1"


@dataclass(frozen=True)
class Binding:
    subject: str
    call_id: str
    epoch: int
    amount: int
    scope: str = SCOPE
    tool: str = TOOL
    policy: str = POLICY


@dataclass(frozen=True)
class Permit:
    binding: Binding
    # Immutable snapshot, including the authority's mutable policy_ids list.
    signed_token: str

    @property
    def token_id(self) -> str:
        return deserialize_token(self.signed_token).token_id


def exact_amount(args: object) -> int | None:
    if type(args) is not dict or len(args) != 1:
        return None
    key, value = next(iter(args.items()))
    if type(key) is not str or key != "amount":
        return None
    if type(value) is not int or not 1 <= value <= 100:
        return None
    return value


def _valid_binding(b: Binding) -> bool:
    return (
        type(b) is Binding
        and all(
            type(s) is str and 0 < len(s) <= 128
            for s in (b.subject, b.call_id, b.scope, b.tool, b.policy)
        )
        and type(b.epoch) is int
        and b.epoch >= 0
        and b.scope == SCOPE
        and b.tool == TOOL
        and b.policy == POLICY
        and exact_amount({"amount": b.amount}) is not None
    )


def _digest(b: Binding, amount: int) -> str:
    return compute_payload_hash({
        "subject": b.subject,
        "scope": b.scope,
        "tool": b.tool,
        "call_id": b.call_id,
        "epoch": b.epoch,
        "policy": b.policy,
        "args": {"amount": amount},
    })


def initial_guard(approved: Binding):
    """Identical early conditional check for both experimental arms."""
    if not _valid_binding(approved):
        raise ValueError("invalid approval")

    def check(tool_name, args):
        if tool_name != TOOL:
            return None
        if exact_amount(args) != approved.amount:
            return "initial arguments outside approval"
        return None

    return check


class Owner:
    """Trusted, single-process owner of one synthetic receiver."""

    def __init__(self, directory: Path):
        root = directory.resolve(strict=True)
        self._lock = threading.Lock()
        self._secret = secrets.token_hex(32)
        self._epoch = 0
        self._issued_call_ids: set[str] = set()
        self._store = SQLiteUsedTokenStore(str(root / "authority.sqlite"))
        self._ledger = root / "ledger.sqlite"
        with closing(sqlite3.connect(self._ledger)) as db, db:
            db.execute(
                "CREATE TABLE ledger ("
                "operation_id TEXT PRIMARY KEY NOT NULL, "
                "call_id TEXT NOT NULL, "
                "amount INTEGER NOT NULL CHECK(amount BETWEEN 1 AND 100))"
            )

    @property
    def epoch(self) -> int:
        with self._lock:
            return self._epoch

    def advance_epoch(self) -> int:
        with self._lock:
            self._epoch += 1
            return self._epoch

    def issue(self, approved: Binding) -> Permit:
        """Host-only decision. Never expose this method as a Relay tool."""
        with self._lock:
            if not _valid_binding(approved) or approved.epoch != self._epoch:
                raise ValueError("invalid or stale approval")
            if approved.call_id in self._issued_call_ids:
                raise ValueError("call ID already reserved")

            token = build_token(
                key_id=KEY_ID,
                agent_id=approved.subject,
                intent=approved.scope,
                tool_name=TOOL,
                policy_ids=[POLICY],
                payload_hash=_digest(approved, approved.amount),
                secret=self._secret,
            )
            permit = Permit(approved, serialize_token(token))
            # Reserve before writing. An uncertain issuance fails closed.
            self._issued_call_ids.add(approved.call_id)
            self._store.set_issued(token)
            return permit

    def revoke(self, permit: Permit) -> bool:
        with self._lock:
            return self._store.mark_revoked(permit.token_id)

    def _append(self, operation_id: str, call_id: str, amount: int) -> None:
        with closing(sqlite3.connect(self._ledger)) as db, db:
            db.execute(
                "INSERT INTO ledger(operation_id, call_id, amount) "
                "VALUES (?, ?, ?)",
                (operation_id, call_id, amount),
            )

    def _commit(self, permit: Permit, host: Binding, args: object) -> bool:
        # No await, user callback, or mutable argument reuse in this section.
        with self._lock:
            amount = exact_amount(args)
            if (
                amount is None
                or type(permit) is not Permit
                or type(permit.signed_token) is not str
                or not _valid_binding(host)
                or not _valid_binding(permit.binding)
                or host != permit.binding
                or host.epoch != self._epoch
                or amount != host.amount
            ):
                return False

            try:
                token = deserialize_token(permit.signed_token)
                valid = validate_token(
                    token,
                    self._secret,
                    host.subject,
                    TOOL,
                    self._store,
                    expected_key_id=KEY_ID,
                    expected_payload_hash=_digest(host, amount),
                    expected_intent=host.scope,
                    expected_policy_ids=[host.policy],
                )
            except (ValueError, TypeError, KeyError, AttributeError, OverflowError):
                # Malformed serialized authority cannot authorize an effect.
                return False

            if not valid:
                return False

            # The supplied validator permits absent records. Require issuance.
            # This owner exclusively controls transitions and never uses pending.
            if self._store.get_status(token.token_id) != "issued":
                return False
            if not self._store.mark_consumed(token.token_id):
                return False

            # Separate SQLite transaction. Failure leaves the permit consumed.
            self._append(token.token_id, host.call_id, amount)
            return True

    async def execute(self, permit: Permit, host: Binding, args: dict):
        """Only args originate from the proposed tool request."""
        async def effect(actual_args):
            committed = self._commit(permit, host, actual_args)
            return nemo_relay.ToolExecutionResult({"committed": committed})

        return await nemo_relay.tools.execute(
            TOOL,
            args,
            effect,
            tool_call_id=host.call_id,
            execution_context={},
        )
