"""Durable, same-host extension for the fixed synthetic Relay receiver."""

from contextlib import closing, contextmanager
from dataclasses import dataclass, field
from enum import Enum
from hashlib import sha256
from hmac import compare_digest
import json
from pathlib import Path
import sqlite3

import authority
import nemo_relay
import work_anchor as anchor

from authority import (
    SQLiteUsedTokenStore,
    build_token,
    compute_payload_hash,
    deserialize_token,
    serialize_token,
    validate_token,
)
from relay_boundary import (
    Binding,
    KEY_ID,
    POLICY,
    SCOPE,
    TOOL,
    exact_amount,
    initial_guard,
)


class Mode(Enum):
    PLAIN = "plain"
    SEALED = "sealed"
    RISK = "risk"
    ANCHORED_SEALED = "anchored_sealed"


@dataclass(frozen=True)
class Config:
    directory: Path
    namespace: str
    generation: str
    secret: str = field(repr=False)
    mode: Mode = Mode.PLAIN
    anchor_config: anchor.AnchorConfig | None = field(default=None, repr=False)


@dataclass(frozen=True)
class Approval:
    work_id: str
    binding: Binding


@dataclass(frozen=True)
class Permit:
    approval: Approval
    signed_token: str

    @property
    def token_id(self) -> str:
        return deserialize_token(self.signed_token).token_id


@dataclass(frozen=True)
class Receipt:
    namespace: str
    work_id: str
    digest: str
    token_id: str
    call_id: str
    amount: int


@dataclass(frozen=True)
class Recovery:
    state: str
    receipt: Receipt | None = None


class Conflict(ValueError):
    """The supplied identity does not match the durable occurrence."""


def _identifier(value):
    return type(value) is str and 0 < len(value) <= 128


def _valid(approval):
    if type(approval) is not Approval or not _identifier(approval.work_id):
        return False
    b = approval.binding
    return (
        type(b) is Binding
        and all(
            _identifier(value)
            for value in (b.subject, b.call_id, b.scope, b.tool, b.policy)
        )
        and type(b.epoch) is int
        and 0 <= b.epoch <= 9223372036854775807
        and b.scope == SCOPE
        and b.tool == TOOL
        and b.policy == POLICY
        and exact_amount({"amount": b.amount}) is not None
    )


_PIN_SCHEMA = (
    "CREATE TABLE anchor_pin ("
    "singleton INTEGER PRIMARY KEY CHECK(singleton=1), "
    "pin TEXT NOT NULL) STRICT"
)


def _pin(config):
    cfg = config.anchor_config
    if type(cfg) is not anchor.AnchorConfig:
        raise ValueError("exact anchor configuration required")
    return json.dumps({
        "domain": anchor.DOMAIN,
        "version": anchor.VERSION,
        "audience": cfg.audience,
        "anchor_id": cfg.anchor_id,
        "namespace": cfg.namespace,
        "generation": cfg.generation,
        "recipient": anchor.RECIPIENT,
        "directory": str(cfg.directory),
        "secret_fingerprint": sha256(
            b"synthetic-durable-anchor-key-v1\x00" + cfg.secret
        ).hexdigest(),
    }, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def _verify_anchor(config, root):
    cfg = config.anchor_config
    if (
        type(cfg) is not anchor.AnchorConfig
        or type(cfg.directory) is not type(Path())
        or cfg.namespace != config.namespace
        or cfg.generation != config.generation
        or cfg.audience != anchor.AUDIENCE
    ):
        raise ValueError("incorrect anchor configuration")
    anchor.verify(cfg)
    retained = cfg.directory.resolve(strict=True)
    if (
        str(retained) != str(cfg.directory)
        or root == retained
        or root in retained.parents
        or retained in root.parents
    ):
        raise ValueError("independent canonical directories required")


def _check_pin(db, config):
    if config.mode is Mode.ANCHORED_SEALED:
        schema = db.execute(
            "SELECT type,sql FROM sqlite_master WHERE lower(name)='anchor_pin'"
        ).fetchall()
        if schema != [("table", _PIN_SCHEMA)] or db.execute(
            "SELECT singleton,pin FROM anchor_pin LIMIT 2"
        ).fetchall() != [(1, _pin(config))]:
            raise Conflict("invalid mandatory anchor pin")


def _digest(config, approval, amount):
    b = approval.binding
    payload = {
        "namespace": config.namespace,
        "generation": config.generation,
        "work_id": approval.work_id,
        "subject": b.subject,
        "scope": b.scope,
        "tool": b.tool,
        "policy": b.policy,
        "call_id": b.call_id,
        "epoch": b.epoch,
        "args": {"amount": amount},
    }
    if config.mode is Mode.ANCHORED_SEALED:
        payload["mandatory_anchor_v1"] = _pin(config)
    return compute_payload_hash(payload)


def _identity(config, role):
    # A configuration verifier using the existing CFA hash primitive.
    # The externally retained secret must have high entropy.
    payload = {
        "purpose": "synthetic-durable-owner-v2",
        "namespace": config.namespace,
        "generation": config.generation,
        "role": role,
        "mode": config.mode.value,
        "key_id": KEY_ID,
        "secret": config.secret,
    }
    if config.mode is Mode.ANCHORED_SEALED:
        payload["mandatory_anchor_v1"] = _pin(config)
    fingerprint = compute_payload_hash(payload)
    return (config.namespace, config.generation, role, config.mode.value, fingerprint)


@contextmanager
def _connect(path, *, readonly=False):
    mode = "ro" if readonly else "rw"
    uri = path.as_uri() + "?mode=" + mode
    with closing(sqlite3.connect(uri, uri=True, timeout=15)) as db:
        if readonly:
            db.execute("PRAGMA query_only = ON")
        else:
            db.execute("PRAGMA synchronous = FULL")
        with db:
            yield db


def _check_identity(db, config, role):
    rows = db.execute(
        "SELECT namespace, generation, role, mode, fingerprint FROM durable_identity"
    ).fetchall()
    if rows != [_identity(config, role)]:
        raise ValueError("durable identity mismatch")


_PROTECTED_COLUMNS = {
    "sealed_counter": ("epoch", "attempts"),
    "sealed_envelope": (
        "ref", "work_id", "epoch", "nonce", "aad", "ciphertext", "digest",
    ),
    "risk_state": (
        "singleton", "sequence", "observed_ms", "score", "digest", "body",
        "signature", "rotations", "last_rotation_ms", "mode",
    ),
}

_MODE_TABLES = {
    Mode.PLAIN: frozenset(),
    Mode.SEALED: frozenset(("sealed_counter", "sealed_envelope")),
    Mode.RISK: frozenset(_PROTECTED_COLUMNS),
    Mode.ANCHORED_SEALED: frozenset((
        "sealed_counter", "sealed_envelope", "anchor_pin",
    )),
}
_PROTECTED_COLUMNS["anchor_pin"] = ("singleton", "pin")


def _check_mode_schema(db, mode, epoch):
    required = _MODE_TABLES[mode]
    objects = db.execute(
        "SELECT name, type FROM sqlite_master WHERE lower(name) IN "
        "('sealed_counter', 'sealed_envelope', 'risk_state', 'anchor_pin')"
    ).fetchall()
    if set(objects) != {(name, "table") for name in required}:
        raise Conflict("owner mode schema mismatch")

    for name in required:
        # Names come exclusively from the fixed mode table sets.
        columns = db.execute("PRAGMA table_info(" + name + ")").fetchall()
        if tuple(row[1] for row in columns) != _PROTECTED_COLUMNS[name]:
            raise Conflict("invalid protected table schema")

    if mode is not Mode.PLAIN:
        rows = db.execute(
            "SELECT attempts FROM sealed_counter WHERE epoch = ?", (epoch,)
        ).fetchall()
        if (
            len(rows) != 1
            or type(rows[0][0]) is not int
            or not 0 <= rows[0][0] <= 1048576
        ):
            raise Conflict("invalid current nonce counter")

    if mode is Mode.RISK:
        if db.execute("SELECT singleton FROM risk_state").fetchall() != [(1,)]:
            raise Conflict("invalid risk state singleton")


class _ExistingStore(SQLiteUsedTokenStore):
    """Use CFA lifecycle helpers with strictly existing SQLite connections."""

    def __init__(self, path, config):
        # The stock constructor initializes schema. Recovery must never do so.
        self._path = path
        self._config = config

    @contextmanager
    def _transaction(self):
        with _connect(self._path) as db:
            db.execute("BEGIN IMMEDIATE")
            _check_identity(db, self._config, "authority")
            yield db

    def get_status(self, token_id):
        with self._transaction() as db:
            return self._status_in_transaction(db, token_id)

    def set_issued(self, token):
        with self._transaction() as db:
            db.execute(
                "INSERT INTO token_status"
                "(token_id, status, expires_at, updated_at) VALUES (?, ?, ?, ?)",
                (token.token_id, "issued", token.expires_at, self._now_iso()),
            )

    def _transition(self, token_id, target):
        if target not in ("consumed", "revoked"):
            return False
        with self._transaction() as db:
            if self._status_in_transaction(db, token_id) != "issued":
                return False
            changed = db.execute(
                "UPDATE token_status SET status = ?, updated_at = ? "
                "WHERE token_id = ? AND status = 'issued'",
                (target, self._now_iso(), token_id),
            )
            return changed.rowcount == 1

    def mark_pending(self, token_id):
        raise RuntimeError("pending is unsupported")

    def stored_status(self, token_id):
        # Passive recovery never persists expiry or changes lifecycle state.
        with _connect(self._path, readonly=True) as db:
            _check_identity(db, self._config, "authority")
            row = db.execute(
                "SELECT status FROM token_status WHERE token_id = ?",
                (token_id,),
            ).fetchone()
            return None if row is None else row[0]


class Owner:
    """Trusted host API. Only the fixed effect closure enters Relay."""

    _FILES = {
        "owner": "durable-owner.sqlite",
        "authority": "durable-authority.sqlite",
        "receiver": "durable-receiver.sqlite",
    }

    def __init__(self, config):
        raise TypeError("use Owner.create or Owner.open")

    @classmethod
    def _configured(cls, config):
        if (
            type(config) is not Config
            or not isinstance(config.directory, Path)
            or type(config.mode) is not Mode
            or not _identifier(config.namespace)
            or not _identifier(config.generation)
            or type(config.secret) is not str
            or len(config.secret) < 32
        ):
            raise ValueError("invalid host configuration")

        root = config.directory.resolve(strict=True)
        if not root.is_dir():
            raise ValueError("expected an existing directory")
        if config.mode is Mode.ANCHORED_SEALED:
            _verify_anchor(config, root)
        elif config.anchor_config is not None:
            raise ValueError("anchor configuration requires anchored mode")

        self = object.__new__(cls)
        self._config = config
        self._paths = {
            role: root / name for role, name in cls._FILES.items()
        }
        self._store = _ExistingStore(self._paths["authority"], config)
        return self

    @classmethod
    def create(cls, config):
        """Provision exclusively fresh paths. Partial setup is left closed."""
        if type(config) is not Config or config.mode is not Mode.PLAIN:
            raise ValueError("plain configuration required")
        return cls._provision(config, None)

    @classmethod
    def _provision(cls, config, initialize):
        """Install all owner tables in one transaction before opening."""
        self = cls._configured(config)
        if (initialize is None) != (config.mode is Mode.PLAIN):
            raise ValueError("inconsistent mode initializer")
        for path in self._paths.values():
            if path.exists() or path.is_symlink():
                raise FileExistsError(path)

        # Exclusive acquisition also handles competing provisioners.
        for path in self._paths.values():
            with path.open("xb"):
                pass

        # Only provisioning invokes CFA's schema-creating constructor.
        SQLiteUsedTokenStore(str(self._paths["authority"]))

        # Owner metadata is initialized last.
        for role in ("authority", "receiver", "owner"):
            with _connect(self._paths[role]) as db:
                db.execute("BEGIN IMMEDIATE")
                db.execute(
                    "CREATE TABLE durable_identity ("
                    "singleton INTEGER PRIMARY KEY CHECK(singleton = 1), "
                    "namespace TEXT NOT NULL, generation TEXT NOT NULL, "
                    "role TEXT NOT NULL, mode TEXT NOT NULL "
                    "CHECK(mode IN ('plain','sealed','risk','anchored_sealed')), "
                    "fingerprint TEXT NOT NULL)"
                )
                db.execute(
                    "INSERT INTO durable_identity VALUES (1, ?, ?, ?, ?, ?)",
                    _identity(config, role),
                )
                if role == "owner":
                    db.execute(
                        "CREATE TABLE owner_epoch ("
                        "singleton INTEGER PRIMARY KEY CHECK(singleton = 1), "
                        "epoch INTEGER NOT NULL CHECK("
                        "typeof(epoch) = 'integer' AND epoch >= 0))"
                    )
                    db.execute("INSERT INTO owner_epoch VALUES (1, 0)")
                    db.execute(
                        "CREATE TABLE work ("
                        "namespace TEXT NOT NULL, work_id TEXT NOT NULL, "
                        "digest TEXT NOT NULL, call_id TEXT NOT NULL, "
                        "token_id TEXT UNIQUE, signed_token TEXT, "
                        "state TEXT NOT NULL CHECK("
                        "state IN ('RESERVED', 'ISSUED', 'UNKNOWN')), "
                        "PRIMARY KEY(namespace, work_id), "
                        "UNIQUE(namespace, call_id), "
                        "CHECK((state = 'RESERVED' AND token_id IS NULL "
                        "AND signed_token IS NULL) OR "
                        "(state IN ('ISSUED', 'UNKNOWN') "
                        "AND token_id IS NOT NULL AND signed_token IS NOT NULL)))"
                    )
                    if initialize is not None:
                        initialize(db)
                    if config.mode is Mode.ANCHORED_SEALED:
                        db.execute(_PIN_SCHEMA)
                        db.execute(
                            "INSERT INTO anchor_pin VALUES (1,?)",
                            (_pin(config),),
                        )
                    _check_mode_schema(db, config.mode, self._read_epoch(db))
                    _check_pin(db, config)
                elif role == "receiver":
                    # The row itself is both the synthetic effect and receipt.
                    db.execute(
                        "CREATE TABLE ledger ("
                        "namespace TEXT NOT NULL, work_id TEXT NOT NULL, "
                        "digest TEXT NOT NULL, token_id TEXT NOT NULL UNIQUE, "
                        "call_id TEXT NOT NULL, amount INTEGER NOT NULL "
                        "CHECK(typeof(amount) = 'integer' "
                        "AND amount BETWEEN 1 AND 100), "
                        "PRIMARY KEY(namespace, work_id))"
                    )

        return cls.open(config)

    @classmethod
    def open(cls, config):
        """Verify existing files without initializing or repairing anything."""
        self = cls._configured(config)
        for path in self._paths.values():
            if path.is_symlink() or not path.is_file():
                raise FileNotFoundError(path)

        probes = {
            "owner": (
                "SELECT namespace, work_id, digest, call_id, token_id, "
                "signed_token, state FROM work LIMIT 0"
            ),
            "authority": (
                "SELECT token_id, status, expires_at, updated_at "
                "FROM token_status LIMIT 0"
            ),
            "receiver": (
                "SELECT namespace, work_id, digest, token_id, call_id, amount "
                "FROM ledger LIMIT 0"
            ),
        }
        for role, path in self._paths.items():
            with _connect(path, readonly=True) as db:
                db.execute("BEGIN")
                _check_identity(db, config, role)
                db.execute(probes[role])
                if role == "owner":
                    _check_mode_schema(db, config.mode, self._read_epoch(db))
                    _check_pin(db, config)

        return self

    @staticmethod
    def _read_epoch(db):
        rows = db.execute("SELECT singleton, epoch FROM owner_epoch").fetchall()
        if (
            len(rows) != 1
            or rows[0][0] != 1
            or type(rows[0][1]) is not int
            or rows[0][1] < 0
        ):
            raise ValueError("invalid owner epoch")
        return rows[0][1]

    @contextmanager
    def _locked(self):
        with _connect(self._paths["owner"]) as db:
            db.execute("BEGIN IMMEDIATE")
            _check_identity(db, self._config, "owner")
            yield db

    @property
    def epoch(self):
        with _connect(self._paths["owner"], readonly=True) as db:
            _check_identity(db, self._config, "owner")
            return self._read_epoch(db)

    def _require_active(self):
        if (
            self._config.mode is Mode.ANCHORED_SEALED
            and getattr(self, "_sealed_host", None) is None
        ):
            raise Conflict("anchored owner is passive")

    def advance_epoch(self):
        self._require_active()
        with self._locked() as db:
            current = self._read_epoch(db)
            if current == 9223372036854775807:
                raise OverflowError("epoch exhausted")
            db.execute(
                "UPDATE owner_epoch SET epoch = ? WHERE singleton = 1",
                (current + 1,),
            )
            return current + 1

    def _key(self, approval):
        return (self._config.namespace, approval.work_id)

    def _row(self, db, approval):
        return db.execute(
            "SELECT digest, call_id, token_id, signed_token, state FROM work "
            "WHERE namespace = ? AND work_id = ?",
            self._key(approval),
        ).fetchone()

    def issue(self, approval):
        """Host-only approval. A reservation is permanent even on failure."""
        self._require_active()
        if not _valid(approval):
            raise ValueError("invalid approval")
        b = approval.binding
        digest = _digest(self._config, approval, b.amount)
        key = self._key(approval)

        with self._locked() as db:
            if b.epoch != self._read_epoch(db):
                raise ValueError("stale approval")
            try:
                db.execute(
                    "INSERT INTO work"
                    "(namespace, work_id, digest, call_id, state) "
                    "VALUES (?, ?, ?, ?, 'RESERVED')",
                    (*key, digest, b.call_id),
                )
            except sqlite3.IntegrityError as exc:
                raise Conflict("work or call already reserved") from exc

        # The first transaction must commit before CFA issuance begins.
        with self._locked() as db:
            if b.epoch != self._read_epoch(db):
                raise ValueError("epoch changed after reservation")
            if self._row(db, approval) != (
                digest, b.call_id, None, None, "RESERVED"
            ):
                raise Conflict("reservation mismatch")

            token = build_token(
                key_id=KEY_ID,
                agent_id=b.subject,
                intent=b.scope,
                tool_name=b.tool,
                policy_ids=[b.policy],
                payload_hash=digest,
                secret=self._config.secret,
            )
            permit = Permit(approval, serialize_token(token))
            self._store.set_issued(token)
            updated = db.execute(
                "UPDATE work SET token_id = ?, signed_token = ?, "
                "state = 'ISSUED' WHERE namespace = ? AND work_id = ? "
                "AND state = 'RESERVED'",
                (token.token_id, permit.signed_token, *key),
            )
            if updated.rowcount != 1:
                raise Conflict("issuance publication failed")

        return permit

    def _matches(self, row, permit, digest):
        return (
            row is not None
            and row[0] == digest
            and row[1] == permit.approval.binding.call_id
            and row[2] is not None
            and row[3] == permit.signed_token
        )

    def revoke(self, permit):
        if (
            self._config.mode is Mode.ANCHORED_SEALED
            and getattr(self, "_sealed_host", None) is None
        ):
            return False
        if (
            type(permit) is not Permit
            or type(permit.signed_token) is not str
            or not _valid(permit.approval)
        ):
            return False
        approval = permit.approval
        digest = _digest(self._config, approval, approval.binding.amount)
        with self._locked() as db:
            row = self._row(db, approval)
            if not self._matches(row, permit, digest) or row[4] != "ISSUED":
                return False
            return self._store.mark_revoked(row[2])

    def _admit(self, permit, host, args, *, _check=None):
        with self._locked() as db:
            mode = self._config.mode
            try:
                _check_mode_schema(db, mode, self._read_epoch(db))
                _check_pin(db, self._config)
            except Conflict:
                return None
            if mode is not Mode.PLAIN:
                # Only the fresh sealed host owns this private dispatch.
                # Reopened durable owners have no sealed host.
                sealed_host = getattr(self, "_sealed_host", None)
                if (
                    sealed_host is None
                    or type(_check) is not tuple or len(_check) != 2
                    or getattr(_check[0], "_permit", None) is not permit
                ):
                    return None

            amount = exact_amount(args)
            if (
                amount is None
                or type(permit) is not Permit
                or type(permit.signed_token) is not str
                or not _valid(host)
                or not _valid(permit.approval)
                or host != permit.approval
                or host.binding.amount != amount
                or host.binding.epoch != self._read_epoch(db)
            ):
                return None

            b = host.binding
            digest = _digest(self._config, host, amount)
            row = self._row(db, host)
            if not self._matches(row, permit, digest) or row[4] != "ISSUED":
                return None

            try:
                token = deserialize_token(permit.signed_token)
                if (
                    token.token_id != row[2]
                    or token.policy_ids != [b.policy]
                    or self._store.get_status(token.token_id) != "issued"
                    or not validate_token(
                        token,
                        self._config.secret,
                        b.subject,
                        b.tool,
                        self._store,
                        expected_key_id=KEY_ID,
                        expected_payload_hash=digest,
                        expected_intent=b.scope,
                        expected_policy_ids=[b.policy],
                    )
                ):
                    return None
            except (ValueError, TypeError, KeyError, AttributeError, OverflowError):
                return None

            # Trusted synchronous owner-DB reads or local crypto only.
            # No external effects or transaction control. Exceptions abort.
            if mode is not Mode.PLAIN:
                grant, ref = _check
                if sealed_host._verify(db, grant, host, ref) is not True:
                    return None
            elif _check is not None and _check(db) is not True:
                return None

            if not self._store.mark_consumed(token.token_id):
                return None

            # CFA has committed independently. Failure from here is ambiguous
            # and must never reopen issuance or permit another consumption.
            changed = db.execute(
                "UPDATE work SET state = 'UNKNOWN' "
                "WHERE namespace = ? AND work_id = ? AND state = 'ISSUED' "
                "AND token_id = ? AND digest = ?",
                (*self._key(host), token.token_id, digest),
            )
            if changed.rowcount != 1:
                raise Conflict("admission marker failed")

            receipt = Receipt(
                self._config.namespace,
                host.work_id,
                digest,
                token.token_id,
                b.call_id,
                amount,
            )

        # The owner transaction has committed before any receiver invocation.
        return receipt

    def _append(self, receipt, *, grant=None, host=None):
        if self._config.mode is Mode.ANCHORED_SEALED:
            from anchored_boundary import AnchoredOwner

            live = getattr(self, "_sealed_host", None)
            if (
                type(live) is not AnchoredOwner
                or live._owner is not self
                or grant is None
                or host is None
            ):
                return False
            return AnchoredOwner._dispatch(live, receipt, grant, host)

        self._insert_receipt(receipt)
        return True

    def _insert_receipt(self, receipt):
        """Physical receiver operation. Only the fixed dispatch calls this."""
        with _connect(self._paths["receiver"]) as db:
            db.execute("BEGIN IMMEDIATE")
            _check_identity(db, self._config, "receiver")
            inserted = db.execute(
                "INSERT INTO ledger"
                "(namespace, work_id, digest, token_id, call_id, amount) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                (
                    receipt.namespace,
                    receipt.work_id,
                    receipt.digest,
                    receipt.token_id,
                    receipt.call_id,
                    receipt.amount,
                ),
            )
            if inserted.rowcount != 1:
                raise Conflict("receiver insert failed")
            _check_identity(db, self._config, "receiver")
            found = db.execute(
                "SELECT namespace, work_id, digest, token_id, call_id, amount "
                "FROM ledger WHERE namespace = ? AND work_id = ?",
                (receipt.namespace, receipt.work_id),
            ).fetchone()
            if (found is None or type(found[5]) is not int
                    or Receipt(*found) != receipt):
                raise Conflict("receiver readback mismatch")

    def _commit(self, permit, host, args):
        receipt = self._admit(permit, host, args)
        if receipt is None:
            return False
        result = self._append(receipt)
        if self._config.mode is Mode.ANCHORED_SEALED:
            return result is True
        return result is True or result is None

    async def execute(self, permit, host, args):
        """Host supplies permit and approval independently of Relay arguments."""
        if not _valid(host):
            raise ValueError("invalid host approval")

        async def effect(actual_args):
            committed = self._commit(permit, host, actual_args)
            return nemo_relay.ToolExecutionResult({"committed": committed})

        return await nemo_relay.tools.execute(
            TOOL,
            args,
            effect,
            tool_call_id=host.binding.call_id,
            execution_context={},
        )

    def recover(self, approval, permit=None):
        """Passive exact lookup. No issuance, admission or receiver write."""
        if not _valid(approval):
            raise Conflict("invalid recovery approval")
        if permit is not None and (
            type(permit) is not Permit
            or not _valid(permit.approval)
            or permit.approval != approval
            or type(permit.signed_token) is not str
        ):
            raise Conflict("permit mismatch")

        b = approval.binding
        digest = _digest(self._config, approval, b.amount)

        with _connect(self._paths["owner"], readonly=True) as db:
            db.execute("BEGIN")
            _check_identity(db, self._config, "owner")
            _check_pin(db, self._config)
            row = self._row(db, approval)

        if row is None:
            raise Conflict("unknown work")
        if row[0] != digest or row[1] != b.call_id:
            raise Conflict("approval mismatch")
        if permit is not None and not self._matches(row, permit, digest):
            raise Conflict("permit mismatch")

        token_id, signed_token, state = row[2:]
        if state == "RESERVED":
            if token_id is not None or signed_token is not None:
                raise Conflict("invalid reservation")
            status = None
        elif state in ("ISSUED", "UNKNOWN"):
            if type(token_id) is not str or type(signed_token) is not str:
                raise Conflict("invalid published grant")
            try:
                token = deserialize_token(signed_token)
                expected_signature = authority.sign_token_payload(
                    authority._canonical_payload(token),
                    secret=self._config.secret,
                )
                if not compare_digest(token.signature, expected_signature):
                    raise Conflict("stored signature mismatch")
            except (ValueError, TypeError, KeyError, AttributeError) as exc:
                raise Conflict("invalid stored token") from exc
            if (
                token.token_id != token_id
                or token.payload_hash != digest
                or token.agent_id != b.subject
                or token.intent != b.scope
                or token.tool_name != b.tool
                or token.key_id != KEY_ID
                or token.policy_ids != [b.policy]
                or serialize_token(token) != signed_token
            ):
                raise Conflict("stored grant mismatch")
            status = self._store.stored_status(token_id)
        else:
            raise Conflict("invalid work state")

        with _connect(self._paths["receiver"], readonly=True) as db:
            db.execute("BEGIN")
            _check_identity(db, self._config, "receiver")
            found = db.execute(
                "SELECT namespace, work_id, digest, token_id, call_id, amount "
                "FROM ledger WHERE namespace = ? AND work_id = ?",
                self._key(approval),
            ).fetchone()

        if found is not None:
            expected = Receipt(
                self._config.namespace,
                approval.work_id,
                digest,
                token_id,
                b.call_id,
                b.amount,
            )
            actual = Receipt(*found)
            if (
                type(actual.amount) is not int
                or actual != expected
                or token_id is None
            ):
                raise Conflict("receiver receipt mismatch")
            if status != "consumed":
                # A concurrent admission may have occurred after the first
                # lifecycle read. Recheck without mutating the authority.
                if self._store.stored_status(token_id) != "consumed":
                    raise Conflict("receipt without consumed authority")
            return Recovery("COMMITTED", actual)

        if state == "RESERVED":
            return Recovery("UNKNOWN")
        if state == "UNKNOWN" or status == "consumed":
            return Recovery("UNKNOWN")
        if status == "revoked":
            return Recovery("REVOKED")
        if status == "expired":
            return Recovery("EXPIRED")

        # A raw issued record may already have expired. Recovery does not
        # validate for admission or report that executing is safe.
        return Recovery("UNKNOWN")
