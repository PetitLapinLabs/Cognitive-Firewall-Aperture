"""Manual epoch rotation and sealed synthetic operations for durable v4."""

from contextlib import contextmanager
from dataclasses import dataclass, field
from hashlib import sha256
from hmac import compare_digest
import json
import re
import secrets
import threading

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
import nemo_relay

from authority import deserialize_token
import durable_boundary as durable
from relay_boundary import TOOL, exact_amount


MAX_ATTEMPTS = 1 << 20
MAX_PLAINTEXT = 64 * 1024
POLICY_MARKER = "manual-owner-epoch-aes256gcm-v1"
RECIPIENT = "local-synthetic-ledger-v1"
_REF = re.compile(r"[0-9a-f]{64}")


def _canonical(value):
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")


def _hash(value):
    return sha256(value).hexdigest()


def _reference(args):
    if type(args) is not dict or len(args) != 1:
        return None
    key, value = next(iter(args.items()))
    if (
        type(key) is not str
        or key != "ref"
        or type(value) is not str
        or _REF.fullmatch(value) is None
    ):
        return None
    return value


def _payload(amount, note):
    if (
        exact_amount({"amount": amount}) is None
        or type(note) is not str
        or len(note) > MAX_PLAINTEXT
    ):
        raise ValueError("invalid synthetic payload")
    try:
        encoded = _canonical({"amount": amount, "note": note})
    except UnicodeError:
        raise ValueError("invalid synthetic payload") from None
    if len(encoded) > MAX_PLAINTEXT:
        raise ValueError("synthetic payload too large")
    return encoded


def _valid_plaintext(raw, expected_amount):
    if type(raw) is not bytes or len(raw) > MAX_PLAINTEXT:
        return False
    try:
        value = json.loads(raw.decode("utf-8"))
        if (
            type(value) is not dict
            or set(value) != {"amount", "note"}
            or exact_amount({"amount": value["amount"]}) is None
            or value["amount"] != expected_amount
            or type(value["note"]) is not str
        ):
            return False
        # Also rejects duplicate keys, alternate encodings and extra bytes.
        return compare_digest(raw, _payload(value["amount"], value["note"]))
    except (ValueError, TypeError, UnicodeError, RecursionError, OverflowError):
        return False


def _aad(config, permit, ref):
    host = permit.approval
    b = host.binding
    token = deserialize_token(permit.signed_token)
    return _canonical({
        "version": 1,
        "namespace": config.namespace,
        "generation": config.generation,
        "work_id": host.work_id,
        "subject": b.subject,
        "recipient": RECIPIENT,
        "scope": b.scope,
        "tool": b.tool,
        "call_id": b.call_id,
        "args_digest": _hash(_canonical({"amount": b.amount})),
        "epoch": b.epoch,
        "policy_digest": _hash(_canonical({"policy": b.policy})),
        "manual_policy": POLICY_MARKER,
        "token_id": token.token_id,
        "permit_digest": _hash(permit.signed_token.encode("utf-8")),
        "expires_at": token.expires_at,
        "ref": ref,
    })


def _commitment(nonce, aad, ciphertext):
    digest = sha256(b"sealed-envelope-v1\x00")
    for part in (nonce, aad, ciphertext):
        digest.update(len(part).to_bytes(8, "big"))
        digest.update(part)
    return digest.hexdigest()


@dataclass(frozen=True)
class SealedPermit:
    ref: str
    _permit: durable.Permit = field(repr=False)
    _digest: str = field(repr=False)


class SealedOwner:
    """Fresh, single-process host. Only execute's fixed callback enters Relay."""

    _MODE = durable.Mode.SEALED

    def __init__(self, config):
        raise TypeError("use SealedOwner.create")

    @staticmethod
    def _initialize(db):
        db.execute(
            "CREATE TABLE sealed_counter ("
            "epoch INTEGER PRIMARY KEY CHECK(epoch >= 0), "
            "attempts INTEGER NOT NULL CHECK("
            "typeof(attempts) = 'integer' AND attempts BETWEEN 0 AND 1048576))"
        )
        db.execute("INSERT INTO sealed_counter VALUES (0, 0)")
        db.execute(
            "CREATE TABLE sealed_envelope ("
            "ref TEXT PRIMARY KEY NOT NULL, "
            "work_id TEXT UNIQUE NOT NULL, "
            "epoch INTEGER NOT NULL CHECK(typeof(epoch) = 'integer'), "
            "nonce BLOB NOT NULL CHECK(typeof(nonce) = 'blob' "
            "AND length(nonce) = 12), "
            "aad BLOB NOT NULL CHECK(typeof(aad) = 'blob'), "
            "ciphertext BLOB NOT NULL CHECK(typeof(ciphertext) = 'blob' "
            "AND length(ciphertext) BETWEEN 16 AND 65552), "
            "digest TEXT NOT NULL, UNIQUE(epoch, nonce))"
        )

    @classmethod
    def create(cls, config, *, attempt_limit=MAX_ATTEMPTS):
        if type(config) is durable.Config and config.mode is durable.Mode.ANCHORED_SEALED:
            raise ValueError("use AnchoredOwner.create")
        return cls._create(config, attempt_limit=attempt_limit)

    @classmethod
    def _create(cls, config, *, attempt_limit):
        if type(config) is not durable.Config or config.mode is not cls._MODE:
            raise ValueError("incorrect protected owner mode")
        if type(attempt_limit) is not int or not 1 <= attempt_limit <= MAX_ATTEMPTS:
            raise ValueError("invalid attempt limit")

        self = object.__new__(cls)
        self._lock = threading.Lock()
        self._limit = attempt_limit
        self._owner = durable.Owner._provision(config, cls._initialize)
        self._cipher = None
        self._epoch = 0
        self._grants = {}

        self._cipher = AESGCM(AESGCM.generate_key(bit_length=256))
        self._highwater = 0
        self._owner._sealed_host = self
        return self

    def _aad_for(self, permit, ref):
        return _aad(self._owner._config, permit, ref)

    def _live(self):
        if self._cipher is None:
            raise RuntimeError("sealed owner unavailable")

    def _poison(self):
        self._cipher = None
        self._grants.clear()

    @contextmanager
    def _counter_writer(self):
        # The caller holds the wrapper lock. Include writer entry and exit
        # in the failure boundary, including an uncertain commit outcome.
        confirmed = False
        try:
            with self._owner._locked() as db:
                self._check_counter(db, self._epoch, self._highwater)
                yield db
            confirmed = True
        finally:
            if not confirmed:
                self._poison()

    def _check_counter(self, db, epoch, expected):
        current = self._owner._read_epoch(db)
        if type(current) is not int or current != epoch:
            raise durable.Conflict("epoch mismatch")

        rows = db.execute(
            "SELECT epoch, attempts FROM sealed_counter WHERE epoch = ?",
            (epoch,),
        ).fetchall()
        if (
            len(rows) != 1
            or type(rows[0][0]) is not int
            or rows[0][0] != epoch
            or type(rows[0][1]) is not int
            or not 0 <= rows[0][1] <= self._limit
            or rows[0][1] != expected
        ):
            raise durable.Conflict("invalid nonce counter")

    @property
    def epoch(self):
        with self._lock:
            self._live()
            with self._counter_writer():
                pass
            return self._epoch

    def rotate(self):
        """Discard current key before advancing. Any failure closes this host."""
        with self._lock:
            self._live()
            previous = self._epoch
            with self._counter_writer():
                pass
            self._poison()

            current = self._owner.advance_epoch()
            if type(current) is not int or current != previous + 1:
                raise durable.Conflict("unexpected epoch transition")

            with self._owner._locked() as db:
                if self._owner._read_epoch(db) != current:
                    raise durable.Conflict("epoch mismatch")
                inserted = db.execute(
                    "INSERT INTO sealed_counter VALUES (?, 0)", (current,)
                )
                if inserted.rowcount != 1:
                    raise durable.Conflict("nonce counter initialization failed")
                self._check_counter(db, current, 0)

            fresh = AESGCM(AESGCM.generate_key(bit_length=256))
            with self._owner._locked() as db:
                self._check_counter(db, current, 0)
            self._epoch = current
            self._highwater = 0
            self._cipher = fresh
            return current

    def _reserve(self):
        counter = None
        with self._counter_writer() as db:
            previous = self._highwater
            if previous < self._limit:
                counter = previous + 1
                # Irreversible for this live key, even if SQL rolls back.
                self._highwater = counter
                changed = db.execute(
                    "UPDATE sealed_counter SET attempts = ? "
                    "WHERE epoch = ? AND attempts = ?",
                    (counter, self._epoch, previous),
                )
                if changed.rowcount != 1:
                    raise durable.Conflict("nonce reservation failed")
                self._check_counter(db, self._epoch, counter)

        # Ordinary exhaustion leaves the key available for manual rotation.
        if counter is None:
            raise OverflowError("epoch encryption limit reached")

        # The FULL-synchronous owner transaction has committed.
        return counter.to_bytes(12, "big")

    def issue(self, host, note):
        """Trusted host only. No plaintext or key is returned."""
        if not durable._valid(host):
            raise ValueError("invalid approval")
        raw = _payload(host.binding.amount, note)

        with self._lock:
            self._live()
            if host.binding.epoch != self._epoch:
                raise ValueError("stale approval")

            # Burn a counter even if CFA issuance or publication fails.
            nonce = self._reserve()
            permit = self._owner.issue(host)
            ref = secrets.token_hex(32)
            aad = self._aad_for(permit, ref)
            ciphertext = self._cipher.encrypt(nonce, raw, aad)
            digest = _commitment(nonce, aad, ciphertext)
            grant = SealedPermit(ref, permit, digest)

            with self._owner._locked() as db:
                if self._owner._read_epoch(db) != self._epoch:
                    raise durable.Conflict("epoch mismatch")
                row = self._owner._row(db, host)
                expected = durable._digest(
                    self._owner._config, host, host.binding.amount
                )
                if (
                    not self._owner._matches(row, permit, expected)
                    or row[2] != permit.token_id
                    or row[4] != "ISSUED"
                ):
                    raise durable.Conflict("grant publication mismatch")

                values = (
                    ref, host.work_id, self._epoch, nonce, aad, ciphertext, digest
                )
                inserted = db.execute(
                    "INSERT INTO sealed_envelope "
                    "(ref, work_id, epoch, nonce, aad, ciphertext, digest) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?)",
                    values,
                )
                if inserted.rowcount != 1 or db.execute(
                    "SELECT ref, work_id, epoch, nonce, aad, ciphertext, digest "
                    "FROM sealed_envelope WHERE ref = ?",
                    (ref,),
                ).fetchone() != values:
                    raise durable.Conflict("envelope publication failed")

            # Retain the exact immutable host capability and commitment.
            self._grants[ref] = grant
            return grant

    def _known(self, grant, host):
        return (
            type(grant) is SealedPermit
            and type(grant.ref) is str
            and self._grants.get(grant.ref) is grant
            and durable._valid(host)
            and grant._permit.approval == host
        )

    def revoke(self, grant, host):
        with self._lock:
            self._live()
            with self._counter_writer():
                pass
            return (
                self._known(grant, host)
                and self._owner.revoke(grant._permit)
            )

    def recover(self, host):
        """Passive v4 receipt lookup, with no key or admission recovery."""
        with self._lock:
            return self._owner.recover(host)

    def _verify(self, db, grant, host, ref):
        # Called synchronously inside the exact v4 owner admission writer.
        if self._cipher is None:
            return False

        checked = False
        try:
            self._check_counter(db, self._epoch, self._highwater)
            checked = True
        except durable.Conflict:
            return False
        finally:
            if not checked:
                self._poison()

        if (
            not self._known(grant, host)
            or ref != grant.ref
            or host.binding.epoch != self._epoch
        ):
            return False

        row = db.execute(
            "SELECT ref, work_id, epoch, nonce, aad, ciphertext, digest "
            "FROM sealed_envelope WHERE ref = ? AND work_id = ?",
            (ref, host.work_id),
        ).fetchone()
        if row is None:
            return False

        stored_ref, work_id, epoch, nonce, aad, ciphertext, digest = row
        if (
            stored_ref != ref
            or work_id != host.work_id
            or type(epoch) is not int
            or epoch != self._epoch
            or type(nonce) is not bytes
            or len(nonce) != 12
            or not 1 <= int.from_bytes(nonce, "big") <= self._limit
            or type(aad) is not bytes
            or type(ciphertext) is not bytes
            or not 16 <= len(ciphertext) <= MAX_PLAINTEXT + 16
            or type(digest) is not str
            or digest != grant._digest
        ):
            return False

        expected = self._aad_for(grant._permit, ref)
        if (
            not compare_digest(aad, expected)
            or not compare_digest(
                _commitment(nonce, aad, ciphertext), grant._digest
            )
        ):
            return False

        try:
            raw = self._cipher.decrypt(nonce, ciphertext, expected)
        except (InvalidTag, ValueError, OverflowError):
            return False
        return _valid_plaintext(raw, host.binding.amount)

    def _commit(self, grant, host, actual_args):
        ref = _reference(actual_args)
        if ref is None:
            return False

        with self._lock:
            if self._cipher is None or not self._known(grant, host):
                return False

            anchored = self._owner._config.mode is durable.Mode.ANCHORED_SEALED
            try:
                receipt = self._owner._admit(
                    grant._permit,
                    host,
                    {"amount": host.binding.amount},
                    _check=(grant, ref),
                )
                if receipt is None:
                    return False

                # Both independent local commits precede receiver dispatch.
                if anchored:
                    result = self._owner._append(
                        receipt, grant=grant, host=host
                    )
                    if type(result) is not bool:
                        self._poison()
                    return result is True
                result = self._owner._append(receipt)
                # Legacy observation wrappers can discard the return value.
                return result is True or result is None
            except BaseException:
                if anchored:
                    self._poison()
                raise

    async def execute(self, grant, host, args):
        """Host supplies grant and approval. Relay receives only a reference."""
        if not durable._valid(host):
            raise ValueError("invalid host approval")
        ref = _reference(args)
        if ref is None:
            raise ValueError("expected exactly one opaque reference")

        async def effect(actual_args):
            committed = self._commit(grant, host, actual_args)
            return nemo_relay.ToolExecutionResult({"committed": committed})

        return await nemo_relay.tools.execute(
            TOOL,
            {"ref": ref},
            effect,
            tool_call_id=host.binding.call_id,
            execution_context={},
        )

