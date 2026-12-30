"""Signed, bounded risk policy for the native sealed synthetic receiver."""

from dataclasses import asdict, dataclass, replace
from hashlib import sha256
import threading
import time

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
import nacl.bindings

import durable_boundary as durable
import sealed_boundary as sealed
from relay_boundary import TOOL


DOMAIN = "cfa-sealed-risk"
VERSION = 1
COMPONENT = "native-relay-owner"
RESOURCE = TOOL
FRESH_MS = 30_000
COOLDOWN_MS = 60_000
ROTATION_LIMIT = 3
HIGH = 80
MAX_INT = (1 << 63) - 1

ED25519 = "Ed25519"
ML_DSA_65 = "ML-DSA-65"
PQ_VERSION = 2

_POLICY = {
    "domain": DOMAIN,
    "version": VERSION,
    "component": COMPONENT,
    "recipient": sealed.RECIPIENT,
    "resource": RESOURCE,
    "fresh_ms": FRESH_MS,
    "cooldown_ms": COOLDOWN_MS,
    "rotation_limit": ROTATION_LIMIT,
    "high": HIGH,
    "low_rule": "score-below-high",
    "rotation": "fresh-aes256gcm",
    "quarantine": "terminal",
}
POLICY_DIGEST = sha256(sealed._canonical(_POLICY)).hexdigest()
PQ_POLICY_DIGEST = sha256(sealed._canonical({
    **_POLICY, "version": PQ_VERSION, "profile": ML_DSA_65,
})).hexdigest()


def _check_profile(profile):
    if type(profile) is not str or profile not in (ED25519, ML_DSA_65):
        raise ValueError("unsupported risk signature profile")


def _clock_ms():
    return time.time_ns() // 1_000_000


def _integer(value, minimum=0, maximum=MAX_INT):
    return type(value) is int and minimum <= value <= maximum


def _hex(value):
    return type(value) is str and sealed._REF.fullmatch(value) is not None


def _public_key(raw, *, profile=ED25519):
    _check_profile(profile)
    if profile == ML_DSA_65:
        if type(raw) is not bytes or len(raw) != 1952:
            raise ValueError("expected a 1952-byte ML-DSA-65 public key")
        from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PublicKey
        return MLDSA65PublicKey.from_public_bytes(raw)

    if type(raw) is not bytes or len(raw) != 32:
        raise ValueError("expected a 32-byte Ed25519 public key")

    try:
        valid = nacl.bindings.crypto_core_ed25519_is_valid_point(raw)
    except Exception as exc:
        raise ValueError("Ed25519 point validation failed") from exc
    if valid is not True:
        raise ValueError("invalid Ed25519 public key")
    return Ed25519PublicKey.from_public_bytes(raw)


@dataclass(frozen=True, slots=True)
class Observation:
    domain: str
    version: int
    namespace: str
    generation: str
    component: str
    recipient: str
    resource: str
    config_digest: str
    sequence: int
    observed_ms: int
    evidence_digest: str
    score: int


def canonical_observation(observation, *, profile=ED25519):
    _check_profile(profile)
    pq = profile == ML_DSA_65
    version = PQ_VERSION if pq else VERSION
    policy = PQ_POLICY_DIGEST if pq else POLICY_DIGEST
    if type(observation) is not Observation:
        raise ValueError("expected an observation")

    o = observation
    if (
        type(o.domain) is not str or o.domain != DOMAIN
        or type(o.version) is not int or o.version != version
        or not durable._identifier(o.namespace)
        or not durable._identifier(o.generation)
        or type(o.component) is not str or o.component != COMPONENT
        or type(o.recipient) is not str or o.recipient != sealed.RECIPIENT
        or type(o.resource) is not str or o.resource != RESOURCE
        or not _hex(o.config_digest) or o.config_digest != policy
        or not _integer(o.sequence, 1)
        or not _integer(o.observed_ms, 0, MAX_INT - FRESH_MS)
        or not _hex(o.evidence_digest)
        or not _integer(o.score, 0, 100)
    ):
        raise ValueError("invalid observation")

    try:
        body = asdict(o)
        if pq:
            body["profile"] = profile
        return sealed._canonical(body)
    except UnicodeError:
        raise ValueError("invalid observation encoding") from None


@dataclass(frozen=True, slots=True)
class _State:
    sequence: int = 0
    observed_ms: int = -1
    score: int = -1
    digest: str = ""
    body: bytes = b""
    signature: bytes = b""
    rotations: int = 0
    last_rotation_ms: int = -1
    mode: str = "EMPTY"

    def values(self):
        return (
            self.sequence, self.observed_ms, self.score, self.digest,
            self.body, self.signature, self.rotations,
            self.last_rotation_ms, self.mode,
        )


_COLUMNS = (
    "sequence, observed_ms, score, digest, body, signature, "
    "rotations, last_rotation_ms, mode"
)


class RiskOwner(sealed.SealedOwner):
    """One fresh host. Observation input never contains an approval."""

    _MODE = durable.Mode.RISK

    @staticmethod
    def _initialize(db):
        sealed.SealedOwner._initialize(db)
        db.execute(
            "CREATE TABLE risk_state ("
            "singleton INTEGER PRIMARY KEY CHECK(singleton = 1), "
            "sequence INTEGER NOT NULL, observed_ms INTEGER NOT NULL, "
            "score INTEGER NOT NULL, digest TEXT NOT NULL, "
            "body BLOB NOT NULL, signature BLOB NOT NULL, "
            "rotations INTEGER NOT NULL, last_rotation_ms INTEGER NOT NULL, "
            "mode TEXT NOT NULL CHECK(mode IN "
            "('EMPTY','LOW','HIGH','PENDING','QUARANTINED')))"
        )
        db.execute(
            "INSERT INTO risk_state VALUES (1,?,?,?,?,?,?,?,?,?)",
            _State().values(),
        )

    @classmethod
    def create(cls, config, *, public_key, profile=ED25519, clock=_clock_ms,
               attempt_limit=sealed.MAX_ATTEMPTS):
        if type(config) is not durable.Config or config.mode is not durable.Mode.RISK:
            raise ValueError("risk configuration required")
        verifier = _public_key(public_key, profile=profile)
        if not callable(clock):
            raise ValueError("invalid host clock")
        now = clock()
        if not _integer(now):
            raise ValueError("invalid host time")

        self = super().create(config, attempt_limit=attempt_limit)
        self._lock = threading.RLock()
        self._profile = profile
        self._verifier = verifier
        self._clock = clock
        self._last_now = now
        self._state = _State()

        try:
            with self._owner._locked() as db:
                self._read(db)
        except BaseException:
            self._discard()
            raise
        return self

    def _discard(self):
        self._cipher = None
        self._grants.clear()

    def _now(self):
        try:
            now = self._clock()
            if not _integer(now) or now < self._last_now:
                raise RuntimeError("host clock rollback or invalid time")
            self._last_now = now
            return now
        except BaseException:
            self._discard()
            raise

    def _read(self, db):
        rows = db.execute(
            "SELECT " + _COLUMNS + " FROM risk_state WHERE singleton = 1"
        ).fetchall()
        expected = self._state.values()
        if (
            rows != [expected]
            or any(type(a) is not type(b) for a, b in zip(rows[0], expected))
        ):
            raise durable.Conflict("risk state mismatch")
        return self._state

    def _write(self, db, state):
        changed = db.execute(
            "UPDATE risk_state SET sequence=?, observed_ms=?, score=?, "
            "digest=?, body=?, signature=?, rotations=?, last_rotation_ms=?, "
            "mode=? WHERE singleton=1",
            state.values(),
        )
        if changed.rowcount != 1 or db.execute(
            "SELECT " + _COLUMNS + " FROM risk_state WHERE singleton=1"
        ).fetchall() != [state.values()]:
            raise durable.Conflict("risk publication failed")

    def _publish(self, state):
        with self._owner._locked() as db:
            self._read(db)
            self._write(db, state)
        self._state = state

    def _quarantine(self):
        self._discard()
        if self._state.mode != "QUARANTINED":
            self._publish(replace(self._state, mode="QUARANTINED"))

    def observe(self, observation, signature):
        """Accept a signed sample or raise. A missed rotation closes the host."""
        with self._lock:
            self._live()
            body = canonical_observation(observation, profile=self._profile)
            o = observation
            config = self._owner._config
            if (
                o.namespace != config.namespace
                or o.generation != config.generation
                or type(signature) is not bytes
                or len(signature) != (3309 if self._profile == ML_DSA_65 else 64)
            ):
                raise ValueError("invalid observation scope or signature")

            try:
                self._verifier.verify(signature, body)
            except InvalidSignature:
                raise ValueError("invalid observation signature") from None

            now = self._now()
            previous = self._state
            if (
                o.sequence <= previous.sequence
                or o.observed_ms <= previous.observed_ms
                or not 0 <= now - o.observed_ms < FRESH_MS
            ):
                raise ValueError("stale, future or replayed observation")

            high = o.score >= HIGH
            allowed = (
                previous.rotations < ROTATION_LIMIT
                and (
                    previous.last_rotation_ms < 0
                    or now - previous.last_rotation_ms >= COOLDOWN_MS
                )
            )
            state = replace(
                previous,
                sequence=o.sequence,
                observed_ms=o.observed_ms,
                score=o.score,
                digest=sha256(body).hexdigest(),
                body=body,
                signature=signature,
                mode=("PENDING" if allowed else "QUARANTINED") if high else "LOW",
            )
            if high and allowed:
                # Reserve the bounded attempt before touching the epoch or key.
                state = replace(
                    state,
                    rotations=previous.rotations + 1,
                    last_rotation_ms=now,
                )

            try:
                self._publish(state)
                if not high:
                    return "LOW"
                if not allowed:
                    self._discard()
                    return "QUARANTINED"

                epoch = super().rotate()
                if epoch != self._epoch or self._cipher is None:
                    raise durable.Conflict("rotation incomplete")
                self._publish(replace(state, mode="HIGH"))
                return "HIGH"
            except BaseException:
                self._discard()
                if high:
                    try:
                        self._quarantine()
                    except Exception:
                        # A failed database cannot be repaired here.
                        # No key or live host remains available.
                        pass
                raise

    def rotate(self):
        raise RuntimeError("rotation requires a signed high observation")

    def _low(self, db):
        state = self._read(db)
        return (
            state.mode == "LOW"
            and 0 <= state.score < HIGH
            and 0 <= self._now() - state.observed_ms < FRESH_MS
        )

    def issue(self, host, note):
        with self._lock:
            self._live()
            with self._owner._locked() as db:
                if not self._low(db):
                    raise ValueError("fresh low risk required")
            return super().issue(host, note)

    def _aad_for(self, permit, ref):
        state = self._state
        if (
            state.mode != "LOW"
            or not 0 <= self._now() - state.observed_ms < FRESH_MS
        ):
            raise ValueError("risk authorization expired")
        pq = self._profile == ML_DSA_65
        aad = {
            "domain": "cfa-risk-envelope-v2" if pq else "cfa-risk-envelope-v1",
            "sealed_aad_digest": sha256(
                super()._aad_for(permit, ref)
            ).hexdigest(),
            "observation_digest": state.digest,
            "sequence": state.sequence,
            "score": state.score,
            "policy_digest": PQ_POLICY_DIGEST if pq else POLICY_DIGEST,
            "fresh_until_ms": state.observed_ms + FRESH_MS,
        }
        if pq:
            aad["profile"] = self._profile
        return sealed._canonical(aad)

    def _verify(self, db, grant, host, ref):
        # This is the durable admission writer, before CFA consumption.
        try:
            if not db.in_transaction or not self._low(db):
                return False
            if not super()._verify(db, grant, host, ref):
                return False
            return self._low(db)
        except (ValueError, RuntimeError):
            return False
