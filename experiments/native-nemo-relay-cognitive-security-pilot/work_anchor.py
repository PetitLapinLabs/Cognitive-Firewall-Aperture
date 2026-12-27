"""Independent, one-shot synthetic work admission. Standard library only."""

from contextlib import closing
from dataclasses import dataclass, field
from hashlib import sha256
import hmac
import json
from pathlib import Path
import re
import secrets
import sqlite3
import subprocess
import sys
import threading


LIMIT = 8192
TIMEOUT = 10.0
VERSION = 1
DOMAIN = "synthetic-work-admission"
AUDIENCE = "synthetic-cfa-work-authority-v1"
RECIPIENT = "local-synthetic-ledger-v1"
DATABASE = "retained-work.sqlite"
EXECUTABLE = Path(sys.executable).resolve(strict=True)
SCRIPT = Path(__file__).resolve(strict=True)

_HEX = re.compile(r"[0-9a-f]{64}")
_MAX_INT = (1 << 63) - 1

_SCOPE = frozenset({
    "domain", "version", "audience", "anchor_id",
    "namespace", "generation",
})
_REQUEST = _SCOPE | {
    "op", "request_id", "work_id", "epoch", "binding_digest",
    "token_id", "call_id", "recipient",
}
_RESPONSE = _SCOPE | {
    "request_id", "request_digest", "verdict", "revision",
}


class AnchorError(RuntimeError):
    """No authenticated, unambiguous admission result."""


@dataclass(frozen=True, slots=True)
class AnchorConfig:
    directory: Path
    namespace: str
    generation: str
    anchor_id: str
    audience: str
    secret: bytes = field(repr=False)


def _require(condition):
    if not condition:
        raise AnchorError("invalid work admission")


def _identifier(value):
    return (
        type(value) is str
        and 1 <= len(value) <= 128
        and all(32 <= ord(c) <= 126 for c in value)
    )


def _hex(value):
    return type(value) is str and _HEX.fullmatch(value) is not None


def _integer(value, minimum=0):
    return type(value) is int and minimum <= value <= _MAX_INT


def _directory(path):
    _require(isinstance(path, Path) and path.is_absolute())
    _require(len(str(path)) <= 1024)
    _require(".." not in path.parts)
    _require(not path.is_symlink())
    _require(not path.is_junction())
    canonical = path.resolve(strict=True)
    _require(canonical == path and canonical.is_dir())
    return canonical


def _validate_config(config):
    _require(type(config) is AnchorConfig)
    _require(_identifier(config.namespace))
    _require(_identifier(config.generation))
    _require(_identifier(config.anchor_id))
    _require(type(config.audience) is str and config.audience == AUDIENCE)
    _require(type(config.secret) is bytes and len(config.secret) == 32)
    return _directory(config.directory)


def _scope(config):
    return {
        "domain": DOMAIN,
        "version": VERSION,
        "audience": config.audience,
        "anchor_id": config.anchor_id,
        "namespace": config.namespace,
        "generation": config.generation,
    }


def _canonical(value):
    raw = json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        allow_nan=False,
    ).encode("ascii")
    _require(0 < len(raw) <= LIMIT)
    return raw


def _unique(pairs):
    result = {}
    for key, value in pairs:
        _require(key not in result)
        result[key] = value
    return result


def _reject_number(value):
    raise AnchorError("invalid JSON number")


def _decode(raw):
    _require(type(raw) is bytes and 0 < len(raw) <= LIMIT)
    try:
        value = json.loads(
            raw.decode("ascii"),
            object_pairs_hook=_unique,
            parse_constant=_reject_number,
            parse_float=_reject_number,
        )
        _require(type(value) is dict)
        _require(hmac.compare_digest(raw, _canonical(value)))
        return value
    except (ValueError, TypeError, UnicodeError, RecursionError, OverflowError):
        raise AnchorError("invalid work admission encoding") from None


def _mac(secret, direction, body):
    raw = _canonical(body)
    prefix = (
        b"synthetic-work-admission\x00v1\x00"
        + direction
        + b"\x00"
        + len(raw).to_bytes(4, "big")
    )
    return hmac.new(secret, prefix + raw, sha256).hexdigest()


def _signed(secret, direction, body):
    return _canonical({
        "body": body,
        "mac": _mac(secret, direction, body),
    })


def _authenticated(secret, direction, raw):
    packet = _decode(raw)
    _require(set(packet) == {"body", "mac"})
    body = packet["body"]
    _require(type(body) is dict and _hex(packet["mac"]))
    expected = _mac(secret, direction, body)
    _require(hmac.compare_digest(expected, packet["mac"]))
    return body


def _check_scope(body, config):
    _require(type(body["version"]) is int)
    for name, expected in _scope(config).items():
        _require(type(body[name]) is type(expected))
        _require(body[name] == expected)


def _check_request(body, config):
    _require(type(body) is dict and set(body) == _REQUEST)
    _check_scope(body, config)
    _require(type(body["op"]) is str and body["op"] == "claim")
    _require(_hex(body["request_id"]))
    _require(_hex(body["binding_digest"]))
    _require(_integer(body["epoch"]))
    for name in ("work_id", "token_id", "call_id"):
        _require(_identifier(body[name]))
    _require(
        type(body["recipient"]) is str
        and body["recipient"] == RECIPIENT
    )


def _request(config, *, work_id, epoch, binding_digest,
             token_id, call_id, recipient):
    body = {
        **_scope(config),
        "op": "claim",
        "request_id": secrets.token_hex(32),
        "work_id": work_id,
        "epoch": epoch,
        "binding_digest": binding_digest,
        "token_id": token_id,
        "call_id": call_id,
        "recipient": recipient,
    }
    _check_request(body, config)
    return body, _signed(config.secret, b"request", body)


def _response(config, request, raw_request, raw_response):
    body = _authenticated(config.secret, b"response", raw_response)
    _require(set(body) == _RESPONSE)
    _check_scope(body, config)
    _require(_hex(body["request_id"]))
    _require(_hex(body["request_digest"]))
    _require(hmac.compare_digest(
        body["request_id"], request["request_id"]
    ))
    _require(hmac.compare_digest(
        body["request_digest"], sha256(raw_request).hexdigest()
    ))
    _require(_integer(body["revision"], 1))
    _require(
        type(body["verdict"]) is str
        and body["verdict"] in ("ALLOW", "DENY")
    )
    return body["verdict"] == "ALLOW"


def _existing(directory, *, readonly=False):
    path = directory / DATABASE
    _require(
        not path.is_symlink()
        and not path.is_junction()
        and path.is_file()
        and path.resolve(strict=True) == path
        and path.stat().st_nlink == 1
    )
    mode = "ro" if readonly else "rw"
    db = sqlite3.connect(
        path.as_uri() + "?mode=" + mode,
        uri=True,
        timeout=4,
        isolation_level=None,
    )
    try:
        db.execute("PRAGMA trusted_schema=OFF")
        if readonly:
            db.execute("PRAGMA query_only=ON")
        else:
            db.execute("PRAGMA synchronous=FULL")
            _require(db.execute("PRAGMA synchronous").fetchone() == (2,))
        return db
    except BaseException:
        db.close()
        raise


def _metadata(db, directory):
    rows = db.execute(
        "SELECT singleton, domain, version, audience, anchor_id, "
        "namespace, generation, secret FROM anchor_identity LIMIT 2"
    ).fetchall()
    _require(len(rows) == 1)
    singleton, domain, version, audience, aid, ns, gen, key = rows[0]
    _require(type(singleton) is int and singleton == 1)
    _require(type(domain) is str and domain == DOMAIN)
    _require(type(version) is int and version == VERSION)
    config = AnchorConfig(directory, ns, gen, aid, audience, key)
    _validate_config(config)
    return config


def _schema(db):
    objects = db.execute(
        "SELECT type, name FROM sqlite_master "
        "WHERE name NOT LIKE 'sqlite_%' ORDER BY name"
    ).fetchall()
    _require(objects == [
        ("table", "anchor_identity"),
        ("table", "tombstone"),
    ])
    columns = db.execute("PRAGMA table_info(tombstone)").fetchall()
    _require(tuple(row[1] for row in columns) == (
        "revision", "namespace", "work_id", "generation",
        "binding_digest", "epoch", "token_id", "call_id",
        "recipient", "request_id", "request_digest",
    ))
    _require(columns[0][5] == 1)
    indexes = db.execute("PRAGMA index_list(tombstone)").fetchall()
    unique = set()
    for index in indexes:
        if index[2] == 1 and index[4] == 0:
            names = db.execute(
                "SELECT name FROM pragma_index_info(?) ORDER BY seqno",
                (index[1],),
            ).fetchall()
            unique.add(tuple(row[0] for row in names))
    _require(unique == {("namespace", "work_id"), ("request_id",)})


def verify(config):
    """Trusted host startup check. Never creates or repairs a store."""
    try:
        directory = _validate_config(config)
        with closing(_existing(directory, readonly=True)) as db:
            db.execute("BEGIN")
            _schema(db)
            stored = _metadata(db, directory)
            _require(_scope(stored) == _scope(config))
            _require(hmac.compare_digest(stored.secret, config.secret))
            db.commit()
    except Exception:
        raise AnchorError("anchor unavailable or mismatched") from None


def provision(directory, *, namespace, generation, anchor_id,
              audience=AUDIENCE):
    """Host-only, exclusive fixture provisioning. Directory must be fresh."""
    config = AnchorConfig(
        directory, namespace, generation, anchor_id,
        audience, secrets.token_bytes(32),
    )
    root = _validate_config(config)
    path = root / DATABASE
    if any(root.iterdir()):
        raise FileExistsError("anchor directory is not empty")

    with path.open("xb"):
        pass

    with closing(_existing(root)) as db:
        db.execute("BEGIN IMMEDIATE")
        try:
            db.execute(
                "CREATE TABLE anchor_identity ("
                "singleton INTEGER PRIMARY KEY CHECK(singleton=1), "
                "domain TEXT NOT NULL, version INTEGER NOT NULL, "
                "audience TEXT NOT NULL, anchor_id TEXT NOT NULL, "
                "namespace TEXT NOT NULL, generation TEXT NOT NULL, "
                "secret BLOB NOT NULL CHECK(length(secret)=32)) STRICT"
            )
            db.execute(
                "INSERT INTO anchor_identity VALUES (1,?,?,?,?,?,?,?)",
                (
                    DOMAIN, VERSION, config.audience, config.anchor_id,
                    config.namespace, config.generation, config.secret,
                ),
            )
            db.execute(
                "CREATE TABLE tombstone ("
                "revision INTEGER PRIMARY KEY CHECK(revision>0), "
                "namespace TEXT NOT NULL, work_id TEXT NOT NULL, "
                "generation TEXT NOT NULL, binding_digest TEXT NOT NULL, "
                "epoch INTEGER NOT NULL CHECK(epoch>=0), "
                "token_id TEXT NOT NULL, call_id TEXT NOT NULL, "
                "recipient TEXT NOT NULL, request_id TEXT NOT NULL UNIQUE, "
                "request_digest TEXT NOT NULL, "
                "UNIQUE(namespace,work_id)) STRICT"
            )
            _schema(db)
            db.commit()
        except BaseException:
            db.rollback()
            raise

    verify(config)
    return config


def _serve(raw):
    """One child, one request, one transaction, at most one response."""
    directory = _directory(Path.cwd())
    _require(type(raw) is bytes and 0 < len(raw) <= LIMIT)

    with closing(_existing(directory)) as db:
        db.execute("BEGIN IMMEDIATE")
        try:
            _schema(db)
            config = _metadata(db, directory)
            request = _authenticated(config.secret, b"request", raw)
            _check_request(request, config)
            digest = sha256(raw).hexdigest()
            key = (request["namespace"], request["work_id"])
            prior = db.execute(
                "SELECT revision FROM tombstone "
                "WHERE namespace=? AND work_id=?",
                key,
            ).fetchone()

            if prior is None:
                values = (
                    *key,
                    request["generation"],
                    request["binding_digest"],
                    request["epoch"],
                    request["token_id"],
                    request["call_id"],
                    request["recipient"],
                    request["request_id"],
                    digest,
                )
                inserted = db.execute(
                    "INSERT INTO tombstone "
                    "(namespace,work_id,generation,binding_digest,epoch,"
                    "token_id,call_id,recipient,request_id,request_digest) "
                    "VALUES (?,?,?,?,?,?,?,?,?,?)",
                    values,
                )
                _require(inserted.rowcount == 1)
                revision = inserted.lastrowid
                found = db.execute(
                    "SELECT revision,namespace,work_id,generation,"
                    "binding_digest,epoch,token_id,call_id,recipient,"
                    "request_id,request_digest FROM tombstone "
                    "WHERE namespace=? AND work_id=?",
                    key,
                ).fetchone()
                _require(found == (revision, *values))
                verdict = "ALLOW"
            else:
                revision = prior[0]
                verdict = "DENY"

            _require(_integer(revision, 1))
            db.commit()
        except BaseException:
            db.rollback()
            raise

    # No ALLOW is serialized or signed before durable commit and close.
    return _signed(config.secret, b"response", {
        **_scope(config),
        "request_id": request["request_id"],
        "request_digest": digest,
        "verdict": verdict,
        "revision": revision,
    })


def _exchange(config, raw):
    """Bound both directions, including a child that never closes a pipe."""
    directory = _validate_config(config)
    _require(type(raw) is bytes and 0 < len(raw) <= LIMIT)
    _require(EXECUTABLE.is_absolute() and EXECUTABLE.is_file())
    _require(SCRIPT.is_absolute() and SCRIPT.is_file())
    _require(EXECUTABLE.resolve(strict=True) == EXECUTABLE)
    _require(SCRIPT.resolve(strict=True) == SCRIPT)
    _require(SCRIPT.name == "work_anchor.py")

    process = subprocess.Popen(
        [str(EXECUTABLE), "-I", "-S", "-B", str(SCRIPT)],
        cwd=str(directory),
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        shell=False,
        close_fds=True,
        bufsize=0,
        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
    )
    received = []
    done = threading.Event()

    def transfer():
        try:
            with process.stdin as source:
                remaining = memoryview(raw)
                while remaining:
                    count = source.write(remaining)
                    _require(type(count) is int and count > 0)
                    remaining = remaining[count:]

            with process.stdout as sink:
                data = bytearray()
                while len(data) <= LIMIT:
                    chunk = sink.read(LIMIT + 1 - len(data))
                    if not chunk:
                        break
                    data.extend(chunk)
                _require(0 < len(data) <= LIMIT)
            received.append(bytes(data))
        except Exception:
            pass
        finally:
            done.set()

    worker = threading.Thread(target=transfer, daemon=True)
    try:
        worker.start()
        _require(done.wait(TIMEOUT))
        _require(process.wait(timeout=2) == 0)
        _require(len(received) == 1)
        return received[0]
    finally:
        if process.poll() is None:
            process.kill()
        process.wait(timeout=2)
        if worker.ident is not None:
            worker.join(timeout=2)
        for stream in (process.stdin, process.stdout):
            if stream is not None and not stream.closed:
                stream.close()


def claim(config, *, work_id, epoch, binding_digest,
          token_id, call_id, recipient):
    """True only for an authenticated fresh ALLOW. Never resends."""
    try:
        _validate_config(config)
        request, raw = _request(
            config,
            work_id=work_id,
            epoch=epoch,
            binding_digest=binding_digest,
            token_id=token_id,
            call_id=call_id,
            recipient=recipient,
        )
        reply = _exchange(config, raw)
        return _response(config, request, raw, reply)
    except Exception:
        raise AnchorError("work admission unavailable") from None


def _main():
    if len(sys.argv) != 1:
        return 2
    try:
        raw = sys.stdin.buffer.read(LIMIT + 1)
        _require(0 < len(raw) <= LIMIT)
        reply = _serve(raw)
        _require(sys.stdout.buffer.write(reply) == len(reply))
        sys.stdout.buffer.flush()
        return 0
    except Exception:
        return 2


if __name__ == "__main__":
    raise SystemExit(_main())

