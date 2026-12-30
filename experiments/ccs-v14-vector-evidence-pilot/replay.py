"""One-shot Windows replay. Both local trees must be trusted and stationary."""
import argparse
import contextlib
import ctypes
import hashlib
import importlib.metadata
import io
import json
import os
from pathlib import Path, PurePosixPath
import stat
import sys

CHECKER = "a96b1cb9ab46d164013bd88aeb868789cf1e109c4850c9ce26cbb5a17ddb96de"
MANIFEST = "ad54da9ce62cb147adfc555f828ba36347aa1147318f816063455dadffc94d08"
VERSIONS = {"jcs": "0.3.0", "cryptography": "51.0.1",
            "cffi": "2.1.1", "pycparser": "3.12"}


def guard(event, args):
    if event.startswith(("socket.", "subprocess.", "_winapi.CreateProcess",
                         "os.system", "os.spawn", "os.exec", "os.fork",
                         "os.posix_spawn", "os.startfile")):
        raise PermissionError("process/network guard")


def prepare():
    global ROOT, SDK, SOURCE, CORPUS
    flags = sys.flags
    if not (flags.isolated and flags.no_site and flags.dont_write_bytecode
            and flags.utf8_mode):
        raise RuntimeError("use -I -S -B -X utf8")
    sys.addaudithook(guard)
    parser = argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument("--source-root", required=True, type=Path)
    parser.add_argument("--sdk-root", required=True, type=Path)
    args = parser.parse_args()
    ROOT, SDK = args.source_root, args.sdk_root
    if not all(p.is_absolute() and len(p.drive) == 2 for p in (ROOT, SDK)):
        parser.error("use absolute local drive paths")
    SOURCE = ROOT / "checkers/independent_checker.py"
    CORPUS = ROOT / "vectors/v1.4.0-conformance"
    # MEMORYSTATUSEX begins with two DWORDs followed by seven DWORDLONGs.
    memory = (ctypes.c_uint64 * 8)(64)
    if not ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(memory)):
        raise RuntimeError("RAM unavailable")
    available = memory[2] // 2**20
    if available < 1536:
        raise RuntimeError("insufficient RAM")
    print("Available MiB", available, flush=True)


def inspect_path(path):
    info = path.lstat()
    if info.st_file_attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT:
        raise ValueError("unsafe path")
    return info.st_mode


def locked(path, digest):
    if not stat.S_ISREG(inspect_path(path)):
        raise ValueError("unsafe member")
    data = path.read_bytes()
    if hashlib.sha256(data).hexdigest() != digest:
        raise ValueError("digest mismatch")
    return data


def inventory():
    for directory in (ROOT, ROOT / "vectors", CORPUS):
        inspect_path(directory)
    files = json.loads(locked(CORPUS / "manifest.json", MANIFEST))["files"]
    paths = {PurePosixPath(name) for name in files}
    directories = {p.as_posix() for path in paths for p in path.parents}
    seen = set()

    def walk(directory):
        for entry in directory.iterdir():
            name = entry.relative_to(CORPUS).as_posix()
            mode = inspect_path(entry)
            if stat.S_ISDIR(mode) and name in directories:
                walk(entry)
            elif name == "manifest.json":
                continue
            elif name in files:
                locked(entry, files[name])
                seen.add(name)
            else:
                raise ValueError("unexpected member")

    # Only open enumerated entries, never construct disk paths from JSON.
    walk(CORPUS)
    if seen != files.keys() or len(seen) != 513:
        raise ValueError("incomplete inventory")
    cases = {p.parent for p in paths if p.name == "expected.json"}
    receipts = sum(p.parent in cases and p.match("receipt*.json") for p in paths)
    return len(seen), len(cases), receipts


def replay():
    members, cases, receipts = inventory()
    inspect_path(SOURCE.parent)
    source = locked(SOURCE, CHECKER)
    inspect_path(SDK)
    versions = {d.name.lower(): d.version
                for d in importlib.metadata.distributions(path=[str(SDK)])}
    if versions != VERSIONS:
        raise ValueError("SDK mismatch")
    sys.path.append(str(SDK))
    namespace = {"__name__": "pinned_checker", "__file__": str(SOURCE)}
    results = []

    def observe(frame, event, result):
        if event == "return" and frame.f_code is case_code:
            results.append(result)

    with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
        exec(compile(source, str(SOURCE), "exec", dont_inherit=True), namespace)
        case_code = namespace["verify_case"].__code__
        previous = sys.argv
        sys.argv = [str(SOURCE), str(CORPUS)]
        try:
            sys.setprofile(observe)
            status = namespace["main"]()
        finally:
            sys.setprofile(None)
            sys.argv = previous

    rows = [row for case in results for row in case["receipts"]]
    checks = [bool(ok) for row in rows for _, ok, _ in row["checks"]]
    actual = (len(results), sum(bool(c["passed"]) for c in results),
              len(rows), sum(checks), len(checks), status)
    print(json.dumps(dict(versions=versions, checker=CHECKER, manifest=MANIFEST,
                          members=members, expected_cases=cases, admitted=receipts,
                          discovered=actual[0], matched=actual[1], processed=len(rows),
                          checks_passed=sum(checks), checks=len(checks), exit=status)))
    return (cases, receipts) == (66, 73) and actual == (cases, cases, receipts, 1515, 1587, 0)


if __name__ == "__main__":
    prepare()
    try:
        success = replay()
    except Exception as error:
        sys.exit("Replay rejected (" + type(error).__name__ + ")")
    sys.exit(0 if success else 1)
