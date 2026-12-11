"""Offline SHA-256 deployment drift auditor (POSIX, Python 3.10+)."""
import argparse
import hashlib
import hmac
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
import sys
import tempfile

LEGACY_VERSION = 1
AUTH_VERSION = 2
MAC_DOMAIN = b'integrity-baseline-auditor:manifest:v2\0'
HEX = re.compile(r"[0-9a-f]{64}")

def unique(pairs):
    result = {}
    for k, v in pairs:
        if k in result:
            raise ValueError(f"duplicate JSON key: {k}")
        result[k] = v
    return result

def canonical(value):
    """Canonical UTF-8 JSON for this manifest format, not a generic standard."""
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode("utf-8")


def tag(payload, key):
    return hmac.new(key, MAC_DOMAIN + canonical(payload), hashlib.sha256).hexdigest()


def manifest(path, key=None):
    data = json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=unique)
    if (not isinstance(data, dict) or type(data.get("version")) is not int
            or not isinstance(data.get("files"), dict)):
        raise ValueError("invalid baseline schema")
    if data["version"] == AUTH_VERSION:
        if set(data) != {"version", "files", "hmac_sha256"}:
            raise ValueError("invalid authenticated baseline schema")
        if key is None:
            raise ValueError("authenticated baseline requires --key-file")
        expected = data["hmac_sha256"]
        if not isinstance(expected, str) or not HEX.fullmatch(expected):
            raise ValueError("invalid baseline authentication tag")
        payload = {"version": AUTH_VERSION, "files": data["files"]}
        if not hmac.compare_digest(expected, tag(payload, key)):
            raise ValueError("baseline authentication failed")
    elif data["version"] == LEGACY_VERSION and set(data) == {"version", "files"}:
        if key is not None:
            raise ValueError("unsigned baseline rejected in authenticated mode")
    else:
        raise ValueError("unsupported baseline schema")
    for name, record in data["files"].items():
        rel = PurePosixPath(name)
        if (not name or rel.is_absolute() or str(rel) != name
                or any(part in {".", ".."} for part in rel.parts)
                or chr(92) in name or any(ord(c) < 32 for c in name)):
            raise ValueError(f"unsafe baseline path: {name!r}")
        if (not isinstance(record, dict) or set(record) != {"sha256", "mode"}
                or not isinstance(record["sha256"], str) or not HEX.fullmatch(record["sha256"])
                or type(record["mode"]) is not int or not 0 <= record["mode"] <= 0o7777):
            raise ValueError(f"invalid baseline record: {name!r}")
    return data["files"]

def scan(root):
    # Descriptor-relative traversal avoids following swapped directory symlinks.
    result = {}
    root_fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        def walk(dir_fd, prefix):
            for name in sorted(os.listdir(dir_fd)):
                rel = prefix + name
                if chr(92) in name or any(ord(c) < 32 for c in name):
                    raise ValueError(f"unsupported filename: {rel!r}")
                meta = os.stat(name, dir_fd=dir_fd, follow_symlinks=False)
                if stat.S_ISDIR(meta.st_mode):
                    child = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=dir_fd)
                    try:
                        walk(child, rel + "/")
                    finally:
                        os.close(child)
                    continue
                if not stat.S_ISREG(meta.st_mode):
                    raise ValueError(f"refusing symlink or special entry: {rel}")
                fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=dir_fd)
                with os.fdopen(fd, "rb") as stream:
                    before = os.fstat(fd)
                    if (not stat.S_ISREG(before.st_mode)
                            or (before.st_dev, before.st_ino) != (meta.st_dev, meta.st_ino)):
                        raise ValueError(f"entry changed while opening: {rel}")
                    digest = hashlib.sha256()
                    for block in iter(lambda: stream.read(1024 * 1024), b""):
                        digest.update(block)
                    after = os.fstat(fd)
                    latest = os.stat(name, dir_fd=dir_fd, follow_symlinks=False)
                    key = lambda info: (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns)
                    if key(before) != key(after) or key(after) != key(latest):
                        raise ValueError(f"entry changed while scanning: {rel}")
                result[rel] = {"sha256": digest.hexdigest(), "mode": stat.S_IMODE(after.st_mode)}
        walk(root_fd, "")
    finally:
        os.close(root_fd)
    return result

def diff(old, new):
    changes = []
    for name in sorted(old.keys() | new.keys()):
        if name not in old:
            changes.append({"path": name, "changes": ["added"]})
        elif name not in new:
            changes.append({"path": name, "changes": ["missing"]})
        else:
            kinds = []
            if old[name]["sha256"] != new[name]["sha256"]:
                kinds.append("content")
            if old[name]["mode"] != new[name]["mode"]:
                kinds.append("permissions")
            if kinds:
                changes.append({"path": name, "changes": kinds})
    return changes

def save(path, files, key=None):
    document = {"version": AUTH_VERSION if key is not None else LEGACY_VERSION, "files": files}
    if key is not None:
        document["hmac_sha256"] = tag(document, key)
    # An atomic hard link never overwrites an existing trusted baseline.
    with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=path.parent, delete=False) as stream:
        temp = Path(stream.name)
    try:
        temp.write_text(json.dumps(document, sort_keys=True, indent=2) + "\n", encoding="utf-8")
        os.link(temp, path)
    finally:
        temp.unlink()

def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("snapshot", "verify"))
    parser.add_argument("root", type=Path)
    parser.add_argument("baseline", type=Path)
    parser.add_argument("--key-file", type=Path, help="32-byte binary HMAC key kept outside the audited root")
    parser.add_argument("--fail-on", action="append", choices=("added", "missing", "content", "permissions"),
                        help="verify only; repeat to select which reported drift triggers exit 1")
    args = parser.parse_args(argv)
    try:
        if args.root.is_symlink():
            raise ValueError("root must not be a symlink")
        root = args.root.resolve(strict=True)
        path = args.baseline.absolute()
        if path.resolve().is_relative_to(root) or path.parent.resolve().is_relative_to(root):
            raise ValueError("baseline must be outside the audited directory")
        key = None
        if args.key_file is not None:
            kp = args.key_file.resolve(strict=True)
            if kp.is_relative_to(root) or kp == path.resolve() or not kp.is_file():
                raise ValueError("key must be a separate regular file outside the audited directory")
            with kp.open("rb") as stream:
                key = stream.read(33)
            if len(key) != 32:
                raise ValueError("key file must contain exactly 32 binary bytes")
        if args.command == "snapshot":
            if args.fail_on:
                raise ValueError("--fail-on is valid only with verify")
            files = scan(root)
            save(path, files, key)
            print(json.dumps({"status": "saved", "files": len(files), "authenticated": key is not None}))
            return 0
        expected = manifest(path, key)
        actual = scan(root)
        changes = diff(expected, actual)
        categories = ("added", "missing", "content", "permissions")
        policy = set(args.fail_on or categories)
        counts = {category: sum(category in row["changes"] for row in changes) for category in categories}
        violation = any(counts[category] for category in policy)
        print(json.dumps({"status": "drift" if changes else "clean", "changes": changes,
                          "authenticated": key is not None, "baseline_files": len(expected),
                          "observed_files": len(actual), "summary": counts,
                          "policy": {"fail_on": sorted(policy), "passed": not violation}}, indent=2))
        return 1 if violation else 0
    except (OSError, ValueError, RecursionError) as error:
        print(f"integrity audit: {error}", file=sys.stderr)
        return 2

if __name__ == "__main__":
    sys.exit(main())
