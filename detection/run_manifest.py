"""Small, checksummed evidence directories for the unified CLI."""

import hashlib
import json
import platform
import shutil
from datetime import datetime, timezone
from importlib.metadata import PackageNotFoundError, version
from pathlib import Path


def utc():
    return datetime.now(timezone.utc).isoformat()


def fingerprint(path):
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def write_json(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("x", encoding="utf-8", newline="\n") as stream:
        json.dump(data, stream, indent=2, allow_nan=False)
        stream.write("\n")


def artifact(root, name):
    if not isinstance(name, str) or any(char in name for char in "\\:"):
        raise ValueError(f"Invalid run evidence path {name!r}")
    relative = Path(name)
    if relative.is_absolute() or not relative.parts or ".." in relative.parts or relative.as_posix() != name:
        raise ValueError(f"Invalid run evidence path {name!r}")
    path = root
    for element in relative.parts:
        path = path / element
        if path.is_symlink():
            raise ValueError(f"Run evidence may not be a symlink: {name}")
    if not path.is_file():
        raise ValueError(f"Missing run evidence: {name}")
    return path


class Run:
    def __init__(self, root, mode):
        self.root = root.resolve()
        self.root.mkdir(parents=True)
        versions = {"python": platform.python_version()}
        for package in ("python-docx", "scapy"):
            try:
                versions[package] = version(package)
            except PackageNotFoundError:
                versions[package] = None
        self.data = {
            "schema": 1, "id": self.root.name, "mode": mode, "started_at": utc(), "ended_at": None,
            "environment": {"system": platform.system(), "kernel": platform.release(),
                            "platform": platform.platform(), "versions": versions},
            "stages": {}, "inputs": {}, "artifacts": {}, "configuration": {}, "source_paths": {},
        }
        self.save()

    def save(self):
        pending = self.root / ".manifest.pending"
        pending.unlink(missing_ok=True)
        write_json(pending, self.data)
        pending.replace(self.root / "manifest.json")

    def stage(self, name, status, detail=None):
        self.data["stages"][name] = {"status": status, "detail": detail}
        self.save()

    def register(self, key, path):
        self.data["inputs"][key] = path.relative_to(self.root).as_posix()
        return path

    def copy(self, key, source, name):
        if not source.is_file():
            raise ValueError(f"Input is not a regular file: {source}")
        target = self.root / name
        target.parent.mkdir(parents=True, exist_ok=True)
        with source.open("rb") as original, target.open("xb") as snapshot:
            shutil.copyfileobj(original, snapshot)
        self.data["source_paths"][key] = source.resolve().as_posix()
        return self.register(key, target)

    def finish(self):
        for path in sorted(self.root.rglob("*")):
            if path.is_file() and path not in (self.root / "manifest.json", self.root / ".manifest.pending"):
                name = path.relative_to(self.root).as_posix()
                checked = artifact(self.root, name)
                self.data["artifacts"][name] = {"bytes": checked.stat().st_size, "sha256": fingerprint(checked)}
        self.data["ended_at"] = utc()
        self.save()


def verified_run(path):
    root = path.resolve()
    manifest = artifact(root, "manifest.json")
    raw = manifest.read_bytes()
    data = json.loads(raw)
    if (not isinstance(data, dict) or data.get("schema") != 1 or not data.get("ended_at")
            or not all(isinstance(data.get(field), dict) for field in ("artifacts", "inputs", "configuration"))
            or not all(isinstance(data.get(field), str) for field in ("id", "mode"))):
        raise ValueError("Source run must have a finalized schema-1 manifest")
    for name, info in data["artifacts"].items():
        file = artifact(root, name)
        if (not isinstance(info, dict) or file.stat().st_size != info.get("bytes")
                or fingerprint(file) != info.get("sha256")):
            raise ValueError(f"Checksum mismatch for {name}")
    for path in root.rglob("*"):
        if path.is_symlink() or (path.is_file() and path != manifest
                                 and path.relative_to(root).as_posix() not in data["artifacts"]):
            raise ValueError(f"Untracked evidence in source run: {path}")
    if any(not isinstance(name, str) or name not in data["artifacts"] for name in data["inputs"].values()):
        raise ValueError("An input is missing from the evidence inventory")
    return data, {key: root / name for key, name in data["inputs"].items()}, hashlib.sha256(raw).hexdigest()
