"""Read and update the lab's calibration settings."""

import json
import math
import os
import tempfile
import warnings
from pathlib import Path

DEFAULT_CONFIG = Path(__file__).with_suffix(".json")


def read_config(path: Path) -> dict:
    try:
        config = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return {}
    if not isinstance(config, dict):
        raise ValueError(f"{path}: calibration must be a JSON object")
    return config


def setting(path: Path, section: str, key: str, fallback: float | int, *, sample_ms: int | None = None,
            provenance: dict | None = None) -> float | int:
    config = read_config(path)
    if provenance is not None:
        provenance.clear()
    if section not in config:
        if provenance is not None:
            provenance.update(source="fallback")
        warnings.warn(f"{path}: no {section} calibration; using default {key}={fallback}", stacklevel=2)
        return fallback
    entry = config[section]
    if not isinstance(entry, dict):
        raise ValueError(f"{path}: invalid {section} calibration")
    if sample_ms is not None and entry.get("sample_ms", sample_ms) != sample_ms:
        raise ValueError(f"{path}: module calibration requires --sample-ms {entry['sample_ms']}")
    value = entry.get(key)
    if type(fallback) is int:
        valid = type(value) is int and value > 0
    else:
        valid = type(value) in (int, float) and 0 <= value < math.inf
    if not valid:
        raise ValueError(f"{path}: invalid {section}.{key}")
    if entry.get("provisional"):
        warnings.warn(f"{path}: using provisional {section} calibration ({key}={value})", stacklevel=2)
    if provenance is not None:
        provenance.update(source="provisional" if entry.get("provisional") else "configured")
        if type(entry.get("provisional")) is bool:
            provenance["provisional"] = entry["provisional"]
        for name in ("method", "provenance", "sample_size"):
            if name in entry:
                provenance[name] = entry[name]
    return value


def save_section(path: Path, section: str, entry: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    lock = path.with_name(f"{path.name}.lock")
    with lock.open("x"):
        pass
    try:
        config = read_config(path)
        config[section] = entry
        with tempfile.NamedTemporaryFile(dir=path.parent, encoding="utf-8", newline="\n",
                                         mode="w", delete=False) as file:
            temporary = Path(file.name)
        try:
            temporary.write_text(json.dumps(config, indent=2, allow_nan=False) + "\n", encoding="utf-8", newline="\n")
            os.replace(temporary, path)
        finally:
            temporary.unlink(missing_ok=True)
    finally:
        lock.unlink(missing_ok=True)
