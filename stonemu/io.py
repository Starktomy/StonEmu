from __future__ import annotations

import hashlib
import json
from pathlib import Path

from .errors import ArtifactError

MAX_ARTIFACT = 512 * 1024 * 1024


def integer(value, name="integer", *, maximum=(1 << 64) - 1):
    if isinstance(value, str):
        try:
            value = int(value, 0) if value.lower().startswith(("0x", "-0x")) else int(value, 10)
        except ValueError as error:
            raise ArtifactError(f"invalid {name}") from error
    if type(value) is not int or not 0 <= value <= maximum:
        raise ArtifactError(f"{name} outside 0..{maximum}")
    return value


def read_bytes(path, *, limit=MAX_ARTIFACT):
    path = Path(path)
    with path.open("rb") as stream:
        data = stream.read(limit + 1)
    if len(data) > limit:
        raise ArtifactError(f"artifact exceeds {limit} bytes: {path.name}")
    return data


def digest(data):
    return hashlib.sha256(data).hexdigest()


def checked_bytes(path, sha256, *, size=None):
    if not isinstance(sha256, str) or len(sha256) != 64 or any(c not in "0123456789abcdef" for c in sha256):
        raise ArtifactError("explicit lowercase SHA256 required")
    data = read_bytes(path)
    if digest(data) != sha256 or (size is not None and len(data) != integer(size, "artifact size")):
        raise ArtifactError(f"artifact identity mismatch: {Path(path).name}")
    return data


def _pairs(items):
    result = {}
    for key, value in items:
        if key in result:
            raise ArtifactError(f"duplicate JSON key: {key}")
        result[key] = value
    return result


def load_json(path, *, limit=8 * 1024 * 1024):
    return parse_json(read_bytes(path, limit=limit), Path(path).name)


def parse_json(data, name):
    try:
        return json.loads(data, object_pairs_hook=_pairs,
                          parse_constant=lambda text: (_ for _ in ()).throw(ArtifactError("nonfinite JSON")))
    except (ValueError, UnicodeError, RecursionError) as error:
        raise ArtifactError(f"invalid JSON: {name}") from error


def write_json(path, value):
    """Create new reports/configs only; never overwrite an existing artifact."""
    path = Path(path)
    with path.open("x", encoding="utf-8", newline="\n") as stream:
        json.dump(value, stream, indent=2, ensure_ascii=False, allow_nan=False)
        stream.write("\n")


def child_path(root, name):
    if not isinstance(name, str) or not name or Path(name).is_absolute():
        raise ArtifactError("manifest file must be relative")
    root = Path(root).resolve()
    candidate = (root / name).resolve()
    if not candidate.is_relative_to(root):
        raise ArtifactError("manifest file escapes its directory")
    return candidate
