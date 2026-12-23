"""Bundled, hash-pinned Android runtime libraries."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path

from ..errors import ArtifactError

RUNTIME_ROOT = Path(__file__).resolve().parent
ANDROID_API33_DIR = RUNTIME_ROOT / "android-api33"
ANDROID_API33_MANIFEST = ANDROID_API33_DIR / "manifest.json"


def load_manifest(path=ANDROID_API33_MANIFEST):
    path = Path(path)
    try:
        document = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as error:
        raise ArtifactError("cannot read runtime manifest: " + str(path)) from error
    if not isinstance(document, dict) or document.get("schema") != 1:
        raise ArtifactError("unsupported runtime manifest")
    if document.get("api_level") != 33 or document.get("abi") != "arm64-v8a":
        raise ArtifactError("runtime manifest must describe Android API 33 arm64-v8a")
    libraries = document.get("libraries")
    if not isinstance(libraries, list) or not libraries:
        raise ArtifactError("runtime manifest needs a nonempty libraries list")
    seen = set()
    for item in libraries:
        if (not isinstance(item, dict) or not isinstance(item.get("soname"), str) or not item["soname"] or
                not isinstance(item.get("file"), str) or not item["file"] or
                not isinstance(item.get("sha256"), str) or len(item["sha256"]) != 64 or
                type(item.get("size")) is not int or item["size"] < 0):
            raise ArtifactError("invalid runtime library entry")
        if item["soname"] in seen or Path(item["file"]).name != item["file"]:
            raise ArtifactError("duplicate or unsafe runtime library entry")
        seen.add(item["soname"])
    return document


def verify_bundle(path=ANDROID_API33_MANIFEST):
    path = Path(path)
    document = load_manifest(path)
    root = path.parent
    for item in document["libraries"]:
        target = root / item["file"]
        if not target.is_file():
            raise ArtifactError("runtime library missing: " + item["file"])
        data = target.read_bytes()
        if len(data) != item["size"]:
            raise ArtifactError("runtime library size mismatch: " + item["file"])
        if hashlib.sha256(data).hexdigest() != item["sha256"]:
            raise ArtifactError("runtime library hash mismatch: " + item["file"])
    return document


def library_paths(path=ANDROID_API33_MANIFEST):
    path = Path(path)
    document = load_manifest(path)
    return {item["soname"]: path.parent / item["file"] for item in document["libraries"]}


def library_path(soname, path=ANDROID_API33_MANIFEST):
    paths = library_paths(path)
    if soname not in paths:
        raise ArtifactError("runtime library not declared: " + str(soname))
    return paths[soname]
