"""Bundled, hash-pinned Android runtime libraries."""
from __future__ import annotations

from pathlib import Path

from ..errors import ArtifactError
from ..io import checked_bytes, child_path, load_json, parse_json
from ..runtime_patches import validate_library_patches

RUNTIME_ROOT = Path(__file__).resolve().parent.parent / "resources" / "android"
ANDROID_API33_SDK = RUNTIME_ROOT / "sdk33"
ANDROID_API33_DIR = ANDROID_API33_SDK / "lib64"
ANDROID_API33_MANIFEST = ANDROID_API33_SDK / "manifest.json"
ANDROID_API33_ART = ANDROID_API33_SDK / "art"
TZDATA = "apex/com.android.tzdata/etc/tz/tzdata"
MAX_FONT_FILE_SIZE = 64 * 1024 * 1024


def _manifest_library_file(name, filename):
    parts = filename.split("/")
    if filename in (name, "lib64/" + name):
        return True
    if parts[:2] != ["art", "rootfs"] or parts[-1:] != [name]:
        return False
    if parts[2:] == ["system", "lib64", name]:
        return True
    return (len(parts) in (6, 7) and parts[2] == "apex" and parts[4] == "lib64"
            and (len(parts) == 6 or parts[5] == "bionic"))


def load_manifest(path=ANDROID_API33_MANIFEST):
    path = Path(path)
    try:
        document = load_json(path)
    except (OSError, ValueError) as error:
        raise ArtifactError("cannot read runtime manifest: " + str(path)) from error
    return validate_manifest(document)


def validate_manifest(document):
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
                type(item.get("auto_load", True)) is not bool or
                type(item.get("size")) is not int or item["size"] < 0):
            raise ArtifactError("invalid runtime library entry")
        name = item["soname"]
        if (name in seen or name in (".", "..") or any(c in name for c in "/\\:\0")
                or not _manifest_library_file(name, item["file"])):
            raise ArtifactError("duplicate or unsafe runtime library entry")
        seen.add(item["soname"])
    archives = document.get("archived_platforms", [])
    if not isinstance(archives, list):
        raise ArtifactError("invalid archived platform list")
    for item in archives:
        if (not isinstance(item, dict) or not isinstance(item.get("sha256"), str)
                or len(item["sha256"]) != 64 or any(ch not in "0123456789abcdef" for ch in item["sha256"])
                or item.get("file") != "platform-" + item["sha256"][:12] + ".json"):
            raise ArtifactError("invalid archived platform identity")
    return document


def _verified_elf(root, item, *, strict_dynamic=False):
    from ..core.elf import Elf
    path = child_path(root, item["file"])
    if not path.is_file():
        raise ArtifactError("runtime library missing: " + item["file"])
    elf = Elf(checked_bytes(path, item["sha256"], size=item["size"]), path.name, strict_dynamic=strict_dynamic)
    if elf.soname != item["soname"]:
        raise ArtifactError("runtime SONAME mismatch: " + item["file"])
    return path, elf


def _resource(root, row, filename, *, maximum=8 * 1024 * 1024):
    if not isinstance(row, dict) or type(row.get("size")) is not int or not 0 < row["size"] <= maximum:
        raise ArtifactError("invalid Android resource record: " + filename)
    if row.get("file") != filename:
        raise ArtifactError("unexpected Android resource path: " + filename)
    path = child_path(root, filename)
    if not path.is_file():
        raise ArtifactError("missing Android resource: " + filename)
    return checked_bytes(path, row.get("sha256"), size=row["size"])


def _system_fonts(root, document):
    rows = document.get("system_fonts")
    if rows is None:
        return []
    if not isinstance(rows, list) or not 1 <= len(rows) <= 32:
        raise ArtifactError("invalid Android system font records")
    fonts = []
    seen = set()
    for row in rows:
        if not isinstance(row, dict):
            raise ArtifactError("invalid Android system font record")
        filename = row.get("file")
        if (not isinstance(filename, str) or not filename.startswith("system/")
                or "\\" in filename or "\0" in filename
                or any(part in ("", ".", "..") for part in filename.split("/"))):
            raise ArtifactError("invalid Android system font path: " + repr(filename))
        data = _resource(root, row, filename, maximum=MAX_FONT_FILE_SIZE)
        guest = "/" + filename
        if guest in seen:
            raise ArtifactError("duplicate Android system font path: " + guest)
        seen.add(guest)
        fonts.append((guest, data))
    return fonts


def _validate_platform(profile, hashes):
    if (not isinstance(profile, dict) or profile.get("schema") != 1 or profile.get("api_level") != 33
            or profile.get("abi") != "arm64-v8a" or not isinstance(profile.get("environment"), dict)
            or not isinstance(profile.get("overrides"), dict)
            or not isinstance(profile.get("runtime_library_patches"), list)):
        raise ArtifactError("invalid API 33 platform profile")
    env = profile["environment"]
    if (not all(isinstance(env.get(k), dict) for k in ("properties", "auxv", "clocks_ns"))
            or not isinstance(env.get("single_thread"), bool) or not isinstance(env.get("directories"), list)
            or not all(isinstance(path, str) for path in env["directories"])):
        raise ArtifactError("invalid Android platform environment")
    data_models = env.get("data_symbol_models", {})
    if not isinstance(data_models, dict) or any(
            not isinstance(spec, dict) or not isinstance(spec.get("image"), str) for spec in data_models.values()):
        raise ArtifactError("invalid SDK data symbol models")
    props = profile.get("build_properties")
    if (not isinstance(props, dict) or props.get("ro.build.version.sdk") != str(profile["api_level"])
            or props.get("ro.product.cpu.abi") != profile["abi"]
            or not all(k and isinstance(v, str) for k, v in props.items())):
        raise ArtifactError("invalid API 33 build properties")
    for name, symbols in profile["overrides"].items():
        if (name not in hashes or not isinstance(symbols, list)
                or not all(isinstance(symbol, str) and symbol for symbol in symbols)):
            raise ArtifactError("invalid platform import overrides: " + name)
    validate_library_patches(profile["runtime_library_patches"])
    for patch in profile["runtime_library_patches"]:
        if hashes.get(patch["soname"]) != patch["library_sha256"]:
            raise ArtifactError("platform patch does not match runtime manifest: " + patch["soname"])


def _platform(root, document, *, replay=False):
    record = document.get("platform")
    filename = "platform.json"
    # Dynamic loads from existing workspaces still require their exact pinned profile.
    if replay and isinstance(record, dict) and record.get("file") == filename:
        sha = record.get("sha256")
        if isinstance(sha, str) and len(sha) == 64 and all(ch in "0123456789abcdef" for ch in sha):
            archive = "platform-" + sha[:12] + ".json"
            if (root / archive).is_file():
                filename = archive
                record = dict(record, file=archive)
    data = _resource(root, record, filename)
    profile = parse_json(data, "platform.json")
    if not isinstance(profile, dict):
        raise ArtifactError("invalid Android platform profile")
    data = _resource(root, document.get("build_properties"), "system/build.prop")
    try:
        props = {}
        for line in data.decode().splitlines():
            if line and not line.startswith("#"):
                key, value = line.split("=", 1)
                if key in props:
                    raise ArtifactError("duplicate Android build property: " + key)
                props[key] = value
    except ValueError as error:
        raise ArtifactError("invalid system/build.prop") from error
    profile["build_properties"] = props
    _validate_platform(profile, {item["soname"]: item["sha256"] for item in document["libraries"]})
    return profile


def verify_bundle(path=ANDROID_API33_MANIFEST):
    root = Path(path).parent
    document = load_manifest(path)
    if "platform" in document or "build_properties" in document or any(
            item["file"].startswith("lib64/") for item in document["libraries"]):
        validation = document
        if (root / "art" / "manifest.json").is_file():
            from .platform import _library_bundle
            validation = _library_bundle(root, document)
        _platform(root, validation)
        for record in document.get("archived_platforms", []):
            _resource(root, record, record["file"])
        _resource(root, document.get("tzdata"), TZDATA)
        _system_fonts(root, document)
    for item in document["libraries"]:
        _verified_elf(root, item)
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
