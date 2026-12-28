"""Resolve SDK dependencies at workspace creation and replay the pinned platform offline."""
from __future__ import annotations

from pathlib import Path

from ..core.elf import MAX_IMAGES
from ..errors import ArtifactError
from ..io import child_path, checked_bytes, digest, integer, parse_json, read_bytes, write_json
from . import (ANDROID_API33_MANIFEST, MAX_FONT_FILE_SIZE, TZDATA, _platform, _resource,
               _system_fonts, _validate_platform, _verified_elf, load_manifest)

DEFAULT_RUNTIME = "api33"
RUNTIMES = (DEFAULT_RUNTIME, "none")
THREAD_OVERRIDES = ("pthread_create", "pthread_join", "pthread_detach")
NATIVE_FIRST_LIBRARIES = frozenset({"libandroid.so"})


def _library_bundle(root, bundle):
    """Add bundled Android system libraries without widening the base SDK."""
    path = Path(root) / "art" / "manifest.json"
    base_names = {row["soname"] for row in bundle["libraries"]}
    if not path.is_file():
        return bundle
    from .art import _read_catalog, SONAME

    _, _, _, available = _read_catalog(path.parent, None)
    candidates = {}
    for guest, (host, sha, size) in available.items():
        name = Path(guest).name
        if not guest.endswith(".so") or not SONAME.fullmatch(name) or name in base_names:
            continue
        previous = candidates.get(name)
        if previous is not None and previous[3:] != (sha, size):
            raise ArtifactError("conflicting bundled libraries for SONAME: " + name)
        # Duplicate ART entries are byte-identical. Prefer the public system path
        # when another image happens to have the same SONAME.
        priority = 0 if guest.startswith("/system/lib64/") else 1
        if previous is None or priority < previous[0]:
            candidates[name] = (priority, guest, host, sha, size)
    rows = list(bundle["libraries"])
    for name in sorted(candidates):
        _, guest, host, sha, size = candidates[name]
        rows.append({"soname": name, "file": Path(host).relative_to(Path(root)).as_posix(),
                     "sha256": sha, "size": size, "auto_load": True, "guest_path": guest})
    return {**bundle, "libraries": rows, "_native_libraries": tuple(candidates)}


def platform_overrides(profile, libraries, single_thread):
    names = [name for dep, symbols in profile["overrides"].items()
             if dep in libraries and dep not in NATIVE_FIRST_LIBRARIES
             for name in symbols if name not in THREAD_OVERRIDES or single_thread]
    if "ALooper_prepare" in names:
        from ..android.events import EVENT_SYMBOLS
        names.extend(name for name in EVENT_SYMBOLS if name not in names)
    # Older pinned profiles list only create. All consumers must use the same handle ABI.
    if "pthread_create" in names:
        names.extend(name for name in THREAD_OVERRIDES if name not in names)
    return names


def platform_data_models(profile, keys, matched):
    """Bind SDK placeholders to verified image keys only when the provider is absent."""
    return {name: dict(spec, image=keys[spec["image"]])
            for name, spec in profile["environment"].get("data_symbol_models", {}).items()
            if spec["image"] in keys and spec.get("provider") not in matched}


def resolve_runtime(name, loaded, packages=None):
    """Return only missing DT_NEEDED libraries, in stable SDK manifest order."""
    pending = [dep for _, _, elf in loaded for dep in elf.needed]
    if name == "none":
        return select_libraries(None, {"libraries": []}, loaded, pending, packages)[0], None
    if name != DEFAULT_RUNTIME:
        raise ArtifactError("unsupported Android runtime: " + str(name))
    path = ANDROID_API33_MANIFEST
    bundle = load_manifest(path)
    bundle = _library_bundle(path.parent, bundle)
    platform = _platform(path.parent, bundle)
    platform["_tzbytes"] = _resource(path.parent, bundle.get("tzdata"), TZDATA)
    platform["_fonts"] = _system_fonts(path.parent, bundle)
    platform["tzdata"] = bundle["tzdata"]
    platform["dynamic"] = {key: bundle[key] for key in ("libraries", "platform", "build_properties")}
    extra, matched = select_libraries(path.parent, bundle, loaded, pending, packages)
    platform["libraries"] = matched
    platform["auto_dependencies"] = [key for key, _, _ in extra if key in matched]
    supplied = {elf.soname for _, _, elf in loaded + extra}
    if packages:
        supplied.update(packages.libraries)
    env = platform["environment"]
    if bundle.get("_native_libraries"):
        # Native framework constructors and their dynamic clients probe optional
        # vendor properties. They read as empty strings in the captured runtime too.
        env["missing_property"] = "empty"
    for row in bundle["libraries"]:
        dep = row["soname"]
        if not row.get("auto_load", True) and dep not in supplied and dep in platform["overrides"]:
            env.setdefault("model_libraries", {})[dep] = platform["overrides"][dep]
    # Platform data models use SONAMEs. Bind them only to a verified SDK image,
    # including an explicitly supplied copy under a different workspace key.
    keys = {elf.soname: key for key, _, elf in loaded + extra if matched.get(elf.soname) == elf.sha256}
    if "data_symbol_models" in env:
        env["data_symbol_models"] = platform_data_models(platform, keys, matched)
    platform["overrides"] = {dep: symbols for dep, symbols in platform["overrides"].items() if dep in matched}
    platform["runtime_library_patches"] = [
        row for row in platform["runtime_library_patches"] if row["soname"] in matched]
    return extra, platform


def select_libraries(root, bundle, loaded, pending, packages=None, *, strict_elf=False, platform=None):
    available = {row["soname"]: row for row in bundle["libraries"]}
    sources = {}
    for provider in (packages, platform):
        if provider is not None:
            sources.update(dict.fromkeys(provider.libraries, provider))
    bundled = {} if platform is not None else available
    provided = {elf.soname for _, _, elf in loaded}
    keys = {key for key, _, _ in loaded}
    selected = {}
    while pending:
        dep = pending.pop()
        if dep in provided:
            continue
        if dep not in sources and (dep not in bundled or not bundled[dep].get("auto_load", True)):
            continue
        if dep in keys:
            raise ArtifactError("explicit dependency filename conflicts with runtime SONAME: " + dep)
        if len(loaded) + len(selected) >= MAX_IMAGES:
            raise ArtifactError(f"workspace exceeds {MAX_IMAGES} ELF images")
        if dep in sources:
            source, elf = sources[dep].library(dep, strict_dynamic=strict_elf)
        else:
            source, elf = _verified_elf(root, bundled[dep], strict_dynamic=strict_elf)
        selected[dep] = (dep, source, elf)
        provided.add(dep)
        pending.extend(elf.needed)
    extra = [selected[dep] for dep in dict.fromkeys([*sources, *bundled]) if dep in selected]
    # A caller may already supply the exact bundled binary under another filename.
    # Never apply SDK patches or import overrides to a different build by name alone.
    identities = {(elf.soname, elf.sha256) for _, _, elf in loaded + extra}
    matched = {dep: row["sha256"] for dep, row in available.items() if (dep, row["sha256"]) in identities}
    return extra, matched


def save_runtime(root, profile):
    if profile is None:
        return {"name": "none"}
    path = Path(root) / "runtime.json"
    target = path.parent / TZDATA
    target.parent.mkdir(parents=True)
    with target.open("xb") as stream:
        stream.write(profile.pop("_tzbytes"))
    fonts = []
    for guest, data in profile.pop("_fonts", ()):
        relative = guest.lstrip("/")
        output = path.parent / relative
        output.parent.mkdir(parents=True, exist_ok=True)
        with output.open("xb") as stream:
            stream.write(data)
        fonts.append({"guest_path": guest, "file": relative, "sha256": digest(data), "size": len(data)})
    if fonts:
        profile["system_fonts"] = fonts
    write_json(path, profile)
    data = read_bytes(path)
    return {"name": DEFAULT_RUNTIME, "api_level": profile["api_level"], "abi": profile["abi"],
            "auto_dependencies": profile["auto_dependencies"], "file": path.name,
            "sha256": digest(data), "size": len(data)}


def load_runtime(root, record, images):
    if record == {"name": "none"}:
        return None
    if not isinstance(record, dict) or record.get("name") != DEFAULT_RUNTIME:
        raise ArtifactError("invalid workspace runtime")
    path = child_path(root, record.get("file"))
    size = integer(record.get("size"), "platform profile size", maximum=8 * 1024 * 1024)
    profile = parse_json(checked_bytes(path, record.get("sha256"), size=size), path.name)
    if (not isinstance(profile, dict) or not isinstance(profile.get("libraries"), dict)
            or profile.get("api_level") != record.get("api_level") or profile.get("abi") != record.get("abi")
            or not isinstance(profile.get("auto_dependencies"), list)
            or record.get("auto_dependencies") != profile["auto_dependencies"]):
        raise ArtifactError("invalid workspace Android platform profile")
    _validate_platform(profile, profile["libraries"])
    if "dynamic" in profile:
        from . import validate_manifest
        if not isinstance(profile["dynamic"], dict):
            raise ArtifactError("invalid SDK catalog")
        validate_manifest({**profile["dynamic"], "schema": 1, "api_level": 33, "abi": "arm64-v8a"})
    if "tzdata" in profile:
        profile["_tzbytes"] = _resource(root, profile["tzdata"], TZDATA)
    fonts = profile.get("system_fonts", [])
    if not isinstance(fonts, list) or len(fonts) > 32:
        raise ArtifactError("invalid workspace system font records")
    bound_fonts = []
    seen_fonts = set()
    for row in fonts:
        if not isinstance(row, dict):
            raise ArtifactError("invalid workspace system font record")
        guest, relative = row.get("guest_path"), row.get("file")
        if (not isinstance(guest, str) or not isinstance(relative, str)
                or not guest.startswith("/system/") or guest != "/" + relative
                or "\\" in relative or "\0" in relative or "\0" in guest
                or any(part in ("", ".", "..") for part in relative.split("/"))
                or guest in seen_fonts):
            raise ArtifactError("invalid workspace system font path")
        size = integer(row.get("size"), "workspace system font size", maximum=MAX_FONT_FILE_SIZE)
        if not 0 < size <= MAX_FONT_FILE_SIZE or type(row.get("size")) is not int:
            raise ArtifactError("invalid workspace system font size")
        bound_fonts.append((guest, checked_bytes(child_path(root, relative), row.get("sha256"), size=size)))
        seen_fonts.add(guest)
    profile["_fonts"] = bound_fonts
    actual = {(elf.soname, elf.sha256) for _, elf, _ in images}
    for soname, sha in profile["libraries"].items():
        if not isinstance(sha, str) or (soname, sha) not in actual:
            raise ArtifactError("workspace runtime library mismatch: " + soname)
    if any(not isinstance(name, str) or name not in profile["libraries"] for name in profile["auto_dependencies"]):
        raise ArtifactError("unbound runtime dependency")
    return profile


def environment_for(profile, environment, *, native_art=False):
    """Layer caller values over platform defaults without losing linker services."""
    if profile is None:
        return environment
    if not isinstance(environment, dict):
        raise ArtifactError("environment must be an object")
    defaults = dict(profile["environment"])
    if native_art:
        # ART owns the userspace ABI even when its libraries match the SDK hashes.
        defaults.pop("model_libraries", None)
        defaults.pop("data_symbol_models", None)
    env = {**defaults, **environment}
    for key in ("properties", "auxv", "clocks_ns"):
        if not isinstance(environment.get(key, {}), dict):
            raise ArtifactError(key + " must be an object")
        env[key] = {**defaults[key], **environment.get(key, {})}
    env["properties"] = {**profile["build_properties"], **env["properties"]}
    overrides = [] if native_art else platform_overrides(profile, profile["libraries"], env["single_thread"])
    for key, base in (("directories", defaults["directories"]), ("runtime_import_overrides", overrides)):
        values = environment.get(key, [])
        if not isinstance(values, list) or any(not isinstance(value, str) for value in values):
            raise ArtifactError(key + " must list strings")
        env[key] = list(dict.fromkeys([*base, *values]))
    return env


def mount_runtime(profile, android, images, *, packages=None, strict_elf=False, sdk_data_models=True, native_binder=False):
    if profile is None:
        return
    from ..android.resolver import AndroidResolver
    from ..android.properties import mount_properties
    android.vfs.resolver = AndroidResolver(android, native_binder=native_binder)
    if "dynamic" in profile:
        from ..android.linker import AndroidLinker
        android.linker = AndroidLinker(android, profile["dynamic"], packages,
                                       strict_elf=strict_elf, sdk_data_models=sdk_data_models)
    mount_properties(android)
    if "_tzbytes" in profile:
        for path in ("/" + TZDATA, "/system/usr/share/zoneinfo/tzdata"):
            android.vfs.add_system_file(path, profile["_tzbytes"])
    for path, data in profile.get("_fonts", ()):
        android.vfs.add_system_file(path, data)
    # Explicit VFS files (including workspace artifacts) always win.
    if "/system/build.prop" not in android.files:
        data = "".join(f"{key}={android.props[key]}\n" for key in profile["build_properties"])
        android.vfs.add_system_file("/system/build.prop", data.encode())
    for key, elf, _ in images:
        if profile["libraries"].get(elf.soname) == elf.sha256:
            path = "/system/lib64/" + elf.soname
            android.loader.images[key].guest_path = path
            if path not in android.files:
                android.vfs.add_system_file(path, elf.data)


def combined_patches(profile, adapter):
    """Keep existing adapter patches, deduplicate identical sites and reject conflicts."""
    platform = profile["runtime_library_patches"] if profile else []
    extra = (adapter or {}).get("runtime_library_patches") or []
    if not platform or not extra:
        return platform or extra
    result = list(platform)
    pinned = {(row["library_sha256"], row["soname"], integer(site["rva"])):
              (site["expected"].lower(), site["replacement"].lower())
              for row in platform for site in row["replacements"]}
    for row in extra:
        remaining = []
        for site in row["replacements"]:
            key = (row["library_sha256"], row["soname"], integer(site["rva"]))
            if key not in pinned:
                remaining.append(site)
            elif pinned[key] != (site["expected"].lower(), site["replacement"].lower()):
                raise ArtifactError(f"adapter conflicts with platform patch: {row['soname']}+{key[2]:#x}")
        if remaining:
            result.append(dict(row, replacements=remaining))
    return result
