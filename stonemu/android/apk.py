"""Bounded, in-memory base and split APK lookup. No archive member is extracted to disk."""
from __future__ import annotations

import io
from pathlib import Path
import re
import zipfile
import zlib

from ..core.elf import Elf
from ..errors import ArtifactError
from ..io import read_bytes

LIB = "lib/arm64-v8a/"
MAX_ARCHIVES = 32
BUDGET = 512 * 1024 * 1024
ZIP_ERRORS = (ValueError, OSError, EOFError, zipfile.BadZipFile, RuntimeError, zlib.error)


def safe_name(name):
    return (isinstance(name, str) and 0 < len(name) <= 4096 and not name.startswith("/")
            and "\\" not in name and "\0" not in name and ":" not in name
            and all(part not in ("", ".", "..") for part in name.split("/")))


class ApkSet:
    def __init__(self, archives):
        if not 1 <= len(archives) <= MAX_ARCHIVES or sum(map(len, archives.values())) > BUDGET:
            raise ArtifactError("APK input budget exceeded")
        self.archives = archives
        self.libraries = {}
        self.assets = {}
        self._index = {}
        for path, data in archives.items():
            seen = set()
            try:
                # Retain one central directory per immutable, memory-backed archive.
                # Each ZipExtFile reader has an independent offset and checks the CRC.
                z = self._index[path] = zipfile.ZipFile(io.BytesIO(data))
                if len(z.infolist()) > 100_000:
                    raise ArtifactError("excessive APK entries")
                for info in z.infolist():
                    name = info.orig_filename
                    if info.is_dir():
                        continue
                    if not safe_name(name) or name in seen or name != info.filename:
                        raise ArtifactError("unsafe or duplicate APK entry")
                    seen.add(name)
                    if name.startswith(LIB) and name.endswith(".so") and "/" not in name[len(LIB):]:
                        leaf = name[len(LIB):]
                        if leaf in self.libraries:
                            raise ArtifactError("ambiguous APK library: " + leaf)
                        self.libraries[leaf] = path
                    elif name.startswith("assets/"):
                        self.assets[name[7:]] = path
            except ZIP_ERRORS as error:
                raise ArtifactError("invalid APK: " + path) from error

    @classmethod
    def open(cls, apk, splits, package):
        base_data = None
        if package is None:
            base_data = read_bytes(apk, limit=BUDGET)
            package = cls({"/data/app/stonemu/base.apk": base_data}).manifest().get("package")
            if not package:
                raise ArtifactError("base APK manifest has no package name")
        if not isinstance(package, str) or not re.fullmatch(r"[A-Za-z0-9_]+(?:\.[A-Za-z0-9_]+)*", package):
            raise ArtifactError("invalid package name for APK guest path")
        if len(splits) >= MAX_ARCHIVES:
            raise ArtifactError("too many split APKs")
        files = {}
        remaining = BUDGET
        for i, source in enumerate((apk, *splits)):
            name = Path(source).name if i else "base.apk"
            guest = f"/data/app/{package}/{name}"
            if not safe_name(name) or guest in files:
                raise ArtifactError("invalid or duplicate split APK name")
            files[guest] = base_data if i == 0 and base_data is not None else read_bytes(source, limit=remaining)
            remaining -= len(files[guest])
        return cls(files)

    def _read(self, path, name, limit):
        z = self._index[path]
        info = z.getinfo(name)
        if info.file_size > limit or info.compress_type not in (0, 8) or info.flag_bits & 1:
            raise ArtifactError("unsupported or oversized APK member: " + name)
        try:
            with z.open(info) as stream:
                data = stream.read(limit + 1)
        except ZIP_ERRORS as error:
            raise ArtifactError("invalid APK member: " + name) from error
        if len(data) != info.file_size:
            raise ArtifactError("short APK member: " + name)
        return data

    def library(self, name, *, strict_dynamic=False):
        if name not in self.libraries:
            raise ArtifactError("arm64-v8a APK library missing: " + str(name))
        path = self.libraries[name]
        elf = Elf(self._read(path, LIB + name, 128 * 1024 * 1024), name, strict_dynamic=strict_dynamic)
        if elf.soname != name:
            raise ArtifactError("APK library SONAME mismatch: " + name)
        return Path(path + "!/" + LIB + name), elf

    def asset(self, name):
        if not safe_name(name) or name not in self.assets:
            return None
        return self._read(self.assets[name], "assets/" + name, 16 * 1024 * 1024)

    def manifest(self, path=None, *, limit=8 * 1024 * 1024):
        """Parse one archive's AndroidManifest.xml, defaulting to the base APK."""
        if not self.archives:
            return {}
        if path is None:
            path = next(iter(self.archives))
        z = self._index[path]
        try:
            z.getinfo("AndroidManifest.xml")
        except KeyError:
            return {}
        from .axml import parse_axml
        return parse_axml(self._read(path, "AndroidManifest.xml", limit), limit=limit)

    def dex_paths(self):
        """Return the ordered APK paths with classes.dex, including code splits."""
        return [path for path, archive in self._index.items() if "classes.dex" in archive.namelist()]
