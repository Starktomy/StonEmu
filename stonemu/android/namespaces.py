"""Resolve explicit Android linker namespace requests from pinned linkerconfig."""
from pathlib import PurePosixPath
import re

from ..errors import ArtifactError


_PROPERTY = re.compile(r"namespace\.([a-zA-Z0-9_]+)\.([a-zA-Z0-9_.]+)\s*(\+?=)\s*(.*)")


class ExportedNamespaces:
    def __init__(self, config):
        self.rules = {}
        if len(config) > 2 * 1024 * 1024:
            raise ArtifactError("linker configuration exceeds size limit")
        system_section = False
        for line in config.decode("utf-8").splitlines():
            line = line.partition("#")[0].strip()
            if line.startswith("["):
                system_section = line == "[system]"
            if not system_section or not (match := _PROPERTY.fullmatch(line)):
                continue
            name, key, operator, value = match.groups()
            rules = self.rules.setdefault(name, {})
            if operator == "+=" and rules.get(key):
                value = rules[key] + ("," if key == "links" else ":") + value
            rules[key] = value
        if len(self.rules) > 256:
            raise ArtifactError("too many Android linker namespaces")
        self.handles = {name: 0xD300 + index for index, name in enumerate(sorted(self.rules))
                        if self.rules[name].get("visible") == "true"}
        self.names = {handle: name for name, handle in self.handles.items()}

    def search_paths(self, namespace):
        return self.rules.get(namespace, {}).get("search.paths", "").replace("${LIB}", "lib64")

    def allows(self, namespace, path, soname, aliases):
        rules = self.rules[namespace]
        absolute = path.startswith("/")
        candidates = [alias for alias in aliases
                      if PurePosixPath(alias).name == soname and (not absolute or alias == path)]
        if not candidates:
            return False
        if self._matches(rules, candidates, absolute):
            return True
        for peer in rules.get("links", "").split(","):
            peer = peer.strip()
            if peer not in self.rules:
                continue
            properties = "link." + peer + "."
            allowed = rules.get(properties + "shared_libs", "").split(":")
            if (rules.get(properties + "allow_all_shared_libs") == "true" or soname in allowed):
                if self._matches(self.rules[peer], candidates, absolute):
                    return True
        return False

    @staticmethod
    def _matches(rules, paths, absolute):
        search = rules.get("search.paths", "").replace("${LIB}", "lib64").split(":")
        if "/system/lib64" in search:
            # Android 13 exposes the bionic libraries under /system/lib64 too.
            search.append("/apex/com.android.runtime/lib64/bionic")
        if any(str(PurePosixPath(path).parent) in search for path in paths):
            return True
        if not absolute:
            return False
        if rules.get("isolated") != "true":
            return True
        permitted = rules.get("permitted.paths", "").replace("${LIB}", "lib64").split(":")
        return any(path.startswith(root.rstrip("/") + "/") for path in paths for root in permitted if root)
