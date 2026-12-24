"""Resolve explicit platform and classloader namespaces for an ART session."""
from pathlib import PurePosixPath
import posixpath
import re

from ..errors import ArtifactError


_PROPERTY = re.compile(r"namespace\.([a-zA-Z0-9_]+)\.([a-zA-Z0-9_.]+)\s*(\+?=)\s*(.*)")
NAMESPACE_ISOLATED = 1
NAMESPACE_SHARED = 2
NAMESPACE_EXEMPT_LIST = 0x08000000
NAMESPACE_ANONYMOUS = 0x10000000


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
        self.app_namespaces = 0
        self.anonymous = None

    def search_paths(self, namespace):
        return self.rules.get(namespace, {}).get("search.paths", "").replace("${LIB}", "lib64")

    def create(self, name, ld_paths, search_paths, flags, permitted, parent):
        if (not name or name.startswith("@") or self.app_namespaces >= 64 or
                flags & ~(NAMESPACE_ISOLATED | NAMESPACE_SHARED | NAMESPACE_EXEMPT_LIST | NAMESPACE_ANONYMOUS)):
            raise ArtifactError("unsupported Android classloader namespace")
        base = self.names.get(parent) if parent else "default"
        if base not in self.rules:
            raise ArtifactError("unknown parent Android namespace")
        if flags & NAMESPACE_ANONYMOUS and self.anonymous is not None:
            raise ArtifactError("anonymous Android namespace is already assigned")

        def paths(value):
            paths = [path for path in value.split(":") if path]
            if len(paths) > 128 or any(not path.startswith("/") or path.startswith("//") or
                                       posixpath.normpath(path) != path for path in paths):
                raise ArtifactError("Android namespace paths must be normalized guest directories")
            return paths

        rules = dict(self.rules[base]) if flags & NAMESPACE_SHARED else {}
        search = paths(ld_paths) + paths(search_paths)
        permitted = paths(permitted)
        if flags & NAMESPACE_SHARED:
            search.extend(path for path in self.search_paths(base).split(":") if path)
            permitted.extend(path for path in rules.get("permitted.paths", "").split(":") if path)
        rules["search.paths"] = ":".join(dict.fromkeys(search))
        rules["permitted.paths"] = ":".join(dict.fromkeys(permitted))
        rules["isolated"] = "true" if flags & NAMESPACE_ISOLATED else "false"
        key = f"@{self.app_namespaces}.{name}"
        handle = 0xD400 + self.app_namespaces
        self.app_namespaces += 1
        self.rules[key] = rules
        self.names[handle] = key
        if flags & NAMESPACE_ANONYMOUS:
            self.anonymous = handle
        return handle

    def link(self, source, target, libraries):
        source = self.names.get(source)
        target = self.names.get(target) if target else "default"
        if source is None or target not in self.rules:
            raise ArtifactError("invalid Android namespace link")
        sonames = libraries.split(":")
        if len(sonames) > 256 or any(not re.fullmatch(r"[A-Za-z0-9.@+_-]+\.so", name) for name in sonames):
            raise ArtifactError("invalid Android namespace shared library list")
        rules = self.rules[source]
        peers = [peer for peer in rules.get("links", "").split(",") if peer]
        if target not in peers:
            peers.append(target)
            rules["links"] = ",".join(peers)
        key = f"link.{target}.shared_libs"
        previous = rules[key].split(":") if rules.get(key) else []
        rules[key] = ":".join(dict.fromkeys(previous + sonames))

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
