"""PackageManager's installed-package state and Android 13 Parcel replies."""
from dataclasses import dataclass, field
import io
import struct
import zipfile

from ..android.axml import parse_axml
from ..errors import ArtifactError
from ..kernel.binder_parcel import COMMAND_LIMIT, Parcel, ParcelWriter
from .components import (activity_info, class_name, requested_permissions, service_info,
                         services)
from .parcel import parceled_list_slice


GET_ACTIVITIES = 1
GET_SERVICES = 4
GET_PROVIDERS = 8
GET_SIGNATURES = 64
GET_META_DATA = 128
GET_PERMISSIONS = 4096
GET_SIGNING_CERTIFICATES = 0x08000000
SIGNATURE_FLAGS = GET_SIGNATURES | GET_SIGNING_CERTIFICATES
MATCH_DISABLED_COMPONENTS = 512
MATCH_DEFAULT_ONLY = 65536
DEFAULT_CATEGORY = "android.intent.category.DEFAULT"
@dataclass
class InstalledPackage:
    name: str
    uid: int
    target_sdk: int
    enabled: bool
    granted: frozenset
    apk_hashes: tuple
    application: dict
    package: dict
    activities: dict
    resolved: dict
    definitions: dict
    service_definitions: dict = field(default_factory=dict)
    services: dict = field(default_factory=dict)
    providers: dict = field(default_factory=dict)
    provider_authorities: dict = field(default_factory=dict)
    application_slices: dict = field(default_factory=dict)
    package_slices: dict = field(default_factory=dict)
    resolved_slices: dict = field(default_factory=dict)
    signed_packages: dict = field(default_factory=dict)
    signed_package_slices: dict = field(default_factory=dict)

    @property
    def user(self):
        return self.uid // 100000


def _int_array(j, values):
    array = j.checked("NewIntArray", len(values))
    if values:
        data = j.machine.alloc(struct.pack(f"<{len(values)}I", *values))
        j.checked("SetIntArrayRegion", array, 0, len(values), data, required=False)
        j.machine.free(data)
    return array


def _signature_array(j, certificates):
    clazz = j.cls("android/content/pm/Signature")
    array = j.checked("NewObjectArray", len(certificates), clazz, 0)
    for index, certificate in enumerate(certificates):
        with j.local_frame():
            data = j.machine.alloc(certificate)
            try:
                encoded = j.checked("NewByteArray", len(certificate))
                j.checked("SetByteArrayRegion", encoded, 0, len(certificate), data, required=False)
            finally:
                j.machine.free(data)
            signature = j.new(clazz, "([B)V", encoded)
            j.checked("SetObjectArrayElement", array, index, signature, required=False)
    return array


def _normal_permissions(android, manifests):
    platform = android.files.get("/system/framework/framework-res.apk")
    declarations = [row for manifest in manifests for row in manifest.get("declared_permissions", [])]
    if platform is not None:
        try:
            with zipfile.ZipFile(io.BytesIO(platform["content"])) as archive:
                entry = archive.getinfo("AndroidManifest.xml")
                if entry.file_size > 8 * 1024 * 1024:
                    raise ArtifactError("Android platform manifest exceeds size budget")
                declarations.extend(parse_axml(archive.read(entry))["declared_permissions"])
        except (zipfile.BadZipFile, KeyError) as error:
            raise ArtifactError("invalid Android platform permission manifest") from error
    return {row["name"] for row in declarations if isinstance(row.get("name"), str)
            and type(row.get("protectionLevel", 0)) is int and row.get("protectionLevel", 0) & 15 == 0}


def prepare_package(j, work, android, app_info, target_sdk, definitions, manifests, parsed=None):
    """Marshal real Framework objects outside the Binder driver's syscall callback."""
    apk = work.apk_metadata
    requested = requested_permissions(manifests)
    explicit = android.env.get("granted_permissions", [])
    if not isinstance(explicit, list) or any(not isinstance(value, str) for value in explicit):
        raise ArtifactError("granted_permissions must be a list of manifest permission names")
    if not set(explicit) <= set(requested):
        raise ArtifactError("granted_permissions contains an undeclared permission")
    granted = frozenset(set(requested) & _normal_permissions(android, manifests) | set(explicit))
    hashes = tuple(file["sha256"] for file in work.vfs_files if file["path"] in work.packages.archives)
    certificates = work.packages.signing_certificates()
    row = InstalledPackage(apk["package"], android.uid, target_sdk,
                           apk["application"].get("enabled", True), granted, hashes, {}, {}, {}, {}, definitions)
    row.service_definitions = services(apk, manifests)
    provider_definitions = {}
    for manifest in manifests:
        for provider in manifest.get("providers", []):
            attrs = provider.get("attributes", {})
            if attrs.get("enabled") is False:
                continue
            provider_name = class_name(apk["package"], attrs.get("name"))
            authorities = attrs.get("authorities")
            if isinstance(authorities, str) and authorities:
                provider_definitions[provider_name] = authorities.split(";")
    provider_names = [name for name in provider_definitions
                      if parsed is not None and (name, False) in parsed.providers]
    for provider_name in provider_names:
        for authority in provider_definitions[provider_name]:
            row.provider_authorities[authority] = provider_name
    with j.local_frame():
        application_class = j.cls("android/content/pm/ApplicationInfo")
        activity_class = j.cls("android/content/pm/ActivityInfo")
        service_class = j.cls("android/content/pm/ServiceInfo")
        provider_class = j.cls("android/content/pm/ProviderInfo")
        package_class = j.cls("android/content/pm/PackageInfo")
        resolve_class = j.cls("android/content/pm/ResolveInfo")
        signature_array = _signature_array(j, certificates)
        # GET_META_DATA changes both the application and component payloads.
        for metadata in (False, True):
            with j.local_frame(64):
                application = app_info
                if not metadata:
                    application = j.new(application_class, "(Landroid/content/pm/ApplicationInfo;)V", app_info)
                    j.set(application_class, application, "metaData", "Landroid/os/Bundle;", 0)
                row.application[metadata] = j.parcel_bytes(application_class, application)
                row.application_slices[metadata] = parceled_list_slice(j, (application,))
                component_array = j.checked("NewObjectArray", len(definitions), activity_class, 0)
                for index, definition in enumerate(definitions.values()):
                    with j.local_frame():
                        if parsed is None:
                            _, component = activity_info(j, apk, definition, application, target_sdk)
                            if not metadata:
                                j.set(activity_class, component, "metaData", "Landroid/os/Bundle;", 0)
                        else:
                            component = parsed.activities[definition.name, metadata]
                            j.set(activity_class, component, "applicationInfo",
                                  "Landroid/content/pm/ApplicationInfo;", application)
                        row.activities[definition.name, metadata] = j.parcel_bytes(activity_class, component)
                        j.checked("SetObjectArrayElement", component_array, index, component, required=False)
                        resolved = j.new(resolve_class)
                        j.set(resolve_class, resolved, "activityInfo", "Landroid/content/pm/ActivityInfo;", component)
                        priority = max((int(item["attributes"].get("priority", 0)) for item in definition.filters), default=0)
                        j.set(resolve_class, resolved, "priority", "I", priority)
                        j.set(resolve_class, resolved, "match", "I", 0x108000)
                        j.set(resolve_class, resolved, "isDefault", "Z", int(any(DEFAULT_CATEGORY in item["categories"]
                                                                              for item in definition.filters)))
                        row.resolved[definition.name, metadata] = j.parcel_bytes(resolve_class, resolved)
                        row.resolved_slices[definition.name, metadata] = parceled_list_slice(j, (resolved,))
                if parsed is not None:
                    # PackageParser objects belong to this process's ART VM. Marshal
                    # them here instead of retaining a JNI reference in the shared
                    # cross-process PackageManager database.
                    for definition in row.service_definitions.values():
                        component = parsed.services[definition.name, metadata]
                        j.set(service_class, component, "applicationInfo",
                              "Landroid/content/pm/ApplicationInfo;", application)
                        row.services[definition.name, metadata] = j.parcel_bytes(service_class, component)
                provider_array = j.checked("NewObjectArray", len(provider_names), provider_class, 0)
                for index, provider_name in enumerate(provider_names):
                    with j.local_frame():
                        component = parsed.providers[provider_name, metadata]
                        j.set(provider_class, component, "applicationInfo",
                              "Landroid/content/pm/ApplicationInfo;", application)
                        row.providers[provider_name, metadata] = j.parcel_bytes(provider_class, component)
                        j.checked("SetObjectArrayElement", provider_array, index, component, required=False)
                info = j.new(package_class)
                version_name = parsed.summary["version_name"] if parsed is not None else apk["version_name"]
                version_code = parsed.summary["version_code"] if parsed is not None else apk["version_code"]
                j.text_fields(package_class, info, {"packageName": row.name, "versionName": version_name})
                j.set(package_class, info, "versionCode", "I", (version_code or 0) & 0xFFFFFFFF)
                j.set(package_class, info, "applicationInfo", "Landroid/content/pm/ApplicationInfo;", application)
                splits = [manifest.get("split") for manifest in manifests[1:]]
                if splits and all(splits):
                    j.set(package_class, info, "splitNames", "[Ljava/lang/String;", j.strings(splits))
                permissions = j.strings(requested) if requested else 0
                permission_flags = _int_array(j, [2 if name in granted else 0 for name in requested]) if requested else 0
                for include_activities in (False, True):
                    j.set(package_class, info, "activities", "[Landroid/content/pm/ActivityInfo;",
                          component_array if include_activities else 0)
                    for include_permissions in (False, True):
                        j.set(package_class, info, "requestedPermissions", "[Ljava/lang/String;",
                              permissions if include_permissions else 0)
                        j.set(package_class, info, "requestedPermissionsFlags", "[I",
                              permission_flags if include_permissions else 0)
                        for include_providers in (False, True):
                            j.set(package_class, info, "providers", "[Landroid/content/pm/ProviderInfo;",
                                  provider_array if include_providers else 0)
                            key = metadata, include_activities, include_permissions, include_providers
                            row.package[key] = j.parcel_bytes(package_class, info)
                            row.package_slices[key] = parceled_list_slice(j, (info,))
                            j.set(package_class, info, "signatures", "[Landroid/content/pm/Signature;",
                                  signature_array)
                            row.signed_packages[key] = j.parcel_bytes(package_class, info)
                            row.signed_package_slices[key] = parceled_list_slice(j, (info,))
                            j.set(package_class, info, "signatures", "[Landroid/content/pm/Signature;", 0)
    return row


def materialize_services(j, apk, row, application):
    """Build ServiceInfo parcels after ContextImpl has been created.

    ServiceInfo is needed only when a package queries or starts a service. It
    is deliberately marshalled after the application context exists so the
    framework startup path does not pay for every declared service up front.
    """
    if not row.service_definitions:
        return
    service_class = j.cls("android/content/pm/ServiceInfo")
    with j.local_frame():
        for metadata in (False, True):
            for definition in row.service_definitions.values():
                key = definition.name, metadata
                if key in row.services:
                    continue
                with j.local_frame():
                    _, component = service_info(j, apk, definition, application)
                    if not metadata:
                        j.set(service_class, component, "metaData", "Landroid/os/Bundle;", 0)
                    row.services[key] = j.parcel_bytes(service_class, component)


def _component(reader):
    if reader.int() != 1:
        raise ValueError("missing ComponentName")
    return reader.string(), reader.string()


def _intent(reader):
    """Read the Android 13 Intent parcel used by explicit and action/category resolution."""
    if reader.int() != 1:
        raise ValueError("missing Intent")
    action = reader.string8()
    if reader.int():
        raise ValueError("URI intent resolution is unavailable")
    mime = reader.string8()
    reader.string8()  # identifier
    reader.int()  # flags
    package = reader.string8()
    component_package = reader.string()
    component = (component_package, reader.string()) if component_package is not None else None
    if reader.int():
        reader.take(16)  # Rect source bounds
    count = reader.int()
    if not 0 <= count <= 256:
        raise ValueError("invalid Intent category count")
    categories = {reader.string8() for _ in range(count)}
    if reader.int() or reader.int():
        raise ValueError("Intent selectors and ClipData resolution are unavailable")
    reader.int()  # content user hint
    length = reader.int()
    if length > 0:
        reader.take(length + 4)  # Bundle magic and aligned bytes
    if reader.int():
        raise ValueError("original Intent resolution is unavailable")
    return action, mime, package, component, categories


def _list_slice(clazz, values):
    # BaseParceledListSlice::writeToParcel's inline representation.
    values = list(values)
    writer = ParcelWriter(exception=False).int(len(values))
    if values:
        writer.string(clazz)
        for value in values:
            writer.int(1)
            writer.data.extend(value)
    if len(writer.data) > COMMAND_LIMIT - 8:
        return Parcel(status=-12)
    return ParcelWriter().typed(writer.data).finish()


class PackageService:
    METHODS = (
        "getApplicationInfo", "getPackageInfo", "getActivityInfo", "getServiceInfo", "getPackageUid", "getPackageGids",
        "getPackagesForUid", "getNameForUid", "getNamesForUids", "getTargetSdkVersion", "isPackageAvailable",
        "checkPermission", "checkUidPermission", "hasSystemFeature", "getInstalledPackages",
        "getInstalledApplications", "getAllPackages", "getInstallerPackageName", "isInstantApp",
        "isPackageSuspendedForUser", "getApplicationEnabledSetting", "getComponentEnabledSetting",
        "resolveIntent", "queryIntentActivities", "isProtectedBroadcast",
        "resolveContentProvider", "getProviderInfo",
    )

    def __init__(self, features, empty_slice):
        self.packages = {}
        self.features = features
        self.empty_slice = empty_slice

    def register(self, package):
        key = package.user, package.name
        old = self.packages.get(key)
        if old is not None and (old.uid != package.uid or old.apk_hashes != package.apk_hashes or old.granted != package.granted):
            raise ArtifactError("conflicting installed package identity: " + package.name)
        if old is not None:
            # A second process may register the same APK before its delayed
            # ServiceInfo materialization has run. Preserve any parcels that
            # were already built by an earlier process.
            package.services.update(old.services)
        self.packages[key] = package

    def by_uid(self, uid):
        return sorted((row for row in self.packages.values() if row.uid == uid), key=lambda row: row.name)

    @staticmethod
    def materialize_services(j, apk, row, application):
        materialize_services(j, apk, row, application)

    def permission(self, name, uid):
        return 0 if any(name in row.granted for row in self.by_uid(uid)) else -1

    def _resolve(self, reader):
        action, mime, package, component, categories = _intent(reader)
        resolved_type, flags, user = reader.string(), reader.long(), reader.int()
        metadata = bool(flags & GET_META_DATA)
        matches = []
        for (owner, name), row in self.packages.items():
            if owner != user or not row.enabled or (package and package != name):
                continue
            for definition in row.definitions.values():
                if not definition.enabled:
                    continue
                if component is not None:
                    if component == (name, definition.name):
                        matches.append((0, row.resolved[definition.name, metadata],
                                        row.resolved_slices[definition.name, metadata]))
                    continue
                if mime or resolved_type:
                    continue
                priorities = [item["attributes"].get("priority", 0) for item in definition.filters
                              if not item["data"] and action in item["actions"] and categories <= set(item["categories"])
                              and (not flags & MATCH_DEFAULT_ONLY or DEFAULT_CATEGORY in item["categories"])]
                if priorities:
                    matches.append((max(priorities), row.resolved[definition.name, metadata],
                                    row.resolved_slices[definition.name, metadata]))
        matches.sort(key=lambda result: result[0], reverse=True)
        return [(value, encoded) for _, value, encoded in matches]

    @staticmethod
    def _package_bytes(row, flags):
        key = (bool(flags & GET_META_DATA), bool(flags & GET_ACTIVITIES),
               bool(flags & GET_PERMISSIONS), bool(flags & GET_PROVIDERS))
        if flags & SIGNATURE_FLAGS and key in row.signed_packages:
            return row.signed_packages[key]
        return row.package[key]

    def dispatch(self, process, method, reader):
        response = ParcelWriter()
        caller_user = process.android.uid // 100000
        if method in ("getApplicationInfo", "getPackageInfo", "getPackageUid", "getPackageGids"):
            name, flags, user = reader.string(), reader.long(), reader.int()
            row = self.packages.get((user, name))
            if method == "getPackageUid":
                return response.int(row.uid if row else -1).finish()
            if method == "getPackageGids":
                return (response.ints([]) if row else response.int(-1)).finish()
            if method == "getApplicationInfo":
                return response.typed(row.application[bool(flags & GET_META_DATA)] if row else None).finish()
            return response.typed(self._package_bytes(row, flags) if row else None).finish()
        if method in ("getActivityInfo", "getServiceInfo", "getProviderInfo"):
            package, name = _component(reader)
            flags, user = reader.long(), reader.int()
            row = self.packages.get((user, package))
            if method == "getActivityInfo":
                definitions = row.definitions if row else {}
                components = row.activities if row else {}
            elif method == "getServiceInfo":
                definitions = row.service_definitions if row else {}
                components = row.services if row else {}
            else:
                definitions = None
                components = row.providers if row else {}
            key = (name, bool(flags & GET_META_DATA))
            if method == "getProviderInfo":
                visible = row is not None and (name, False) in components and (
                    row.enabled or flags & MATCH_DISABLED_COMPONENTS)
            else:
                definition = definitions.get(name)
                visible = definition is not None and ((row.enabled and definition.enabled)
                                                      or flags & MATCH_DISABLED_COMPONENTS)
            if not visible or key not in components:
                return response.typed(None).finish()
            return response.typed(components[key]).finish()
        if method == "resolveContentProvider":
            authority = reader.string()
            flags, user = reader.long(), reader.int()
            for (owner, _), row in self.packages.items():
                if owner != user or not row.enabled:
                    continue
                name = row.provider_authorities.get(authority)
                if name is None:
                    continue
                key = (name, bool(flags & GET_META_DATA))
                if key in row.providers:
                    return response.typed(row.providers[key]).finish()
            return response.typed(None).finish()
        if method in ("getPackagesForUid", "getNameForUid", "getNamesForUids"):
            if method == "getNamesForUids":
                count = reader.int()
                if not 0 <= count <= 4096:
                    raise ValueError("invalid UID list")
                names = []
                for _ in range(count):
                    rows = self.by_uid(reader.int())
                    names.append(rows[0].name if rows else None)
                return response.strings(names).finish()
            names = [row.name for row in self.by_uid(reader.int())]
            if method == "getNameForUid":
                return response.string(names[0] if names else None).finish()
            return (response.strings(names) if names else response.int(-1)).finish()
        if method == "checkPermission":
            permission, name, user = reader.string(), reader.string(), reader.int()
            row = self.packages.get((user, name))
            return response.int(0 if row and permission in row.granted else -1).finish()
        if method == "checkUidPermission":
            return response.int(self.permission(reader.string(), reader.int())).finish()
        if method == "hasSystemFeature":
            return response.int(self.features.get(reader.string(), -1) >= reader.int()).finish()
        if method in ("resolveIntent", "queryIntentActivities"):
            matches = self._resolve(reader)
            if method == "resolveIntent":
                return response.typed(matches[0][0] if matches else None).finish()
            if not matches:
                return response.typed(self.empty_slice).finish()
            if len(matches) == 1:
                return response.typed(matches[0][1]).finish()
            # Multiple matches need a new slice around already-marshalled elements.
            return _list_slice("android.content.pm.ResolveInfo", (value for value, _ in matches))
        if method in ("getInstalledPackages", "getInstalledApplications"):
            flags, user = reader.long(), reader.int()
            rows = [row for row in self.packages.values() if row.user == user]
            if method == "getInstalledPackages":
                if not rows:
                    return response.typed(self.empty_slice).finish()
                if len(rows) == 1:
                    row = rows[0]
                    key = (bool(flags & GET_META_DATA), bool(flags & GET_ACTIVITIES),
                           bool(flags & GET_PERMISSIONS), bool(flags & GET_PROVIDERS))
                    slices = (row.signed_package_slices
                              if flags & SIGNATURE_FLAGS and key in row.signed_package_slices
                              else row.package_slices)
                    return response.typed(slices[key]).finish()
                return _list_slice("android.content.pm.PackageInfo", (self._package_bytes(row, flags) for row in rows))
            if not rows:
                return response.typed(self.empty_slice).finish()
            if len(rows) == 1:
                return response.typed(rows[0].application_slices[bool(flags & GET_META_DATA)]).finish()
            return _list_slice("android.content.pm.ApplicationInfo",
                               (row.application[bool(flags & GET_META_DATA)] for row in rows))
        if method == "getAllPackages":
            return response.strings(sorted(row.name for row in self.packages.values() if row.user == caller_user)).finish()
        if method == "getComponentEnabledSetting":
            package, name = _component(reader)
            row = self.packages.get((reader.int(), package))
            return response.int(0 if row and (name in row.definitions or name in row.service_definitions) else 2).finish()
        if method == "isProtectedBroadcast":
            return response.int(0).finish()
        name = reader.string()
        if method == "getInstallerPackageName":
            return response.string(None).finish()
        if method == "getTargetSdkVersion":
            row = self.packages.get((caller_user, name))
            return response.int(row.target_sdk if row else -1).finish()
        row = self.packages.get((reader.int(), name))
        if method == "isPackageAvailable":
            return response.int(row is not None).finish()
        if method == "getApplicationEnabledSetting":
            return response.int(0 if row else 2).finish()
        if method in ("isInstantApp", "isPackageSuspendedForUser"):
            return response.int(0).finish()
        raise ValueError("unsupported package transaction")
