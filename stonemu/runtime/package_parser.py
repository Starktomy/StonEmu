"""Call Android 13's original PackageParser for installed APK metadata."""
from dataclasses import dataclass, field

from ..errors import ArtifactError


PARSE_MUST_BE_APK = 1
GET_META_DATA = 128
MATCH_DISABLED_COMPONENTS = 512


@dataclass
class ParsedApplication:
    application: int
    activities: dict
    services: dict
    providers: dict
    summary: dict
    _jni: object
    _references: list = field(default_factory=list)

    def close(self):
        for reference in dict.fromkeys(self._references):
            self._jni.delete_global_ref(reference)
        self._references.clear()


def _nullable_text(j, value):
    return j.text(value) if value else None


def _objects(j, list_class, values):
    size = j.call(list_class, values, "size", "()I", kind="Int")
    return [j.call(list_class, values, "get", "(I)Ljava/lang/Object;", index) for index in range(size)]


def _component_objects(j, package_class, package, field_name, parser_class, info_signature):
    values = j.get(package_class, package, field_name, "Ljava/util/ArrayList;")
    parser_objects = _objects(j, j.cls("java/util/ArrayList"), values)
    result = {}
    component_class = j.cls("android/content/pm/ComponentInfo")
    for parser_object in parser_objects:
        info = j.get(parser_class, parser_object, "info", info_signature)
        name = j.text(j.get(component_class, info, "name", "Ljava/lang/String;"))
        if name in result:
            raise ArtifactError("PackageParser reported a duplicate component: " + name)
        result[name] = parser_object
    return result


def _retain(j, value, references):
    if not value:
        raise ArtifactError("PackageParser returned no component information")
    reference = j.global_ref(value)
    references.append(reference)
    return reference


def _patch_component(j, clazz, component, application, package, process, split=None):
    j.text_fields(clazz, component, {"packageName": package, "processName": process})
    j.set(clazz, component, "applicationInfo", "Landroid/content/pm/ApplicationInfo;", application)
    if split is not None:
        j.set(clazz, component, "splitName", "Ljava/lang/String;", j.string(split))


def parse_application_package(j, work, android, definitions, service_definitions, splits):
    """Parse every APK with Framework PackageParser and retain real Info objects."""
    apk = work.apk_metadata
    package_name = apk["package"]
    paths = [apk["source_dir"], *(path for path, _ in splits)]
    jni = j
    references = []
    try:
        with j.local_frame(256):
            parser_class = j.cls("android/content/pm/PackageParser")
            parser = j.new(parser_class)
            file_class = j.cls("java/io/File")
            package_class = j.cls("android/content/pm/PackageParser$Package")
            packages = []
            for path in paths:
                source = j.new(file_class, "(Ljava/lang/String;)V", j.string(path))
                package = j.call(parser_class, parser, "parsePackage",
                                 "(Ljava/io/File;I)Landroid/content/pm/PackageParser$Package;",
                                 source, PARSE_MUST_BE_APK)
                parsed_name = j.text(j.get(package_class, package, "packageName", "Ljava/lang/String;"))
                if parsed_name != package_name:
                    raise ArtifactError(f"PackageParser package mismatch in {path}: {parsed_name}")
                packages.append(package)

            activity_objects = {}
            service_objects = {}
            provider_objects = {}
            receiver_names = []
            for package in packages:
                for name, value in _component_objects(
                        j, package_class, package, "activities", j.cls("android/content/pm/PackageParser$Activity"),
                        "Landroid/content/pm/ActivityInfo;").items():
                    if name in activity_objects:
                        raise ArtifactError("PackageParser reported a duplicate Activity or alias: " + name)
                    activity_objects[name] = value
                for name, value in _component_objects(
                        j, package_class, package, "services", j.cls("android/content/pm/PackageParser$Service"),
                        "Landroid/content/pm/ServiceInfo;").items():
                    if name in service_objects:
                        raise ArtifactError("PackageParser reported a duplicate Service: " + name)
                    service_objects[name] = value
                for name, value in _component_objects(
                        j, package_class, package, "providers", j.cls("android/content/pm/PackageParser$Provider"),
                        "Landroid/content/pm/ProviderInfo;").items():
                    if name in provider_objects:
                        raise ArtifactError("PackageParser reported a duplicate Provider: " + name)
                    provider_objects[name] = value
                receiver_names.extend(name for name in _component_objects(
                    j, package_class, package, "receivers", j.cls("android/content/pm/PackageParser$Activity"),
                    "Landroid/content/pm/ActivityInfo;"))

            declared_activities = set(definitions)
            # Android 13 inserts this hidden details page while parsing. It is
            # Framework-generated state rather than a manifest component.
            if "android.app.AppDetailsActivity" not in declared_activities:
                activity_objects.pop("android.app.AppDetailsActivity", None)
            if set(activity_objects) != declared_activities:
                missing = sorted(declared_activities - set(activity_objects))
                extra = sorted(set(activity_objects) - declared_activities)
                raise ArtifactError(f"PackageParser Activity mismatch; missing={missing}, extra={extra}")

            state_class = j.cls("android/content/pm/pkg/FrameworkPackageUserState")
            state = j.static_object(state_class, "DEFAULT", "Landroid/content/pm/pkg/FrameworkPackageUserState;")
            application_class = j.cls("android/content/pm/ApplicationInfo")
            application = j.call(
                parser_class, parser_class, "generateApplicationInfo",
                "(Landroid/content/pm/PackageParser$Package;ILandroid/content/pm/pkg/FrameworkPackageUserState;I)"
                "Landroid/content/pm/ApplicationInfo;",
                packages[0], GET_META_DATA, state, 0, static=True)
            application = _retain(j, application, references)
            process = android.env["process_name"]
            j.text_fields(application_class, application, {
                "packageName": package_name, "processName": process,
                "sourceDir": apk["source_dir"], "publicSourceDir": apk["source_dir"],
                "nativeLibraryDir": apk["native_library_dir"], "primaryCpuAbi": "arm64-v8a",
                "dataDir": apk["data_dir"], "credentialProtectedDataDir": apk["data_dir"],
            })
            j.set(application_class, application, "uid", "I", android.uid)
            if splits:
                split_paths = j.strings([path for path, _ in splits])
                split_names = [manifest.get("split") for _, manifest in splits]
                for field_name in ("splitSourceDirs", "splitPublicSourceDirs"):
                    j.set(application_class, application, field_name, "[Ljava/lang/String;", split_paths)
                if all(split_names):
                    j.set(application_class, application, "splitNames", "[Ljava/lang/String;", j.strings(split_names))

            activity_infos = {}
            activity_class = j.cls("android/content/pm/ActivityInfo")
            for definition in definitions.values():
                parser_object = activity_objects[definition.name]
                for metadata in (False, True):
                    flags = MATCH_DISABLED_COMPONENTS | (GET_META_DATA if metadata else 0)
                    info = j.call(
                        parser_class, parser_class, "generateActivityInfo",
                        "(Landroid/content/pm/PackageParser$Activity;ILandroid/content/pm/pkg/"
                        "FrameworkPackageUserState;I)Landroid/content/pm/ActivityInfo;",
                        parser_object, flags, state, 0, static=True)
                    info = _retain(j, info, references)
                    _patch_component(j, activity_class, info, application, package_name,
                                     definition.process, definition.split)
                    activity_infos[definition.name, metadata] = info

            service_infos = {}
            service_class = j.cls("android/content/pm/ServiceInfo")
            if set(service_objects) != set(service_definitions):
                missing = sorted(set(service_definitions) - set(service_objects))
                extra = sorted(set(service_objects) - set(service_definitions))
                raise ArtifactError(f"PackageParser Service mismatch; missing={missing}, extra={extra}")
            for definition in service_definitions.values():
                parser_object = service_objects[definition.name]
                for metadata in (False, True):
                    flags = MATCH_DISABLED_COMPONENTS | (GET_META_DATA if metadata else 0)
                    info = j.call(
                        parser_class, parser_class, "generateServiceInfo",
                        "(Landroid/content/pm/PackageParser$Service;ILandroid/content/pm/pkg/"
                        "FrameworkPackageUserState;I)Landroid/content/pm/ServiceInfo;",
                        parser_object, flags, state, 0, static=True)
                    info = _retain(j, info, references)
                    _patch_component(j, service_class, info, application, package_name,
                                     definition.process, definition.split)
                    service_infos[definition.name, metadata] = info

            provider_infos = {}
            provider_class = j.cls("android/content/pm/ProviderInfo")
            for name, parser_object in provider_objects.items():
                for metadata in (False, True):
                    flags = MATCH_DISABLED_COMPONENTS | (GET_META_DATA if metadata else 0)
                    info = j.call(
                        parser_class, parser_class, "generateProviderInfo",
                        "(Landroid/content/pm/PackageParser$Provider;ILandroid/content/pm/pkg/"
                        "FrameworkPackageUserState;I)Landroid/content/pm/ProviderInfo;",
                        parser_object, flags, state, 0, static=True)
                    info = _retain(j, info, references)
                    j.text_fields(provider_class, info, {"packageName": package_name})
                    j.set(provider_class, info, "applicationInfo",
                          "Landroid/content/pm/ApplicationInfo;", application)
                    provider_infos[name, metadata] = info

            version_name = _nullable_text(
                j, j.get(package_class, packages[0], "mVersionName", "Ljava/lang/String;", nullable=True))
            version_code = j.get(package_class, packages[0], "mVersionCode", "I")
            version_major = j.get(package_class, packages[0], "mVersionCodeMajor", "I")
            version_code |= version_major << 32
            summary = {
                "engine": "android.content.pm.PackageParser",
                "packages": paths,
                "package": package_name,
                "version_code": version_code,
                "version_name": version_name,
                "activities": [item.name for item in definitions.values()],
                "services": sorted(service_objects),
                "providers": sorted(provider_objects),
                "receivers": receiver_names,
                "target_sdk": j.get(application_class, application, "targetSdkVersion", "I"),
            }
            return ParsedApplication(application, activity_infos, service_infos, provider_infos,
                                     summary, jni, references)
    except Exception:
        for reference in dict.fromkeys(references):
            j.delete_global_ref(reference)
        raise
