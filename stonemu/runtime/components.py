"""Resolve Android application components from the pinned APK manifests."""
from dataclasses import dataclass

from ..errors import ArtifactError


MAIN = "android.intent.action.MAIN"
LAUNCHER = "android.intent.category.LAUNCHER"


def class_name(package, name):
    if not isinstance(name, str) or not name:
        raise ArtifactError("Android application component requires a class name")
    if name.startswith("."):
        return package + name
    return name if "." in name else package + "." + name


def process_name(metadata, declared=None):
    package = metadata["package"]
    if declared is None:
        declared = metadata["application"].get("process")
    if declared is None:
        return package
    if not isinstance(declared, str) or not declared:
        raise ArtifactError("invalid Android application process name")
    return package + declared if declared.startswith(":") else declared


def resource_id(value):
    if type(value) is int and 0 <= value < 1 << 32:
        return value
    if isinstance(value, str) and value.startswith("@0x"):
        try:
            return int(value[1:], 16)
        except ValueError:
            pass
    return 0


def label_fields(j, clazz, value, attributes):
    label = attributes.get("label")
    if isinstance(label, str) and not label.startswith("@0x"):
        j.set(clazz, value, "nonLocalizedLabel", "Ljava/lang/CharSequence;", j.string(label))
    elif label is not None:
        j.set(clazz, value, "labelRes", "I", resource_id(label))
    for name in ("icon", "logo", "banner"):
        if name in attributes:
            j.set(clazz, value, name, "I", resource_id(attributes[name]))


@dataclass(frozen=True)
class ActivityDefinition:
    name: str
    target: str | None
    split: str | None
    process: str
    attributes: dict
    metadata: dict
    filters: tuple

    @property
    def enabled(self):
        return self.attributes.get("enabled", True) is not False

    @property
    def launcher_priority(self):
        priorities = [row["attributes"].get("priority", 0) for row in self.filters
                      if MAIN in row["actions"] and LAUNCHER in row["categories"] and not row["data"]]
        return max((value for value in priorities if type(value) is int), default=None)


@dataclass(frozen=True)
class ServiceDefinition:
    name: str
    split: str | None
    process: str
    attributes: dict
    metadata: dict
    filters: tuple

    @property
    def enabled(self):
        return self.attributes.get("enabled", True) is not False


def services(apk, manifests):
    definitions = {}
    for manifest in manifests:
        for row in manifest.get("services", []):
            attrs = row["attributes"]
            name = class_name(apk["package"], attrs.get("name"))
            if name in definitions:
                raise ArtifactError("duplicate Android service: " + name)
            definitions[name] = ServiceDefinition(name, manifest.get("split"), process_name(apk, attrs.get("process")),
                                                  attrs, row["metadata"], tuple(row["intent_filters"]))
    return definitions


def activities(apk, manifests):
    package = apk["package"]
    rows = [(manifest.get("split"), row) for manifest in manifests for row in manifest.get("activities", [])]
    definitions = {}
    for split, row in rows:
        if row["kind"] != "activity":
            continue
        attrs = row["attributes"]
        name = class_name(package, attrs.get("name"))
        if name in definitions:
            raise ArtifactError("duplicate Android activity: " + name)
        definitions[name] = ActivityDefinition(name, None, split, process_name(apk, attrs.get("process")),
                                               attrs, row["metadata"], tuple(row["intent_filters"]))
    for split, row in rows:
        if row["kind"] != "activity-alias":
            continue
        name = class_name(package, row["attributes"].get("name"))
        target_name = class_name(package, row["attributes"].get("targetActivity"))
        target = definitions.get(target_name)
        if name in definitions or target is None or target.target is not None:
            raise ArtifactError("invalid Android activity alias: " + name)
        attrs = {**target.attributes, **row["attributes"]}
        for key in ("enabled", "exported"):
            if key not in row["attributes"]:
                attrs.pop(key, None)
        definitions[name] = ActivityDefinition(name, target_name, target.split, target.process, attrs,
                                               row["metadata"], tuple(row["intent_filters"]))
    return definitions


def select_activity(apk, definitions, requested=None, *, required=False):
    if apk["application"].get("enabled") is not False:
        if requested in (None, "launcher"):
            choices = [row for row in definitions.values() if row.enabled and row.launcher_priority is not None]
            if choices:
                return max(choices, key=lambda row: row.launcher_priority)
        else:
            name = requested
            if "/" in name:
                package, name = name.split("/", 1)
                if package != apk["package"]:
                    raise ArtifactError("activity belongs to a different APK: " + requested)
            activity = definitions.get(class_name(apk["package"], name))
            if activity is not None and activity.enabled:
                return activity
    if required:
        raise ArtifactError("enabled Android activity not found: " + (requested or "launcher"))
    return None


def requested_permissions(manifests):
    names = []
    for manifest in manifests:
        for row in manifest.get("permissions", []):
            attrs = row["attributes"]
            name = attrs.get("name")
            maximum = attrs.get("maxSdkVersion", 33)
            if isinstance(name, str) and type(maximum) is int and maximum >= 33 and name not in names:
                names.append(name)
    return names


def activity_info(j, apk, definition, application_info, target_sdk):
    app_attrs, attrs = apk["application"], definition.attributes
    clazz = j.cls("android/content/pm/ActivityInfo")
    info = j.new(clazz)
    j.text_fields(clazz, info, {"name": definition.name, "packageName": apk["package"],
                              "processName": definition.process, "targetActivity": definition.target,
                              "splitName": definition.split, "permission": attrs.get("permission", app_attrs.get("permission")),
                              "taskAffinity": attrs.get("taskAffinity", app_attrs.get("taskAffinity", apk["package"]))})
    j.set(clazz, info, "applicationInfo", "Landroid/content/pm/ApplicationInfo;", application_info)
    j.set(clazz, info, "enabled", "Z", int(definition.enabled and app_attrs.get("enabled") is not False))
    j.set(clazz, info, "exported", "Z", int(attrs.get("exported", bool(definition.filters))))
    j.set(clazz, info, "theme", "I", resource_id(attrs.get("theme", 0)))
    label_fields(j, clazz, info, attrs)
    for attribute, field in (("launchMode", "launchMode"), ("screenOrientation", "screenOrientation"),
                             ("configChanges", "configChanges"), ("windowSoftInputMode", "softInputMode"),
                             ("uiOptions", "uiOptions"), ("documentLaunchMode", "documentLaunchMode"),
                             ("persistableMode", "persistableMode"), ("maxRecents", "maxRecents")):
        if type(attrs.get(attribute)) is int:
            j.set(clazz, info, field, "I", attrs[attribute])
    flags = 0
    for key, bit, default in (("noHistory", 0x80, False), ("hardwareAccelerated", 0x200, target_sdk >= 14),
                              ("excludeFromRecents", 0x20, False), ("immersive", 0x800, False),
                              ("supportsPictureInPicture", 0x400000, False), ("showWhenLocked", 0x800000, False),
                              ("turnScreenOn", 0x1000000, False)):
        if attrs.get(key, app_attrs.get(key, default)):
            flags |= bit
    j.set(clazz, info, "flags", "I", flags)
    j.metadata(clazz, info, definition.metadata)
    return clazz, info


def service_info(j, apk, definition, application_info):
    attrs = definition.attributes
    clazz = j.cls("android/content/pm/ServiceInfo")
    info = j.new(clazz)
    j.text_fields(clazz, info, {"name": definition.name, "packageName": apk["package"],
                              "processName": definition.process, "splitName": definition.split,
                              "permission": attrs.get("permission", apk["application"].get("permission"))})
    j.set(clazz, info, "applicationInfo", "Landroid/content/pm/ApplicationInfo;", application_info)
    for name, value in (("enabled", definition.enabled and apk["application"].get("enabled", True)),
                        ("exported", attrs.get("exported", bool(definition.filters))),
                        ("directBootAware", attrs.get("directBootAware", False))):
        j.set(clazz, info, name, "Z", int(value))
    if type(attrs.get("foregroundServiceType")) is int:
        j.set(clazz, info, "mForegroundServiceType", "I", attrs["foregroundServiceType"])
    j.metadata(clazz, info, definition.metadata)
    return clazz, info
