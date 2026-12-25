"""Bounded Android binary XML parser for manifest metadata extraction.

Only the subset needed by offline workspace modelling is decoded: string pool,
resource map, start/end elements and primitive attribute values. No XML
expansion, DTDs or external references exist in AXML.
"""
from __future__ import annotations

import struct

from ..errors import ArtifactError

RES_STRING_POOL_TYPE = 0x0001
RES_XML_TYPE = 0x0003
RES_XML_START_ELEMENT_TYPE = 0x0102
RES_XML_END_ELEMENT_TYPE = 0x0103
RES_XML_CDATA_TYPE = 0x0104
RES_XML_FIRST_CHUNK_TYPE = 0x0100
RES_XML_RESOURCE_MAP_TYPE = 0x0180
UTF8_FLAG = 0x100


def _u16(data, offset):
    if offset < 0 or offset + 2 > len(data):
        raise ArtifactError("truncated AXML header")
    return struct.unpack_from("<H", data, offset)[0]


def _u32(data, offset):
    if offset < 0 or offset + 4 > len(data):
        raise ArtifactError("truncated AXML header")
    return struct.unpack_from("<I", data, offset)[0]


def _decode_length8(data, offset):
    if offset >= len(data):
        raise ArtifactError("truncated AXML UTF-8 length")
    value = data[offset]
    offset += 1
    if value & 0x80:
        if offset >= len(data):
            raise ArtifactError("truncated AXML UTF-8 length")
        value = ((value & 0x7F) << 8) | data[offset]
        offset += 1
    return value, offset


def _string_pool(data, start, size):
    header_size = _u16(data, start + 2)
    if size < header_size or header_size < 28:
        raise ArtifactError("invalid AXML string pool header")
    count = _u32(data, start + 8)
    style_count = _u32(data, start + 12)
    flags = _u32(data, start + 16)
    strings_start = _u32(data, start + 20)
    if count > 100000 or style_count > 100000:
        raise ArtifactError("excessive AXML string pool")
    offsets_start = start + header_size
    table_end = start + size
    if offsets_start + (count + style_count) * 4 > table_end:
        raise ArtifactError("truncated AXML string offsets")
    data_start = start + strings_start
    if data_start < offsets_start + (count + style_count) * 4 or data_start > table_end:
        raise ArtifactError("invalid AXML string data offset")
    utf8 = bool(flags & UTF8_FLAG)
    strings = []
    remaining = size
    for index in range(count):
        offset = _u32(data, offsets_start + index * 4)
        position = data_start + offset
        if position >= table_end:
            raise ArtifactError("AXML string offset outside pool")
        if utf8:
            _, position = _decode_length8(data, position)
            byte_length, position = _decode_length8(data, position)
            remaining -= byte_length
            if remaining < 0 or position + byte_length >= table_end or data[position + byte_length]:
                raise ArtifactError("truncated AXML UTF-8 string")
            raw = bytes(data[position:position + byte_length])
            try:
                text = raw.decode("utf-8")
            except UnicodeDecodeError as error:
                raise ArtifactError("invalid AXML UTF-8 string") from error
        else:
            length = _u16(data, position)
            position += 2
            if length & 0x8000:
                if position + 2 > table_end:
                    raise ArtifactError("truncated AXML UTF-16 length")
                length = ((length & 0x7FFF) << 16) | _u16(data, position)
                position += 2
            remaining -= length * 2
            if remaining < 0 or position + length * 2 + 2 > table_end or _u16(data, position + length * 2):
                raise ArtifactError("truncated AXML UTF-16 string")
            raw = bytes(data[position:position + length * 2])
            try:
                text = raw.decode("utf-16-le")
            except UnicodeDecodeError as error:
                raise ArtifactError("invalid AXML UTF-16 string") from error
        strings.append(text)
    return strings


def _typed_value(data_type, value, strings):
    if data_type == 0x03:  # TYPE_STRING
        if value >= len(strings):
            raise ArtifactError("invalid AXML string index")
        return strings[value]
    if data_type == 0x10:  # TYPE_INT_DEC
        return value - (1 << 32) if value & 0x80000000 else value
    if data_type == 0x11:  # TYPE_INT_HEX
        return value
    if data_type == 0x12:  # TYPE_BOOLEAN
        return value != 0
    if data_type == 0x04:  # TYPE_FLOAT
        return struct.unpack("<f", struct.pack("<I", value))[0]
    if data_type in (0x01, 0x02):  # reference / attribute
        return "@0x%08x" % value
    return None


def parse_axml(raw, *, limit=8 * 1024 * 1024):
    if not isinstance(raw, (bytes, bytearray)) or len(raw) > limit:
        raise ArtifactError("AXML document exceeds size budget")
    data = bytes(raw)
    if len(data) < 8:
        raise ArtifactError("truncated AXML document")
    root_type = _u16(data, 0)
    root_header = _u16(data, 2)
    root_size = _u32(data, 4)
    if root_type != RES_XML_TYPE or root_header < 8 or root_size != len(data) or root_size < root_header:
        raise ArtifactError("invalid AXML document header")
    strings = None
    position = root_header
    end = root_size
    depth = 0
    elements = []
    metadata = {}
    providers = []
    activities = []
    services = []
    permissions = []
    declared_permissions = []
    stack = []
    chunk_count = 0
    while position + 8 <= end:
        chunk_count += 1
        if chunk_count > 100000:
            raise ArtifactError("excessive AXML chunks")
        chunk_type = _u16(data, position)
        header_size = _u16(data, position + 2)
        chunk_size = _u32(data, position + 4)
        if header_size < 8 or chunk_size < header_size or position + chunk_size > end:
            raise ArtifactError("invalid AXML chunk bounds")
        if chunk_type == RES_STRING_POOL_TYPE:
            if strings is not None:
                raise ArtifactError("duplicate AXML string pool")
            strings = _string_pool(data, position, chunk_size)
        elif chunk_type == RES_XML_RESOURCE_MAP_TYPE:
            if strings is None or (chunk_size - header_size) % 4 or (chunk_size - header_size) // 4 > len(strings):
                raise ArtifactError("invalid AXML resource map")
        elif chunk_type == RES_XML_START_ELEMENT_TYPE:
            if not strings:
                raise ArtifactError("AXML element before string pool")
            if header_size < 16 or chunk_size < header_size + 20:
                raise ArtifactError("invalid AXML start element")
            extension = position + header_size
            name_index = _u32(data, extension + 4)
            attr_start = _u16(data, extension + 8)
            attr_size = _u16(data, extension + 10)
            attr_count = _u16(data, extension + 12)
            if name_index >= len(strings) or attr_start < 20 or attr_size < 20 or attr_count > 10000:
                raise ArtifactError("invalid AXML element attributes")
            attributes = {}
            attr_base = extension + attr_start
            for index in range(attr_count):
                item = attr_base + index * attr_size
                if item < extension or item + 20 > position + chunk_size:
                    raise ArtifactError("AXML attribute outside element")
                attr_name_index = _u32(data, item + 4)
                raw_value = _u32(data, item + 8)
                data_type = data[item + 15]
                typed_data = _u32(data, item + 16)
                if attr_name_index >= len(strings) or _u16(data, item + 12) != 8:
                    raise ArtifactError("invalid AXML attribute")
                attr_name = strings[attr_name_index]
                if raw_value != 0xFFFFFFFF and raw_value >= len(strings):
                    raise ArtifactError("invalid AXML raw string index")
                value = _typed_value(data_type, typed_data, strings)
                if value is None and raw_value != 0xFFFFFFFF:
                    value = strings[raw_value]
                attributes[attr_name] = value
            name = strings[name_index]
            if not depth and (name != "manifest" or elements):
                raise ArtifactError("invalid AXML manifest root")
            depth += 1
            if depth > 64:
                raise ArtifactError("AXML element nesting limit")
            stack.append(name)
            if stack == ["manifest", "application", "provider"]:
                providers.append({"attributes": {key: value for key, value in attributes.items()
                                                  if isinstance(value, (str, int, bool))}, "metadata": {}})
            if stack == ["manifest", "application", "service"]:
                services.append({"attributes": {key: value for key, value in attributes.items()
                                                if isinstance(value, (str, int, bool))}, "metadata": {},
                                 "intent_filters": []})
            if depth == 2 and name in ("uses-permission", "uses-permission-sdk-23", "uses-permission-sdk-m"):
                permissions.append({"kind": name, "attributes": dict(attributes)})
            if depth == 2 and name == "permission":
                declared_permissions.append(dict(attributes))
            if depth >= 3 and stack[:2] == ["manifest", "application"] and stack[2] in ("activity", "activity-alias", "service"):
                components = services if stack[2] == "service" else activities
                if depth == 3:
                    if stack[2] != "service":
                        components.append({"kind": name, "attributes": {key: value for key, value in attributes.items()
                                           if isinstance(value, (str, int, bool))}, "metadata": {}, "intent_filters": []})
                elif depth == 4 and name == "intent-filter":
                    components[-1]["intent_filters"].append({"attributes": dict(attributes), "actions": [],
                                                              "categories": [], "data": []})
                elif depth == 5 and stack[3] == "intent-filter":
                    intent_filter = components[-1]["intent_filters"][-1]
                    if name in ("action", "category") and isinstance(attributes.get("name"), str):
                        intent_filter["actions" if name == "action" else "categories"].append(attributes["name"])
                    elif name == "data":
                        intent_filter["data"].append(dict(attributes))
            if stack in (["manifest", "application", "meta-data"],
                         ["manifest", "application", "provider", "meta-data"],
                         ["manifest", "application", "service", "meta-data"],
                         ["manifest", "application", "activity", "meta-data"],
                         ["manifest", "application", "activity-alias", "meta-data"]):
                key = attributes.get("name")
                if isinstance(key, str) and key:
                    value = attributes.get("value")
                    if value is None and "resource" in attributes:
                        value = attributes.get("resource")
                    if isinstance(value, (str, int, bool)):
                        groups = {"provider": providers, "service": services, "activity": activities, "activity-alias": activities}
                        target = metadata if depth == 3 else groups[stack[2]][-1]["metadata"]
                        target[key] = value
            if depth <= 2 and name in ("manifest", "application", "uses-sdk"):
                elements.append({"name": name, "attrs": attributes, "depth": depth})
        elif chunk_type == RES_XML_END_ELEMENT_TYPE:
            if depth <= 0:
                raise ArtifactError("unbalanced AXML end element")
            if header_size < 16 or chunk_size < header_size + 8:
                raise ArtifactError("truncated AXML end element")
            index = _u32(data, position + header_size + 4)
            if index >= len(strings) or stack.pop() != strings[index]:
                raise ArtifactError("mismatched AXML end element")
            depth -= 1
        elif chunk_type == RES_XML_CDATA_TYPE:
            pass
        elif chunk_type >= RES_XML_FIRST_CHUNK_TYPE and chunk_type <= RES_XML_CDATA_TYPE:
            pass
        else:
            raise ArtifactError("unsupported AXML chunk type: 0x%04x" % chunk_type)
        position += chunk_size
    if depth or position != end or not elements:
        raise ArtifactError("unterminated AXML element")
    result = {
        "package": None, "version_code": None, "version_name": None,
        "min_sdk": None, "target_sdk": None, "application": {}, "metadata": metadata,
        "providers": providers, "activities": activities, "services": services, "permissions": permissions,
        "declared_permissions": declared_permissions, "split": None,
    }
    for element in elements:
        attrs = element["attrs"]
        if element["name"] == "manifest" and element["depth"] == 1:
            if isinstance(attrs.get("package"), str):
                result["package"] = attrs["package"]
            if isinstance(attrs.get("split"), str):
                result["split"] = attrs["split"]
            if isinstance(attrs.get("versionCode"), int) and not isinstance(attrs.get("versionCode"), bool):
                result["version_code"] = attrs["versionCode"]
            if isinstance(attrs.get("versionName"), str):
                result["version_name"] = attrs["versionName"]
        elif element["name"] == "uses-sdk" and element["depth"] == 2:
            for key, target in (("minSdkVersion", "min_sdk"), ("targetSdkVersion", "target_sdk")):
                value = attrs.get(key)
                if isinstance(value, int) and not isinstance(value, bool):
                    result[target] = value
        elif element["name"] == "application" and element["depth"] == 2:
            result["application"] = {k: v for k, v in attrs.items()
                                     if isinstance(v, (str, int, bool))}
    return result
