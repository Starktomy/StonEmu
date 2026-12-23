"""Read-only Android 13 property area for a single synthetic SELinux context."""
import struct

from ..errors import ArtifactError

ROOT = "/dev/__properties__/"
CONTEXT = "u:object_r:default_prop:s0"


def property_info():
    # AOSP PropertyInfoAreaHeader, one context, one type, root with no overrides.
    data = bytearray(24 + 16 + 28 + 16)
    context, kind = CONTEXT.encode() + b"\0", b"string\0"
    data.extend(context + kind + b"\0")
    struct.pack_into("<6I", data, 0, 1, 1, len(data), 24, 32, 40)
    struct.pack_into("<4I", data, 24, 1, 84, 1, 84 + len(context))
    struct.pack_into("<I", data, 40, 68)
    struct.pack_into("<I", data, 68, len(data) - 1)
    return bytes(data)


def property_area(properties, *, serial=None):
    # All prop_bt and prop_info offsets are relative to the area after its 128-byte header.
    data = bytearray(128 * 1024)
    used = 20 + 92  # root prop_bt followed by dirty backup space

    def allocate(size):
        nonlocal used
        start = used
        used += (size + 3) & ~3
        if used + 128 > len(data):
            raise ArtifactError("Android property area exceeds 128 KiB")
        return start

    def child(parent, token):
        pointer = 128 + parent + 16
        while True:
            node, = struct.unpack_from("<I", data, pointer)
            if node == 0:
                node = allocate(21 + len(token))
                struct.pack_into("<I", data, pointer, node)
                struct.pack_into("<I", data, 128 + node, len(token))
                data[148 + node:148 + node + len(token)] = token
                return node
            length, = struct.unpack_from("<I", data, 128 + node)
            current = data[148 + node:148 + node + length]
            if token == current:
                return node
            pointer = 128 + node + (8 if (len(token), token) < (length, current) else 12)

    for key in sorted(properties):
        name, value = key.encode(), properties[key].encode()
        if not name or len(value) > 91:
            raise ArtifactError("Android property area requires names and values up to 91 bytes")
        node = 0
        for part in name.split(b"."):
            node = child(node, part)
        offset = allocate(97 + len(name))
        struct.pack_into("<I", data, 128 + node + 4, offset)
        struct.pack_into("<I92s", data, 128 + offset, len(value) << 24, value)
        data[224 + offset:224 + offset + len(name)] = name
    struct.pack_into("<4I", data, 0, used, len(properties) if serial is None else serial, 0x504f5250, 0xfc6ed0ab)
    return bytes(data)


def mount_properties(android):
    for leaf, content in (("property_info", property_info()),
                          ("properties_serial", property_area({}, serial=len(android.props))),
                          (CONTEXT, property_area(android.props))):
        android.vfs.add_system_file(ROOT + leaf, content)
