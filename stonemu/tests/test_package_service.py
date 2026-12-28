import struct
from types import SimpleNamespace
import unittest

from stonemu.kernel.binder_parcel import ParcelReader, ParcelWriter
from stonemu.runtime.package_service import (GET_PROVIDERS, InstalledPackage, PackageService)
from stonemu.runtime.services import SystemServices


def package(uid=10000):
    row = InstalledPackage("demo", uid, 33, True, frozenset(), ("hash",), {}, {}, {}, {}, {})
    row.providers["demo.Provider", True] = b"provider-with-metadata"
    row.providers["demo.Provider", False] = b"provider-without-metadata"
    row.provider_authorities["demo.authority"] = "demo.Provider"
    row.package[False, False, False, False] = b"package-plain"
    row.package[False, False, False, True] = b"package-with-providers"
    return row


def reply(parcel):
    reader = ParcelReader(parcel)
    status = reader.int()
    present = reader.int()
    return status, present, reader.take(len(parcel.data) - reader.offset)


class PackageServiceProviderTests(unittest.TestCase):
    def setUp(self):
        self.service = PackageService({}, b"")
        self.row = package()
        self.service.packages[(0, "demo")] = self.row
        self.process = SimpleNamespace(android=SimpleNamespace(uid=10000))

    def test_resolve_content_provider_honors_metadata_flag(self):
        for flags, expected in ((128, b"provider-with-metadata"),
                                (0, b"provider-without-metadata")):
            with self.subTest(flags=flags):
                payload = ParcelWriter(exception=False).string("demo.authority").long(flags).int(0).finish()
                result = self.service.dispatch(self.process, "resolveContentProvider", ParcelReader(payload))
                self.assertEqual(reply(result), (0, 1, expected))

    def test_resolve_content_provider_missing_returns_null(self):
        payload = ParcelWriter(exception=False).string("missing").long(128).int(0).finish()
        result = self.service.dispatch(self.process, "resolveContentProvider", ParcelReader(payload))
        self.assertEqual(reply(result), (0, 0, b""))

    def test_package_bytes_choose_signature_variants(self):
        row = self.row
        row.signed_packages[False, False, False, False] = b"signed-package"
        self.assertEqual(PackageService._package_bytes(row, 64), b"signed-package")
        self.assertEqual(PackageService._package_bytes(row, 0x08000000), b"signed-package")
        self.assertEqual(PackageService._package_bytes(row, 0), b"package-plain")

    def test_get_provider_info_and_package_providers_flag(self):
        payload = ParcelWriter(exception=False).int(1).string("demo").string("demo.Provider").long(128).int(0).finish()
        result = self.service.dispatch(self.process, "getProviderInfo", ParcelReader(payload))
        self.assertEqual(reply(result), (0, 1, b"provider-with-metadata"))
        for flags, expected in ((0, b"package-plain"),
                                (GET_PROVIDERS, b"package-with-providers")):
            with self.subTest(flags=flags):
                payload = ParcelWriter(exception=False).string("demo").long(flags).int(0).finish()
                result = self.service.dispatch(self.process, "getPackageInfo", ParcelReader(payload))
                self.assertEqual(reply(result), (0, 1, expected))


class ConnectivityServiceTests(unittest.TestCase):
    def setUp(self):
        self.service = SystemServices.__new__(SystemServices)
        self.service.network = {
            "type": 1, "subtype": 0, "type_name": "WIFI", "extra_info": None,
            "available": True, "connected": True, "connecting": False, "metered": False,
        }
        self.service.network_active = True
        self.service.network_id = 100
        self.service.network_bytes = b"network"
        self.service.network_info_bytes = b"info"
        self.service.network_caps_bytes = b"caps"
        self.service.link_properties_bytes = b"link"
        self.service.request_template = bytes(16)
        self.service.request_id_offset = 8
        self.service.next_request_id = 1

    def call(self, method, writer=None):
        payload = ParcelWriter(exception=False)
        if writer is not None:
            writer(payload)
        return self.service._connectivity(None, method, ParcelReader(payload.finish()))

    def test_queries_and_typed_arrays(self):
        result = self.call("getActiveNetwork").data
        self.assertEqual(result, struct.pack("<ii", 0, 1) + b"network")
        result = self.call("getActiveNetworkInfo").data
        self.assertEqual(result, struct.pack("<ii", 0, 1) + b"info")
        result = self.call("getNetworkInfo", lambda p: p.int(1)).data
        self.assertEqual(result, struct.pack("<ii", 0, 1) + b"info")
        self.assertEqual(self.call("getNetworkInfo", lambda p: p.int(0)).data,
                         struct.pack("<ii", 0, 0))
        result = self.call("getAllNetworks").data
        self.assertEqual(result, struct.pack("<iii", 0, 1, 1) + b"network")
        result = self.call("getNetworkCapabilities",
                           lambda p: (p.int(1), p.int(100), p.string("pkg"), p.string(None))).data
        self.assertEqual(result, struct.pack("<ii", 0, 1) + b"caps")
        result = self.call("getNetworkCapabilities",
                           lambda p: (p.int(1), p.int(101), p.string("pkg"), p.string(None))).data
        self.assertEqual(result, struct.pack("<ii", 0, 0))
        self.assertEqual(self.call("getLinkProperties",
                                   lambda p: (p.int(1), p.int(100))).data,
                         struct.pack("<ii", 0, 1) + b"link")
        self.assertEqual(self.call("getDefaultNetworkCapabilitiesForUser",
                                   lambda p: (p.int(0), p.string("pkg"), p.string(None))).data,
                         struct.pack("<iii", 0, 1, 1) + b"caps")
        self.assertEqual(self.call("isActiveNetworkMetered").data, struct.pack("<ii", 0, 0))

    def test_request_lifecycle_and_inactive_state(self):
        first = self.call("requestNetwork").data
        expected = bytearray(16)
        struct.pack_into("<i", expected, 8, 1)
        self.assertEqual(first, struct.pack("<ii", 0, 1) + bytes(expected))
        second = self.call("listenForNetwork").data
        struct.pack_into("<i", expected, 8, 2)
        self.assertEqual(second, struct.pack("<ii", 0, 1) + bytes(expected))
        self.assertEqual(self.call("releaseNetworkRequest").data, bytes(4))
        self.service.network_active = False
        self.assertEqual(self.call("getActiveNetwork").data, struct.pack("<ii", 0, 0))
        self.assertEqual(self.call("getNetworkInfo", lambda p: p.int(1)).data,
                         struct.pack("<ii", 0, 1) + b"info")
        self.assertEqual(self.call("isActiveNetworkMetered").data, struct.pack("<ii", 0, 1))
        self.assertEqual(self.call("getAllNetworks").data, struct.pack("<ii", 0, 0))


if __name__ == "__main__":
    unittest.main()
