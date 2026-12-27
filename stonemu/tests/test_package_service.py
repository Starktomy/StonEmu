from types import SimpleNamespace
import unittest

from stonemu.kernel.binder_parcel import ParcelReader, ParcelWriter
from stonemu.runtime.package_service import (GET_PROVIDERS, InstalledPackage, PackageService)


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


if __name__ == "__main__":
    unittest.main()
