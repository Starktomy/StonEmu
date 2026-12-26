from __future__ import annotations

from dataclasses import dataclass
import struct
import time

from .elf import DT_INIT, DT_INIT_ARRAY, DT_INIT_ARRAYSZ, DT_VERSYM, MAX_IMAGES, PT_TLS, Elf
from .machine import PAGE, MASK64
from ..errors import ArtifactError, ExecutionError, Unsupported


def _relocation_value(kind, address, addend, target):
    value = address + addend
    if kind in (260, 261):  # PREL64 / PREL32
        value -= target
    if ((kind == 261 and not -(1 << 31) <= value < 1 << 31)
            or (kind == 258 and not 0 <= value < 1 << 32)):
        raise ArtifactError("32-bit relocation overflow")
    return value & (0xFFFFFFFF if kind in (258, 261) else MASK64)


@dataclass
class Image:
    key: str
    elf: Elf
    base: int
    initialized: bool = False
    tls_offset: int | None = None
    tls_id: int = 0
    initializing: bool = False
    references: int = 0

    def symbol(self, name):
        return next((s for s in self.elf.symbols if s.name == name and s.defined and not
                     (self.elf.versions[s.index] or {}).get("hidden")), None)

    def symbol_address(self, symbol):
        if symbol.info & 15 in (6, 10):
            raise Unsupported("TLS/IFUNC symbol needs explicit resolver")
        if symbol.section >= 0xFF00 and symbol.section != 0xFFF1:
            raise Unsupported("reserved/common ELF symbol section")
        address = symbol.value if symbol.section == 0xFFF1 else self.base + symbol.value
        if symbol.section != 0xFFF1 and not self.elf.contains(symbol.value, max(1, symbol.size)):
            raise ArtifactError("defined symbol lies outside LOAD")
        return address

    def address(self, name):
        symbol = self.symbol(name)
        if symbol is None:
            raise ArtifactError(f"symbol not defined in {self.key}: {name}")
        return self.symbol_address(symbol)


class Loader:
    def __init__(self, machine, runtime=None):
        self.machine, self.runtime = machine, runtime
        self.images = {}
        self.missing_dependencies = []
        self.bindings = []
        self.relocated = False
        self.initialization_reports = []
        self.ifunc_cache = {}
        self.tls_next = machine.tls_static_start
        self.tls_modules = {}
        self.tls_threads = {machine.tls: {}}
        self.native_tls_threads = set()
        self.tls_descriptors = {}
        self.tls_resolver = None
        self.runtime_first = frozenset(getattr(runtime, "runtime_import_overrides", ()))
        self.cfi_shadow = None
        self._symbol_index = {}
        self._provider_cache = {}

    def add(self, key, elf, base):
        if self.relocated:
            raise ArtifactError("initial load is complete")
        if len(self.images) >= MAX_IMAGES:
            raise ArtifactError("image budget exceeded")
        return self._map_image(key, elf, base)

    def _map_image(self, key, elf, base):
        if key in self.images or base < 0 or base % PAGE:
            raise ArtifactError("duplicate image or unaligned ELF load bias")
        pages = {}
        for segment in elf.loads:
            if base + segment.vaddr + segment.memsz >= 1 << 64:
                raise ArtifactError("ELF runtime address overflow")
            first = (base + segment.vaddr) & -PAGE
            end = (base + segment.vaddr + segment.memsz + PAGE - 1) & -PAGE
            permissions = ((segment.flags & 4) >> 2) | (segment.flags & 2) | ((segment.flags & 1) << 2)
            for address in range(first, end, PAGE):
                pages[address] = pages.get(address, 0) | permissions
        # Validate the entire plan before changing the machine.
        if any(self.machine.contains(address) for address in pages):
            raise ArtifactError("ELF mapping collides with existing image/harness")
        if sum(r.size for r in self.machine.regions) + len(pages) * PAGE > self.machine.max_memory:
            raise ArtifactError("ELF exceeds machine memory budget")
        segments = [s for s in elf.segments if s.kind == PT_TLS and s.memsz]
        if len(segments) > 1:
            raise ArtifactError("multiple PT_TLS segments in " + key)
        tls = segments[0] if segments else None
        if tls and (tls.align > PAGE or tls.memsz > 8 * 1024 * 1024 or
                    tls.filesz and not elf.contains(tls.vaddr, tls.filesz)):
            raise Unsupported("unsupported PT_TLS size, alignment or template")
        addresses = sorted(pages)
        i = 0
        while i < len(addresses):
            start = addresses[i]
            end = start + PAGE
            permissions = pages[start]
            i += 1
            while i < len(addresses) and addresses[i] == end and pages[end] == permissions:
                end += PAGE
                i += 1
            self.machine.map(start, end - start, permissions, key)
        for segment in elf.loads:
            self.machine.write(base + segment.vaddr, elf.slice(segment.offset, segment.filesz), force=True)
        image = Image(key, elf, base)
        if tls:
            self._add_tls(image, tls)
        self.images[key] = image
        self._symbols_for(image)
        self._provider_cache.clear()
        if elf.dynamic_overrun:
            self.machine.substitute("dynamic-table-overrun", image=key, **elf.dynamic_overrun)
        self.machine.flush()
        return image

    def _add_tls(self, image, segment):
        align = max(1, segment.align)
        offset = self.tls_next + ((segment.vaddr - self.tls_next) % align)
        # A cold SDK load can introduce libc itself. Its initial-exec relocations
        # require the same reserved offset on every already-attached thread.
        initial_exec = any(r.kind == 1030 for r in image.elf.relocations)
        if (not self.relocated or initial_exec) and offset + segment.memsz <= self.machine.tls_static_end:
            image.tls_offset = offset
            self.tls_next = offset + segment.memsz
        image.tls_id = len(self.tls_modules) + 1
        self.tls_modules[image.tls_id] = (image, segment)
        for tp in self.tls_threads:
            self._publish_tls(tp, image, segment)

    def _publish_tls(self, tp, image, segment):
        if tp in self.native_tls_threads:
            if image.tls_offset is not None:
                self._copy_tls(tp + image.tls_offset, image, segment)
            return
        # bionic TlsDtv: TP[0] points at generation, then one slot per module.
        dtv = tp + 0x7000
        self.machine.write(dtv - 16, struct.pack("<QQQ", len(self.tls_modules), 0, len(self.tls_modules)))
        address = 0
        if image.tls_offset is not None:
            address = tp + image.tls_offset
            self._copy_tls(address, image, segment)
        self.machine.wq(dtv + image.tls_id * 8, address)

    def _copy_tls(self, address, image, segment):
        if segment.filesz:
            self.machine.write(address, self.machine.read(image.base + segment.vaddr, segment.filesz))
        if segment.memsz > segment.filesz:
            self.machine.write(address + segment.filesz, bytes(segment.memsz - segment.filesz))

    def attach_tls(self, tp, *, native=False):
        if tp in self.tls_threads:
            raise ExecutionError("thread already attached to TLS")
        self.tls_threads[tp] = {}
        if native:
            self.native_tls_threads.add(tp)
        for image, segment in self.tls_modules.values():
            self._publish_tls(tp, image, segment)

    def detach_tls(self, tp):
        self.native_tls_threads.discard(tp)
        for raw, address in self.tls_threads.pop(tp, {}).values():
            self.machine.free(raw)

    def tls_address(self, module, offset):
        m = self.machine
        tp = m.thread_pointer()
        if module not in self.tls_modules or tp not in self.tls_threads:
            raise ExecutionError("unknown TLS module or thread")
        image, segment = self.tls_modules[module]
        if not 0 <= offset < segment.memsz:
            raise ExecutionError("TLS offset outside module")
        if image.tls_offset is not None:
            return tp + image.tls_offset + offset
        blocks = self.tls_threads[tp]
        if module not in blocks:
            align = max(1, segment.align)
            raw = m.alloc(segment.memsz + align - 1)
            address = raw + ((segment.vaddr - raw) % align)
            try:
                self._copy_tls(address, image, segment)
                if tp not in self.native_tls_threads:
                    m.wq(tp + 0x7000 + module * 8, address)
            except Exception:
                m.free(raw)
                raise
            blocks[module] = (raw, address)
        return blocks[module][1] + offset

    def _tlsdesc(self, m):
        descriptor = self.tls_descriptors.get(m.reg(0))
        if descriptor is None:
            raise ExecutionError("unknown TLS descriptor")
        module, offset = descriptor
        address = self.tls_address(module, offset) if module else offset
        return (address - m.thread_pointer()) & MASK64

    def _tls_relocation(self, image, r, addend, target):
        provider, name, value = image, "<local-tls>", 0
        if r.symbol:
            if r.symbol >= len(image.elf.symbols):
                raise ArtifactError("TLS relocation symbol out of bounds")
            symbol = image.elf.symbols[r.symbol]
            name = symbol.name
            if symbol.info & 15 != 6:
                raise Unsupported("non-TLS relocation operand: " + name)
            if not (symbol.defined and (symbol.visibility or symbol.info >> 4 == 0)):
                found = self._find_provider(name, image.elf.versions[r.symbol])
                if found is not None:
                    provider, symbol = found
                elif symbol.weak:
                    provider = None
                else:
                    raise Unsupported("unresolved TLS symbol: " + name)
            if symbol.info & 15 != 6:
                raise Unsupported("non-TLS provider: " + name)
            value = symbol.value if provider else 0
        module = provider.tls_id if provider else 0
        if provider and not module:
            raise Unsupported("TLS relocation without PT_TLS: " + provider.key)
        offset = value + addend
        if module and r.kind != 1028 and not 0 <= offset < self.tls_modules[module][1].memsz:
            raise ArtifactError("TLS relocation outside module")
        resolution = "static-tls" if provider and provider.tls_offset is not None else "dynamic-tls"
        if r.kind == 1031:
            if self.tls_resolver is None:
                self.tls_resolver = self.machine.stub("tlsdesc_resolver", self._tlsdesc, provenance="bionic TLS")
            self.tls_descriptors[target] = (module, offset)
            data = struct.pack("<QQ", self.tls_resolver, offset & MASK64)
        else:
            if r.kind == 1028:
                result = module
            elif r.kind == 1029:
                result = offset
            else:
                if provider and provider.tls_offset is None:
                    raise Unsupported("TPREL64 needs static TLS: " + name)
                result = (provider.tls_offset if provider else 0) + offset
            data = struct.pack("<Q", result & MASK64)
        self.bindings.append({"image": image.key, "name": name, "provider": provider.key if provider else
                              "undefined-weak", "target_rva": hex(r.offset), "resolution": resolution,
                              "module": module, "relocation": r.kind})
        return data

    def _symbols_for(self, image):
        index = self._symbol_index.get(image.key)
        if index is None:
            index = {}
            for symbol in image.elf.symbols:
                if (symbol.defined and symbol.visibility in (0, 3) and
                        symbol.info >> 4 in (1, 2)):
                    index.setdefault(symbol.name, []).append(symbol)
            self._symbol_index[image.key] = index
        return index

    def _find_provider(self, name, version=None):
        # Lookup scope follows explicit manifest load order, not arbitrary disk search.
        library = version.get("library") if version else None
        cache_key = (name, version["name"] if version else None, library)
        if cache_key in self._provider_cache:
            return self._provider_cache[cache_key]
        candidates, unversioned = [], []
        for image in self.images.values():
            for symbol in self._symbols_for(image).get(name, ()):
                actual = image.elf.versions[symbol.index]
                if version and (not actual or actual["name"] != version["name"]):
                    if library == image.elf.soname and (
                            DT_VERSYM not in image.elf.dynamic or
                            ((image.elf.version_indices[symbol.index] & 0x7FFF) == 1 and
                             version["name"] not in image.elf.version_definitions)):
                        # Bionic permits unversioned global definitions when the
                        # provider lacks the requested version. Preserve DT_VERNEED's SONAME.
                        unversioned.append((symbol.weak, image, symbol))
                    continue
                if version is None and actual and actual["hidden"]:
                    continue
                candidates.append((symbol.weak, image, symbol))
        candidates = candidates or unversioned
        result = None
        if candidates:
            _, image, symbol = next((c for c in candidates if not c[0]), candidates[0])
            result = (image, symbol)
        self._provider_cache[cache_key] = result
        return result

    def _ifunc_arguments(self):
        if not hasattr(self, "_ifunc_arg"):
            hwcap = getattr(self.runtime, "ifunc_hwcap", 0)
            hwcap2 = getattr(self.runtime, "ifunc_hwcap2", 0)
            source = getattr(self.runtime, "ifunc_hwcap_source", "explicit default zero")
            self._ifunc_arg = self.machine.alloc(struct.pack("<QQQ", 24, hwcap, hwcap2))
            self.machine.substitute("ifunc-hwcaps", hwcap=hex(hwcap), hwcap2=hex(hwcap2), source=source)
        return self._ifunc_arg

    def _ifunc_steps(self, resolver, label):
        if resolver % 4 or not self.machine.contains(resolver, 4, 4):
            raise ArtifactError("IFUNC resolver outside executable mapping: " + label)
        hwcap = getattr(self.runtime, "ifunc_hwcap", 0)
        arg = self._ifunc_arguments()
        # bionic arm64 ABI: x0 = hwcap | _IFUNC_ARG_HWCAP(1 << 62),
        # x1 = __ifunc_arg_t{size=24, hwcap, hwcap2}.
        address = yield resolver, [hwcap | (1 << 62), arg]
        if address % 4 or not self.machine.contains(address, 4, 4):
            raise ExecutionError("IFUNC resolver returned non-executable address: " + label)
        return address

    def resolve_ifunc(self, image, symbol):
        return self._drive(self.ifunc_steps(image, symbol))

    def _drive(self, steps):
        result = None
        while True:
            try:
                entry, args = steps.send(result)
            except StopIteration as done:
                return done.value
            result = self.machine.call(entry, args, timeout=10, max_instructions=100_000)

    def ifunc_steps(self, image, symbol):
        if symbol.info & 15 != 10 or not symbol.defined:
            raise ArtifactError("not a defined GNU IFUNC symbol")
        key = (image.key, symbol.index)
        if key not in self.ifunc_cache:
            resolver = image.base + symbol.value
            resolved = yield from self._ifunc_steps(resolver, symbol.name)
            self.ifunc_cache[key] = resolved
            self.machine.event("ifunc", image=image.key, symbol=symbol.name,
                               resolver=hex(resolver), resolved=hex(resolved))
        return self.ifunc_cache[key]

    def _runtime_provider(self, name):
        if self.runtime is None:
            return "android-model"
        provider = getattr(self.runtime, "native_binding_provider", None)
        return provider(name) if provider is not None else "android-model"

    def resolve(self, name, requester=None, version=None):
        if name in self.runtime_first and self.runtime is not None:
            resolved = self.runtime.resolve(name)
            if resolved is not None:
                return resolved, self._runtime_provider(name)
        found = self._find_provider(name, version)
        if found is not None:
            image, symbol = found
            kind = symbol.info & 15
            if kind == 10:
                address = self.resolve_ifunc(image, symbol)
            elif kind == 6:
                if requester is not None:
                    raise Unsupported("TLS data symbol needs a TLS relocation: " + name)
                address = self.tls_address(image.tls_id, symbol.value)
            else:
                address = image.symbol_address(symbol)
            return address, image.key
        if self.runtime is not None:
            address = self.runtime.resolve(name)
            if address is not None:
                return address, self._runtime_provider(name)
        return None, None

    def relocate(self):
        if self.relocated:
            raise ArtifactError("ELF relocation already applied")
        self._drive(self._relocation_steps(list(self.images.values())))
        self.relocated = True

    def load_more(self, items):
        if not self.relocated or len(self.images) + len(items) > MAX_IMAGES:
            raise ArtifactError("invalid dynamic load or image budget exceeded")
        # Checkpoints retain the old immutable symbol index.
        self._symbol_index = dict(self._symbol_index)
        added = []
        for key, elf, guest_path in items:
            base = max(image.base for image in self.images.values()) + 0x40000000
            image = self._map_image(key, elf, base)
            image.guest_path = guest_path
            added.append(image)
        yield from self._relocation_steps(added)

    def _relocation_steps(self, images):
        provided = {i.elf.soname for i in self.images.values()}
        planned, pending_ifunc = [], []
        for image in images:
            for needed in image.elf.needed:
                if needed not in provided:
                    self.missing_dependencies.append({"image": image.key, "needed": needed,
                                                      "mode": "explicit-import-models-only"})
            for r in image.elf.relocations:
                if r.kind == 0:
                    continue
                target = image.base + r.offset
                addend = self.machine.rq(target) if r.addend is None else r.addend
                if r.kind == 1027:
                    if r.symbol:
                        raise ArtifactError("RELATIVE relocation has nonzero symbol")
                    value, width = image.base + addend, 8
                    planned.append((target, (value & MASK64).to_bytes(8, "little")))
                    continue
                if r.kind == 1032:
                    if r.symbol:
                        raise ArtifactError("IRELATIVE relocation has nonzero symbol")
                    resolver = image.base + addend
                    if resolver % 4 or not self.machine.contains(resolver, 4, 4):
                        raise ArtifactError("IRELATIVE resolver outside executable mapping")
                    planned.append((target, bytes(8)))
                    pending_ifunc.append((target, 8, resolver, {
                        "image": image.key, "name": "R_AARCH64_IRELATIVE", "provider": image.key,
                        "target_rva": hex(r.offset), "resolution": "ifunc-resolver"}, r.kind, 0))
                    continue
                if r.kind in (1028, 1029, 1030, 1031):
                    planned.append((target, self._tls_relocation(image, r, addend, target)))
                    continue
                if r.kind not in (257, 258, 260, 261, 1025, 1026):
                    raise Unsupported(f"relocation type {r.kind} in {image.key}; no implicit skip")
                if r.symbol >= len(image.elf.symbols):
                    raise ArtifactError("relocation symbol out of bounds")
                symbol = image.elf.symbols[r.symbol]
                width = 4 if r.kind in (258, 261) else 8
                if r.kind in (1025, 1026) and width != 8:
                    raise ArtifactError("GLOB_DAT/JUMP_SLOT width")
                binding = {"image": image.key, "name": symbol.name, "target_rva": hex(r.offset),
                           "version": image.elf.versions[r.symbol]}
                resolver = None
                if r.symbol == 0:
                    value, provider = 0, "null-symbol"
                elif symbol.name in self.runtime_first and self.runtime is not None:
                    resolved = self.runtime.resolve(symbol.name)
                    if resolved is None:
                        raise Unsupported("runtime-first import has no model: " + symbol.name)
                    value, provider = resolved, self._runtime_provider(symbol.name)
                    binding["resolution"] = "runtime-first-override"
                elif symbol.defined and (symbol.visibility in (1, 2, 3) or symbol.info >> 4 == 0):
                    provider = image.key
                    if symbol.info & 15 == 10:
                        resolver = image.base + symbol.value
                        binding["_ifunc"] = (image, symbol)
                    elif symbol.info & 15 == 6:
                        raise Unsupported("TLS symbol used by non-TLS relocation: " + symbol.name)
                    else:
                        value = image.symbol_address(symbol)
                else:
                    found = self._find_provider(symbol.name, image.elf.versions[r.symbol])
                    resolver = None
                    if found is not None:
                        provider_image, provider_symbol = found
                        provider = provider_image.key
                        if binding["version"] and not provider_image.elf.versions[provider_symbol.index]:
                            binding["resolution"] = "unversioned-provider"
                        if provider_symbol.info & 15 == 10:
                            resolver = provider_image.base + provider_symbol.value
                            binding["provider"] = provider_image.key
                            binding["_ifunc"] = (provider_image, provider_symbol)
                        elif provider_symbol.info & 15 == 6:
                            raise Unsupported("TLS symbol used by non-TLS relocation: " + symbol.name)
                        else:
                            value = provider_image.symbol_address(provider_symbol)
                    else:
                        resolved, provider = self.resolve(symbol.name, image, image.elf.versions[r.symbol])
                        if resolved is not None:
                            value = resolved
                        elif symbol.weak:
                            value, provider = 0, "undefined-weak"
                        elif (self.runtime is not None and symbol.info & 15 == 1 and
                              hasattr(self.runtime, "data_symbol_models") and
                              symbol.name in self.runtime.data_symbol_models):
                            placeholder = self.runtime.data_symbol(symbol.name, image.key)
                            if placeholder is None:
                                raise Unsupported("unresolved strong/data symbol: " + symbol.name)
                            value = placeholder
                            provider = "data-symbol-model"
                            binding["resolution"] = "zero-filled-data-model"
                        elif symbol.info & 15 in (0, 2) and self.runtime is not None:
                            value, provider = self.runtime.unresolved(symbol.name), "unresolved-trap"
                        else:
                            raise Unsupported("unresolved strong/data symbol: " + symbol.name)
                binding["provider"] = provider
                if resolver is not None:
                    if resolver % 4 or not self.machine.contains(resolver, 4, 4):
                        raise ArtifactError("IFUNC resolver outside executable mapping: " + symbol.name)
                    binding["resolution"] = "ifunc-resolver"
                    planned.append((target, bytes(width)))
                    pending_ifunc.append((target, width, resolver, binding, r.kind, addend))
                    continue
                value = _relocation_value(r.kind, value, addend, target)
                self.bindings.append(binding)
                planned.append((target, value.to_bytes(width, "little")))
        targets = {address for address, _ in planned}
        if (len(targets) != len(planned) or any(address + 8 in targets for address, data in planned
                                               if len(data) == 16)):
            raise ArtifactError("multiple relocations target the same address")
        for address, data in planned:
            self.machine.write(address, data, force=True)
        # Relocations in .tdata also belong to the initial copy of every attached thread.
        for image in images:
            if image.tls_offset is not None:
                segment = self.tls_modules[image.tls_id][1]
                for tp in self.tls_threads:
                    self._copy_tls(tp + image.tls_offset, image, segment)
        for target, width, resolver, binding, kind, ifunc_addend in pending_ifunc:
            if "_ifunc" in binding:
                provider_image, provider_symbol = binding.pop("_ifunc")
                resolved = yield from self.ifunc_steps(provider_image, provider_symbol)
            else:
                resolved = yield from self._ifunc_steps(resolver, binding["name"])
            value = _relocation_value(kind, resolved, ifunc_addend, target)
            self.machine.write(target, value.to_bytes(width, "little"), force=True)
            summary = {**binding, "ifunc_resolved": hex(resolved)}
            if ifunc_addend:
                summary["ifunc_addend"] = hex(ifunc_addend & MASK64)
            if ifunc_addend or kind in (260, 261):
                summary["ifunc_value"] = hex(value)
            self.bindings.append(summary)
        self.machine.flush()
        yield from self._publish_cfi(images)

    def _publish_cfi(self, images):
        # Android 13 bionic linker/linker_cfi.cpp, for the 48-bit ARM64 ABI.
        # Each 256 KiB of an image uses one uint16_t. Publish only populated
        # pages of the 2 GiB shadow, before the first constructor can call out.
        m = self.machine
        if self.cfi_shadow is None:
            libdl = next((i for i in self.images.values() if i.elf.soname == "libdl.so"), None)
            if (not libdl or not libdl.symbol("__cfi_init") or
                    not any(i.symbol("__cfi_check") for i in self.images.values())):
                return
            shadow = m.reserve(1 << 31, "linker.cfi", backing="linker")
            init = libdl.address("__cfi_init")
            if not m.contains(init, 4, 4) or init % 4:
                raise ArtifactError("libdl __cfi_init is not executable")
            slot = yield init, (shadow,)
            if (not slot or not libdl.elf.contains(slot - libdl.base, 8, 2)
                    or m.rq(slot) != shadow):
                raise ExecutionError("libdl did not publish the CFI shadow")
            m.protect(slot & -PAGE, PAGE, 1)
            self.cfi_shadow = shadow
            images = self.images.values()
        for image in images:
            first = min(s.vaddr for s in image.elf.loads) + image.base
            last = max(s.vaddr + s.memsz for s in image.elf.loads) + image.base
            if last > 1 << 48 or last - first > 1 << 30:
                raise Unsupported("CFI shadow requires 48-bit image addresses")
            symbol = image.symbol("__cfi_check")
            check = image.symbol_address(symbol) if symbol else 0
            if check and (check % PAGE or not m.contains(check, 4, 4)):
                raise ArtifactError("invalid ARM64 __cfi_check entry in " + image.key)
            first = max(first, check) & -(1 << 18)
            for base in range(first, last, 1 << 18):
                address = self.cfi_shadow + (base >> 18) * 2
                page = address & -PAGE
                if not m.contains(page, PAGE):
                    m.map(page, PAGE, 1, "linker.cfi")
                value = ((base + (1 << 18) - check) >> 12) + 2 if check else 1
                if value > 0xffff or m.read(address, 2) != b"\0\0":
                    raise Unsupported("overlapping or oversized Android CFI mapping for " + image.key)
                m.write(address, struct.pack("<H", value), force=True)
        m.substitute("linker-cfi", shadow=hex(self.cfi_shadow), images=len(self.images))

    def initialize(self, key, *, timeout=10, max_instructions=100_000_000, total_timeout=None,
                   profile=False):
        if not 0 < timeout <= 3600 or not 1 <= max_instructions <= 4_000_000_000:
            raise ArtifactError("invalid constructor execution budget")
        if total_timeout is not None and not 0 < total_timeout <= 86400:
            raise ArtifactError("invalid initialization timeout")
        deadline = time.perf_counter() + total_timeout if total_timeout is not None else None
        for index, (entry, owner) in enumerate(self.initializers(key)):
            started = time.perf_counter()
            limit = timeout if deadline is None else min(timeout, deadline - started)
            context = dict(image=owner, entry=hex(entry), constructor_index=index,
                           rva=hex(entry - self.images[owner].base))
            if limit <= 0:
                message = "initialization timeout reached before constructor"
                row = dict(context, ok=False, returned=False, error=message,
                           stop_reason="initialization_timeout", total_timeout=total_timeout)
                self.initialization_reports.append(row)
                raise ExecutionError(message, row)
            previous = self.machine.last_report
            try:
                self.machine.call(entry, timeout=limit, max_instructions=max_instructions)
            finally:
                report = self.machine.last_report
                if report is not previous and report is not None:
                    report.update(context)
                    if deadline is not None:
                        report["total_timeout"] = total_timeout
                        if limit < timeout and report["stop_reason"] == "timeout":
                            report["stop_reason"] = "initialization_timeout"
                    if profile:
                        report["elapsed_ms"] = round((time.perf_counter() - started) * 1000, 3)
                    self.initialization_reports.append(report.copy())

    def initializers(self, key):
        image = self.images[key]
        if image.initialized or image.initializing:
            return
        image.initializing = True
        try:
            yield from self._initialize(image)
            image.initialized = True
        finally:
            image.initializing = False

    def _initialize(self, image):
        for needed in image.elf.needed:
            for dep in tuple(self.images.values()):
                if dep.elf.soname == needed:
                    yield from self.initializers(dep.key)
        d = image.elf.dynamic
        entries = []
        if d.get(DT_INIT):
            entries.append(image.base + d[DT_INIT])
        size = d.get(DT_INIT_ARRAYSZ, 0)
        if size % 8 or size > 65536:
            raise ArtifactError("invalid init_array size")
        for offset in range(0, size, 8):
            address = self.machine.rq(image.base + d[DT_INIT_ARRAY] + offset)
            if address not in (0, MASK64):
                entries.append(address)
        for entry in entries:
            self.machine.event("constructor", image=image.key, address=hex(entry))
            yield entry, image.key

    def summary(self):
        return {"images": [{"key": i.key, "base": hex(i.base), "sha256": i.elf.sha256,
                            "soname": i.elf.soname, "initialized": i.initialized} for i in self.images.values()],
                "missing_dependencies": self.missing_dependencies, "bindings": self.bindings}
