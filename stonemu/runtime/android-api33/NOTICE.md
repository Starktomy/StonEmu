# Android API 33 arm64-v8a runtime bundle

This directory contains hash-pinned arm64-v8a Android API 33 runtime libraries
used as generic platform dependencies for StonEMU workspaces:

- `libc.so`
- `libm.so`
- `libdl.so`
- `ld-android.so`
- `libz.so`
- `libc++.so`
- `liblog.so`

`manifest.json` records each library's SONAME, file name, byte size and SHA256.
`stonemu.runtime` verifies the bundle before use.

These binaries originate from API 33 arm64-v8a runtime artifacts supplied for
target emulation research. They remain subject to their upstream AOSP and
third-party license/notice terms; verify redistribution terms before publishing
or redistributing this repository.

Target-specific SG libraries, APKs, device state and replay fixtures belong in
the separate private `StonEmu-SG` repository, not here.
