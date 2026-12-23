# Android API 33 arm64-v8a runtime bundle

StonEMU uses the following arm64-v8a Android API 33 libraries in `lib64/`
as platform dependencies for new workspaces.

- `libc.so`
- `libm.so`
- `libdl.so`
- `ld-android.so`
- `libz.so`
- `libc++.so`
- `liblog.so`

The versioned resource layout follows the
[unidbg Android resource tree](https://github.com/zhkl0228/unidbg/tree/master/unidbg-android/src/main/resources/android).
The libraries are the original StonEMU API 33 artifacts. StonEMU supplies
`platform.json` and a synthetic `system/build.prop` for its own Android model.
`manifest.json` records paths, byte sizes, SHA256 digests and ELF SONAMEs.
Workspace creation verifies selected resources. Run `stonemu doctor` to check the entire bundle.

These binaries originate from API 33 arm64-v8a runtime artifacts supplied for
target emulation research. They remain subject to their upstream AOSP and
third-party license/notice terms. Verify redistribution terms before publishing
or redistributing this repository.

Target-specific SG libraries, APKs, device state and replay fixtures belong in
the separate private `StonEmu-SG` repository, not here.
