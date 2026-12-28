# Android API 33 arm64-v8a runtime bundle

StonEMU uses the following arm64-v8a Android API 33 libraries in `lib64/`
as platform dependencies for new workspaces.

The original StonEMU API 33 bundle contains these libraries.
- `libc.so`
- `libm.so`
- `libdl.so`
- `ld-android.so`
- `libz.so`
- `libc++.so`
- `liblog.so`

The following files were supplied from `/system/lib64` on an Android 13
(API 33, arm64-v8a) cloud device. Their SHA256 digests are in `manifest.json`.
- `libEGL.so`
- `libGLESv2.so`
- `libGLESv3.so`
- `libnativewindow.so`
- `libvulkan.so`
- `libsqlite.so`
- `libandroid.so`
- `libactivitymanager_aidl.so`
- `libutils.so`

The bundled `libandroid.so` loads on demand and uses `libactivitymanager_aidl.so`
and `libutils.so` during initialization. StonEMU supplies five zero-filled placeholders for
data symbols from other framework libraries. See
[Android platform limitations](../../../docs/android-platform.md).

The versioned resource layout follows the
[unidbg Android resource tree](https://github.com/zhkl0228/unidbg/tree/master/unidbg-android/src/main/resources/android).
StonEMU supplies `platform.json` and a synthetic `system/build.prop`.
The previous platform profile is retained for workspaces that pin its digest.
`manifest.json` records paths, byte sizes, SHA256 digests and ELF SONAMEs.
Workspace creation verifies selected resources. Run `stonemu doctor` to check the entire bundle.

The `art/` subtree is included in this repository. It contains a complete,
hash-verified Android 13 export with its own manifest and guest paths under
`rootfs/`. This preserves the build and APEX identities of the original
runtime. `stonemu art-install` can verify and replace the bundle, and the
included files are packaged when building a wheel from this tree.

The `system/etc/fonts.xml` and `system/fonts/` tree are real Android system font
resources copied from the Android Studio layoutlib data directory
(`plugins/design-tools/resources/layoutlib/data/fonts/`). They include
variable Roboto, Noto Sans CJK, Noto Serif, Droid Sans Mono, Noto Sans Symbols,
Noto Color Emoji and the base fallback families referenced by `fonts.xml`.
The original Android/AOSP font licenses and notices apply; see the upstream
AOSP `data/fonts/fonts.xml` and each font's embedded name/license metadata.
Unreferenced font families are omitted, and every included file is pinned by
SHA256 in `manifest.json`.

The IANA 2022a compiled time zone database is from
[AOSP android-13.0.0_r1](https://android.googlesource.com/platform/system/timezone/+/android-13.0.0_r1/output_data/iana/tzdata).
The accompanying [IANA notice](https://android.googlesource.com/platform/system/timezone/+/android-13.0.0_r1/output_data/iana/NOTICE) reads

> With a few exceptions, all files in the tz code and data (including
> this one) are in the public domain.  The exceptions are date.c,
> newstrftime.3, and strftime.c, which contain material derived from BSD
> and which use the BSD 3-clause license.

These binaries originate from API 33 arm64-v8a runtime artifacts supplied for
target emulation research. They remain subject to their upstream AOSP and
third-party license/notice terms. Verify redistribution terms before publishing
or redistributing this repository.

Target-specific SG libraries, APKs, device state and replay fixtures belong in
the separate private `StonEmu-SG` repository, not here.
