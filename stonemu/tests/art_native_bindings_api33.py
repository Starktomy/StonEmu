'''Exercise original NDK asset, Looper, and Bionic property APIs from an APK.'''
import argparse
import json
from pathlib import Path
import subprocess
import sys
import zipfile

from ..cli import main as cli
from ..errors import ArtifactError
from .art_apk_fixture import build_java_apk

JAVA = {
    "Main.java": r'''package stonemu.nativebindings;
import android.app.Activity;
import android.os.Bundle;
import android.util.Log;
import android.content.res.AssetManager;

public final class Main extends Activity {
    private static AssetManager manager;
    private static native int nativeProbe();

    @Override protected void onCreate(Bundle state) {
        super.onCreate(state);
        manager = getAssets();
        System.loadLibrary("stonemu_native_bindings");
        int result = nativeProbe();
        if (result != 42) throw new AssertionError("native binding probe returned " + result);
        Log.i("StonemuNativeBindings", "native-ok");
    }
}
''',
}

MANIFEST = r'''<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="stonemu.nativebindings">
    <uses-sdk android:minSdkVersion="28" android:targetSdkVersion="33"/>
    <application android:theme="@android:style/Theme.Material.Light.NoActionBar">
        <activity android:name=".Main" android:exported="true">
            <intent-filter>
                <action android:name="android.intent.action.MAIN"/>
                <category android:name="android.intent.category.LAUNCHER"/>
            </intent-filter>
        </activity>
    </application>
</manifest>'''

NATIVE = r'''#include <jni.h>
#include <stddef.h>

typedef struct ALooper ALooper;
typedef struct AAssetManager AAssetManager;
typedef struct AAsset AAsset;
typedef long long off64_t;

extern ALooper *ALooper_forThread(void);
extern ALooper *ALooper_prepare(int opts);
extern void ALooper_acquire(ALooper *looper);
extern void ALooper_release(ALooper *looper);
extern AAssetManager *AAssetManager_fromJava(JNIEnv *env, jobject asset_manager);
extern AAsset *AAssetManager_open(AAssetManager *manager, const char *filename, int mode);
extern int AAsset_read(AAsset *asset, void *buf, size_t count);
extern off64_t AAsset_getLength64(AAsset *asset);
extern void AAsset_close(AAsset *asset);
extern int __system_property_get(const char *name, char *value);

static jint probe(JNIEnv *env, jclass cls) {
    char property[96] = {0};
    int property_length = __system_property_get("ro.build.version.sdk", property);
    if (property_length != 2 || property[0] != '3' || property[1] != '3') return 10;

    ALooper *current = ALooper_forThread();
    ALooper *prepared = ALooper_prepare(0);
    if (current == NULL || prepared == NULL || current != prepared) return 11;
    ALooper_acquire(current);
    ALooper_release(current);

    jfieldID field = (*env)->GetStaticFieldID(env, cls, "manager",
                                               "Landroid/content/res/AssetManager;");
    if (field == NULL) return 12;
    jobject java_manager = (*env)->GetStaticObjectField(env, cls, field);
    AAssetManager *manager = AAssetManager_fromJava(env, java_manager);
    if (manager == NULL) return 13;
    AAsset *asset = AAssetManager_open(manager, "native-marker", 0);
    if (asset == NULL) return 14;
    char buffer[16] = {0};
    int read = AAsset_read(asset, buffer, sizeof(buffer));
    off64_t length = AAsset_getLength64(asset);
    AAsset_close(asset);
    if (read != 9 || length != 9) return 15;
    if (buffer[0] != 'n' || buffer[8] != 'k') return 16;
    return 42;
}

JNIEXPORT jint JNI_OnLoad(JavaVM *vm, void *reserved) {
    JNIEnv *env = NULL;
    if ((*vm)->GetEnv(vm, (void **)&env, JNI_VERSION_1_6) != JNI_OK) return JNI_ERR;
    jclass cls = (*env)->FindClass(env, "stonemu/nativebindings/Main");
    if (cls == NULL) return JNI_ERR;
    JNINativeMethod method = {"nativeProbe", "()I", (void *)probe};
    return (*env)->RegisterNatives(env, cls, &method, 1) == JNI_OK ? JNI_VERSION_1_6 : JNI_ERR;
}
'''


def build_fixture(directory, android_jar, build_tools, compiler, jni_headers):
    directory = Path(directory).resolve()
    directory.mkdir(parents=True, exist_ok=False)
    native_source = directory / "native_bindings.c"
    native_source.write_text(NATIVE, encoding="utf-8")
    android_jar, build_tools, jni_headers = (Path(value).resolve() for value in (android_jar, build_tools, jni_headers))
    compiler = Path(compiler).resolve()
    native = directory / "libstonemu_native_bindings.so"
    cc = [compiler, "cc"] if compiler.stem == "zig" else [compiler]
    subprocess.run([str(value) for value in (*cc, "-target", "aarch64-linux-android", "-shared",
        "-nostdlib", "-ffreestanding", "-fno-stack-protector", "-fno-builtin", "-fPIC", "-O2",
        "-Wl,--hash-style=both", "-I", jni_headers, "-Wl,-soname,libstonemu_native_bindings.so",
        native_source, "-o", native)], cwd=directory, check=True)
    apk = build_java_apk(directory / "apk", android_jar, build_tools, sources=JAVA, manifest=MANIFEST)
    with zipfile.ZipFile(apk, "a") as archive:
        archive.write(native, "lib/arm64-v8a/libstonemu_native_bindings.so")
        archive.writestr("assets/native-marker", b"native-ok")
    return apk


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("--bundle", type=Path, required=True)
    parser.add_argument("--android-jar", type=Path, required=True)
    parser.add_argument("--build-tools", type=Path, required=True)
    parser.add_argument("--compiler", type=Path, required=True)
    parser.add_argument("--jni-headers", type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        apk = build_fixture(args.directory, args.android_jar, args.build_tools, args.compiler, args.jni_headers)
        report = args.directory / "report.json"
        status = cli(["run", str(apk), "--headless", "--bundle", str(args.bundle), "--activity",
                      "--loop-ms", "0", "--report", str(report), "--quiet"])
        if status:
            return status
        result = json.loads(report.read_bytes())
        rows = [row for row in result.get("logcat", []) if row.get("tag") == "StonemuNativeBindings"]
        if [row.get("message") for row in rows] != ["native-ok"]:
            raise ArtifactError("original NDK binding probe did not complete")
        bindings = result.get("loader", {}).get("bindings", [])
        expected = {"AAssetManager_fromJava", "AAssetManager_open", "AAsset_read",
                    "AAsset_getLength64", "AAsset_close", "ALooper_forThread", "ALooper_prepare",
                    "ALooper_acquire", "ALooper_release", "__system_property_get"}
        native = {row["name"]: row["provider"] for row in bindings if row.get("name") in expected}
        if set(native) != expected or any(provider not in {"libandroid.so", "libandroid_runtime.so", "libc.so"}
                                          for provider in native.values()):
            raise ArtifactError("NDK probe used a modeled or unresolved provider: " + repr(native))
        return 0
    except (ArtifactError, OSError, subprocess.SubprocessError) as error:
        print(str(error), file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
