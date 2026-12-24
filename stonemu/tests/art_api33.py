"""Optional real-ART regression, using a locally exported runtime and self-owned APK."""
import argparse
import json
from pathlib import Path
import subprocess
import sys
import zipfile

from ..cli import main as cli
from ..errors import ArtifactError


JAVA = {
    "Entry.java": """package stonemu.smoke;
public final class Entry {
    private static native int nativeCallback(int value);
    private static int fromNative(int value) { return value * 2; }
    public static int run() {
        if (SmokeApplication.value != 43) throw new AssertionError("wrong startup order");
        System.loadLibrary("stonemu_callback");
        return nativeCallback(20);
    }
}
""",
    "SmokeApplication.java": """package stonemu.smoke;
import android.app.Application;
import android.content.Context;
import android.os.Handler;
import android.os.Looper;
import java.io.InputStream;
import java.io.FileOutputStream;

public final class SmokeApplication extends Application {
    static int value;
    @Override protected void attachBaseContext(Context context) {
        super.attachBaseContext(context);
        if (!"stonemu.smoke".equals(context.getPackageName())) throw new AssertionError("wrong context");
        value = 1;
    }
    @Override public void onCreate() {
        super.onCreate();
        if (value != 3 || getApplicationContext() != this || Looper.myLooper() != Looper.getMainLooper()) {
            throw new AssertionError("application was not bound on the main Looper");
        }
        try (InputStream asset = getAssets().open("marker")) {
            if (asset.read() != 42) throw new AssertionError("wrong APK asset");
            try (FileOutputStream out = openFileOutput("stonemu-result", MODE_PRIVATE)) { out.write(42); }
            try (InputStream in = openFileInput("stonemu-result")) {
                if (in.read() != 42) throw new AssertionError("wrong guest file");
            }
        } catch (java.io.IOException failure) { throw new IllegalStateException(failure); }
        int id = getResources().getIdentifier("fixture_value", "integer", getPackageName());
        value = getResources().getInteger(id);
        new Handler(Looper.getMainLooper()).post(() -> value++);
    }
}
""",
    "Providers.java": """package stonemu.smoke;
import android.content.ContentProvider;
import android.content.ContentValues;
import android.database.Cursor;
import android.net.Uri;

public final class Providers {
    public abstract static class Base extends ContentProvider {
        void check(int expected) {
            if (SmokeApplication.value != expected || !(getContext().getApplicationContext() instanceof SmokeApplication)) {
                throw new AssertionError("provider initialized out of order");
            }
            SmokeApplication.value++;
        }
        @Override public Cursor query(Uri u, String[] p, String s, String[] a, String o) { return null; }
        @Override public String getType(Uri u) { return null; }
        @Override public Uri insert(Uri u, ContentValues v) { return null; }
        @Override public int delete(Uri u, String s, String[] a) { return 0; }
        @Override public int update(Uri u, ContentValues v, String s, String[] a) { return 0; }
    }
    public static final class First extends Base {
        @Override public boolean onCreate() { check(1); return true; }
    }
    public static final class Second extends Base {
        @Override public boolean onCreate() { check(2); return true; }
    }
}
""",
}

MANIFEST = """<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="stonemu.smoke">
    <uses-sdk android:minSdkVersion="23" android:targetSdkVersion="33" />
    <application android:name=".SmokeApplication">
        <provider android:name=".Providers$Second" android:authorities="stonemu.smoke.second" android:initOrder="1" android:exported="false" />
        <provider android:name=".Providers$First" android:authorities="stonemu.smoke.first" android:initOrder="10" android:exported="false" />
    </application>
</manifest>
"""

NATIVE = """#include <stddef.h>
#include <jni.h>

int smoke_increment(int value);

static jint callback(JNIEnv *env, jclass cls, jint value) {
    jmethodID method = (*env)->GetStaticMethodID(env, cls, "fromNative", "(I)I");
    if (method == NULL) return -1;
    jvalue args[1] = {{ .i = smoke_increment(value) }};
    return (*env)->CallStaticIntMethodA(env, cls, method, args);
}

JNIEXPORT jint JNI_OnLoad(JavaVM *vm, void *reserved) {
    JNIEnv *env = NULL;
    if ((*vm)->GetEnv(vm, (void **)&env, JNI_VERSION_1_6) != JNI_OK) return JNI_ERR;
    jclass cls = (*env)->FindClass(env, "stonemu/smoke/Entry");
    if (cls == NULL) return JNI_ERR;
    JNINativeMethod method = {"nativeCallback", "(I)I", (void *)callback};
    return (*env)->RegisterNatives(env, cls, &method, 1) == JNI_OK ? JNI_VERSION_1_6 : JNI_ERR;
}
"""


def build_fixture(directory, android_jar, build_tools, compiler, jni_headers):
    directory = directory.resolve()
    directory.mkdir(parents=True, exist_ok=False)
    for name in ("classes", "dex", "res/values", "native"):
        (directory / name).mkdir(parents=True)
    for name, source in JAVA.items():
        (directory / name).write_text(source, encoding="utf-8")
    (directory / "AndroidManifest.xml").write_text(MANIFEST, encoding="utf-8")
    (directory / "res/values/values.xml").write_text('<resources><integer name="fixture_value">42</integer></resources>', encoding="utf-8")
    (directory / "helper.c").write_text("int smoke_increment(int value) { return value + 1; }\n", encoding="utf-8")
    (directory / "callback.c").write_text(NATIVE, encoding="utf-8")
    android_jar, build_tools, jni_headers = android_jar.resolve(), build_tools.resolve(), jni_headers.resolve()
    compiler = compiler.resolve()

    def run(*args):
        subprocess.run([str(value) for value in args], cwd=directory, check=True)

    cc = [compiler, "cc"] if compiler.stem == "zig" else [compiler]
    cc += ["-target", "aarch64-linux-android", "-shared", "-nostdlib", "-ffreestanding", "-fno-stack-protector",
           "-fPIC", "-O2", "-Wl,--hash-style=both", "-I", jni_headers]
    run(*cc, "-Wl,-soname,libstonemu_helper.so", "helper.c", "-o", "native/libstonemu_helper.so")
    run(*cc, "-Wl,-soname,libstonemu_callback.so", "callback.c", "native/libstonemu_helper.so", "-o",
        "native/libstonemu_callback.so")
    run("javac", "--release", "8", "-cp", android_jar, "-d", "classes", *JAVA)
    windows = sys.platform == "win32"
    d8 = build_tools / ("d8.bat" if windows else "d8")
    aapt = build_tools / ("aapt2.exe" if windows else "aapt2")
    run(d8, "--min-api", "23", "--lib", android_jar, "--output", "dex", *sorted((directory / "classes").rglob("*.class")))
    run(aapt, "compile", "--dir", "res", "-o", "compiled.zip")
    run(aapt, "link", "-I", android_jar, "--manifest", "AndroidManifest.xml", "-o", "resources.apk", "compiled.zip")
    apk = directory / "application.apk"
    with zipfile.ZipFile(apk, "x") as out, zipfile.ZipFile(directory / "resources.apk") as resources:
        for member in resources.infolist():
            out.writestr(member, resources.read(member))
        out.write(directory / "dex/classes.dex", "classes.dex")
        out.writestr("assets/marker", b"\x2a")
        for file in sorted((directory / "native").glob("*.so")):
            out.write(file, "lib/arm64-v8a/" + file.name)
    return apk


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path, help="new directory for the fixture and report")
    parser.add_argument("--bundle", type=Path, required=True)
    parser.add_argument("--android-jar", type=Path, required=True)
    parser.add_argument("--build-tools", type=Path, required=True)
    parser.add_argument("--compiler", type=Path, required=True, help="NDK clang or Zig executable")
    parser.add_argument("--jni-headers", type=Path, required=True, help="directory containing Android jni.h")
    args = parser.parse_args(argv)
    try:
        apk = build_fixture(args.directory, args.android_jar, args.build_tools, args.compiler, args.jni_headers)
        report = args.directory / "report.json"
        status = cli(["run", str(apk), "--headless", "--bundle", str(args.bundle), "--main-messages", "1",
                      "--entry", "stonemu.smoke.Entry#run", "--expect", "42", "--report", str(report), "--quiet"])
        if status:
            return status
        result = json.loads(report.read_bytes())
        providers = [row["class"] for row in result["application"]["providers"]]
        if (providers != ["stonemu.smoke.Providers$First", "stonemu.smoke.Providers$Second"] or
                not result["application"]["on_create"] or result["application"]["dispatched_messages"] != 1):
            raise ArtifactError("unexpected real-ART lifecycle report")
        return 0
    except (ArtifactError, OSError, subprocess.SubprocessError) as error:
        print(str(error), file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
