"""Build a small self-owned Java APK for real ART integration checks."""
from pathlib import Path
import subprocess
import sys
import zipfile


def build_java_apk(directory, android_jar, build_tools, *, sources, manifest, resources=None, aidl_sources=None):
    directory = Path(directory).resolve()
    directory.mkdir(parents=True, exist_ok=False)
    for name in ("classes", "dex"):
        (directory / name).mkdir()
    for name, source in sources.items():
        (directory / name).write_text(source, encoding="utf-8")
    (directory / "AndroidManifest.xml").write_text(manifest, encoding="utf-8")
    android_jar, build_tools = Path(android_jar).resolve(), Path(build_tools).resolve()

    def run(*args):
        subprocess.run([str(value) for value in args], cwd=directory, check=True)

    windows = sys.platform == "win32"
    d8 = build_tools / ("d8.bat" if windows else "d8")
    aapt = build_tools / ("aapt2.exe" if windows else "aapt2")
    java_sources = list(sources)
    if aidl_sources:
        aidl = build_tools / ("aidl.exe" if windows else "aidl")
        for name, text in aidl_sources.items():
            source = directory / "aidl" / name
            source.parent.mkdir(parents=True, exist_ok=True)
            source.write_text(text, encoding="utf-8")
        (directory / "generated").mkdir()
        run(aidl, "--lang=java", "--min_sdk_version=23", "-Iaidl", "-ogenerated",
            *(Path("aidl") / name for name in aidl_sources))
        java_sources.extend(sorted((directory / "generated").rglob("*.java")))
    run("javac", "--release", "8", "-cp", android_jar, "-d", "classes", *java_sources)
    run(d8, "--min-api", "23", "--lib", android_jar, "--output", "dex", *sorted((directory / "classes").rglob("*.class")))
    compiled = []
    if resources:
        for name, content in resources.items():
            path = directory / "res" / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(content, encoding="utf-8")
        run(aapt, "compile", "--dir", "res", "-o", "compiled.zip")
        compiled.append("compiled.zip")
    run(aapt, "link", "-I", android_jar, "--manifest", "AndroidManifest.xml", "-o", "resources.apk", *compiled)
    apk = directory / "application.apk"
    with zipfile.ZipFile(apk, "x") as out, zipfile.ZipFile(directory / "resources.apk") as base:
        for member in base.infolist():
            out.writestr(member, base.read(member))
        for dex in sorted((directory / "dex").glob("*.dex")):
            out.write(dex, dex.name)
    return apk
