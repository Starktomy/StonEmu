"""Build the host extension from the checked-in crate for a checkout or wheel."""
import hashlib
import os
from pathlib import Path
import shutil
import subprocess
import sys
import sysconfig
import tempfile


def build():
    root = Path(__file__).resolve().parents[1] / "native" / "kernel_core"
    target = root / "target"
    name = ("stonemu_kernel_core.dll" if sys.platform == "win32" else
            "libstonemu_kernel_core.dylib" if sys.platform == "darwin" else "libstonemu_kernel_core.so")
    output = target / "release" / name
    # A process can keep its DLL loaded while a newer checkout is built.
    # Never load Cargo's mutable release output directly on Windows.
    digest = hashlib.sha256(sysconfig.get_platform().encode())
    sources = [root / "Cargo.toml", root / "Cargo.lock", *sorted(root.glob("src/**/*.rs"))]
    for source in sources:
        digest.update(source.relative_to(root).as_posix().encode())
        digest.update(source.read_bytes())
    cached = target / "host" / digest.hexdigest() / name
    if cached.is_file():
        return cached
    cargo = shutil.which("cargo") or Path.home() / ".cargo" / "bin" / ("cargo.exe" if os.name == "nt" else "cargo")
    env = dict(os.environ, PYO3_BUILD_EXTENSION_MODULE="1", PYO3_PYTHON=sys.executable)
    if sys.platform == "darwin":
        env["RUSTFLAGS"] = env.get("RUSTFLAGS", "") + " -C link-arg=-undefined -C link-arg=dynamic_lookup"
    try:
        subprocess.run([cargo, "build", "--release", "--locked", "--target-dir", target],
                       cwd=root, check=True, env=env)
    except (OSError, subprocess.CalledProcessError) as exc:
        raise ImportError("StonEMU requires its Rust kernel. Install Rust stable and a host linker, "
                          "or install a prebuilt platform wheel.") from exc
    cached.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=cached.parent) as staging:
        copy = Path(staging) / name
        shutil.copyfile(output, copy)
        try:
            copy.replace(cached)
        except PermissionError:
            # Another Python process may have published and loaded it first.
            if not cached.is_file():
                raise
    return cached
