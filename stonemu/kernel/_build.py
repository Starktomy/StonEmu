"""Build the host extension from the checked-in crate for a checkout or wheel."""
import os
from pathlib import Path
import shutil
import subprocess
import sys


def build():
    root = Path(__file__).resolve().parents[1] / "native" / "kernel_core"
    target = root / "target"
    name = ("stonemu_kernel_core.dll" if sys.platform == "win32" else
            "libstonemu_kernel_core.dylib" if sys.platform == "darwin" else "libstonemu_kernel_core.so")
    output = target / "release" / name
    sources = [root / "Cargo.toml", root / "Cargo.lock", *root.glob("src/**/*.rs")]
    if output.is_file() and all(p.stat().st_mtime_ns <= output.stat().st_mtime_ns for p in sources):
        return output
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
    return output
