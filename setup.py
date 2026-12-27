"""Build a platform wheel containing the same kernel as a source checkout."""
from pathlib import Path
import runpy
import shutil

from setuptools import Extension, setup
from setuptools.command.build_ext import build_ext


class RustBuild(build_ext):
    def build_extension(self, ext):
        build = runpy.run_path("stonemu/kernel/_build.py")["build"]
        target = Path(self.get_ext_fullpath(ext.name))
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(build(), target)


setup(ext_modules=[Extension("stonemu.kernel._kernel", sources=[])], cmdclass={"build_ext": RustBuild})
