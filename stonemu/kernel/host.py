"""Load the mandatory CPython extension. Only source checkouts build locally."""
from importlib import import_module
from importlib.machinery import ExtensionFileLoader
from importlib.util import module_from_spec, spec_from_loader
from pathlib import Path
import sys


def _load():
    name = __package__ + "._kernel"
    try:
        return import_module(name)
    except ModuleNotFoundError as error:
        if error.name != name or not (Path(__file__).parents[1] / "native/kernel_core/Cargo.toml").is_file():
            raise
    from ._build import build
    loader = ExtensionFileLoader(name, str(build()))
    spec = spec_from_loader(name, loader)
    module = module_from_spec(spec)
    loader.exec_module(module)
    sys.modules[name] = module
    return module


kernel = _load()
