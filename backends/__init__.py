"""Powerline backends — see base.py for the interface.

Registry: config key "backend" selects the class. Imports are lazy so a
missing optional platform feature (raw sockets on Windows) only matters for
the backend that needs it.
"""
from .base import Backend, BackendError, make_sample  # noqa: F401

BACKENDS = {
    "avm": ("backends.avm", "AvmBackend"),
    "qca": ("backends.qca_l2", "QcaBackend"),
    "homeplug": ("backends.homeplug_l2", "HomePlugBackend"),
    "devolo": ("backends.devolo", "DevoloBackend"),
}


def backend_class(name):
    """Class for a backend name. Raises BackendError for unknown names."""
    import importlib
    if name not in BACKENDS:
        raise BackendError(f"unknown backend {name!r} — choose one of {', '.join(BACKENDS)}")
    module, cls = BACKENDS[name]
    return getattr(importlib.import_module(module), cls)


def make_backend(cfg):
    """Instantiate the backend named in cfg["backend"] (default: avm)."""
    return backend_class(cfg.get("backend") or "avm")(cfg)
