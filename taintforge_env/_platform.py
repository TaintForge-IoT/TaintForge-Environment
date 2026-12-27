"""Bindings for modes that require the assembled TaintForge-IoT distribution."""
from importlib import import_module


def platform_module(name: str):
    qualified = f"{__package__}.{name}"
    try:
        return import_module(qualified)
    except ModuleNotFoundError as error:
        if error.name != qualified:
            raise
        raise RuntimeError(
            f"{qualified} is a platform extension. Use TaintForge-IoT for this mode."
        ) from error
