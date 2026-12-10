"""PatchFirst: rank scanner findings by real-world exploitation risk."""

from importlib.metadata import PackageNotFoundError, version

try:
    __version__ = version("patchfirst")
except PackageNotFoundError:  # running from a source tree without installation
    __version__ = "0.0.0"
