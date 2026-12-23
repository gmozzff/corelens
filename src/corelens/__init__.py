"""Static Linux ELF core dump inspection."""

from .corefile import CoreLensError, analyze_core, compare_cores

__version__ = "0.1.0"

__all__ = ["CoreLensError", "analyze_core", "compare_cores", "__version__"]

