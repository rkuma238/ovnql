"""ovnql: read-only SQL and `show` commands over live OVN NB and SB databases."""
__version__ = "0.1.0"
from .engine import Engine, OvnqlError  # noqa: F401
