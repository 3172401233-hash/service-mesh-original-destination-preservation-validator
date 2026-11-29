"""Original destination preservation validator (pure simulation).

This package never opens sockets or establishes real connections.  It
models how redirects, proxy headers, socket options and routes affect
the original destination observed by each backend.
"""

from .models import (
    Endpoint,
    FiveTuple,
    RedirectRule,
    ProxyHop,
    Route,
    Response,
    Scenario,
)
from .validator import OriginalDestinationValidator, Report, Finding

__all__ = [
    "Endpoint",
    "FiveTuple",
    "RedirectRule",
    "ProxyHop",
    "Route",
    "Response",
    "Scenario",
    "OriginalDestinationValidator",
    "Report",
    "Finding",
]
