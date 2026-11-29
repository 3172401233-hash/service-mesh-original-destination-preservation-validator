"""Input models for the original destination validator.

Everything here is plain data describing a *simulated* connection path:
no sockets are opened and no traffic is generated.
"""

from dataclasses import dataclass, field
from ipaddress import ip_address, ip_network
from typing import Dict, List, Optional, Tuple


def family_of(ip):
    # type: (str) -> str
    return "ipv4" if ip_address(ip).version == 4 else "ipv6"


@dataclass(frozen=True)
class Endpoint:
    """An IP/port pair."""

    ip: str
    port: int

    @property
    def family(self):
        # type: () -> str
        return family_of(self.ip)

    def __str__(self):
        if self.family == "ipv6":
            return "[%s]:%d" % (self.ip, self.port)
        return "%s:%d" % (self.ip, self.port)


@dataclass(frozen=True)
class FiveTuple:
    """The connection five-tuple as seen on the wire before any redirect."""

    protocol: str  # "tcp" or "udp"
    src_ip: str
    src_port: int
    dst_ip: str
    dst_port: int

    @property
    def source(self):
        # type: () -> Endpoint
        return Endpoint(self.src_ip, self.src_port)

    @property
    def destination(self):
        # type: () -> Endpoint
        return Endpoint(self.dst_ip, self.dst_port)

    @property
    def family(self):
        # type: () -> str
        return family_of(self.dst_ip)


@dataclass
class RedirectRule:
    """A netfilter-style redirect applied in order.

    action:
      REDIRECT -- rewrite dst to the local stack on ``to_port``
      TPROXY   -- rewrite dst to ``to_ip:to_port`` keeping the packet local
      DNAT     -- rewrite dst to ``to_ip:to_port``
    All three keep a conntrack entry, so SO_ORIGINAL_DST can recover the
    original destination *if* the rule actually matched.
    """

    name: str
    action: str  # REDIRECT | TPROXY | DNAT
    protocol: str = "tcp"
    dst_prefix: Optional[str] = None  # match original dst network
    dst_port: Optional[int] = None  # match original dst port
    to_ip: Optional[str] = None  # required for TPROXY/DNAT
    to_port: Optional[int] = None  # required for REDIRECT/TPROXY/DNAT

    def matches(self, ip, port, protocol):
        # type: (str, int, str) -> bool
        if self.protocol != "any" and self.protocol != protocol:
            return False
        if self.dst_port is not None and self.dst_port != port:
            return False
        if self.dst_prefix is not None:
            if ip_address(ip) not in ip_network(self.dst_prefix):
                return False
        return True

    def rewrite(self, endpoint):
        # type: (Endpoint) -> Endpoint
        if self.action == "REDIRECT":
            return Endpoint(endpoint.ip, self.to_port or endpoint.port)
        if self.action in ("TPROXY", "DNAT"):
            return Endpoint(self.to_ip or endpoint.ip, self.to_port or endpoint.port)
        raise ValueError("unknown redirect action: %s" % self.action)


@dataclass
class ProxyHop:
    """One element of the proxy chain (a proxy or, finally, a backend).

    emits_proxy_protocol: None | "v1" | "v2" -- header sent to the next hop
    accepts_proxy_protocol: whether a received PROXY header is honoured
    trusted_sources: prefixes allowed to present a PROXY header; anything
        else presenting one is treated as spoofing
    queries_original_dst: whether the hop asks the kernel for SO_ORIGINAL_DST
    original_dst_option: the socket option used for that query
    """

    name: str
    listen_ip: str = "0.0.0.0"
    listen_port: int = 0
    emits_proxy_protocol: Optional[str] = None
    accepts_proxy_protocol: bool = False
    trusted_sources: Tuple[str, ...] = ()
    queries_original_dst: bool = False
    original_dst_option: str = "SO_ORIGINAL_DST"

    def trusts(self, ip):
        # type: (str) -> bool
        addr = ip_address(ip)
        return any(addr in ip_network(p) for p in self.trusted_sources)


@dataclass
class Route:
    """Maps a destination prefix+port to a backend name."""

    prefix: str
    port: int
    backend: str

    def matches(self, endpoint):
        # type: (Endpoint) -> bool
        if self.port != endpoint.port:
            return False
        return ip_address(endpoint.ip) in ip_network(self.prefix)

    @property
    def prefixlen(self):
        # type: () -> int
        return ip_network(self.prefix).prefixlen


@dataclass
class Response:
    """A simulated response leaving a backend.

    ``src`` is the address the response claims to come from.  For the
    return path to be consistent it must equal the *original* destination
    of the connection, otherwise reverse NAT cannot be undone.
    """

    backend: str
    src: Endpoint
    dst: Endpoint  # should be the original client


@dataclass
class Scenario:
    """Everything the validator needs for one simulated connection."""

    five_tuple: FiveTuple
    redirects: List[RedirectRule] = field(default_factory=list)
    hops: List[ProxyHop] = field(default_factory=list)
    backends: Dict[str, ProxyHop] = field(default_factory=dict)
    routes: List[Route] = field(default_factory=list)
    responses: List[Response] = field(default_factory=list)
    client_proxy_header: Optional[bytes] = None  # header injected by client
    expected_backend: Optional[str] = None
