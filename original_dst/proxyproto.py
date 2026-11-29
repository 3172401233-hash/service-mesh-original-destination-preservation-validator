"""PROXY protocol v1/v2 parsing and serialisation (pure functions).

Only byte manipulation -- nothing here touches a real socket.
"""

import struct
from dataclasses import dataclass
from ipaddress import IPv4Address, IPv6Address
from typing import Optional, Tuple

V2_SIGNATURE = b"\r\n\r\n\x00\r\nQUIT\n"

V2_CMD_LOCAL = 0x20
V2_CMD_PROXY = 0x21

V2_FAM_TCP4 = 0x11
V2_FAM_UDP4 = 0x12
V2_FAM_TCP6 = 0x21
V2_FAM_UDP6 = 0x22


class ProxyProtocolError(ValueError):
    """Raised when a PROXY protocol header is malformed."""


@dataclass
class ProxyHeader:
    """A parsed (or to-be-emitted) PROXY protocol header."""

    version: int  # 1 or 2
    command: str  # "PROXY" or "LOCAL"
    family: str  # "ipv4" | "ipv6" | "unknown"
    protocol: str = "tcp"
    src_ip: Optional[str] = None
    src_port: Optional[int] = None
    dst_ip: Optional[str] = None
    dst_port: Optional[int] = None

    @property
    def is_unknown(self):
        return self.family == "unknown" or self.src_ip is None


def parse(data):
    # type: (bytes) -> Tuple[ProxyHeader, int]
    """Parse one PROXY header from ``data``.

    Returns (header, consumed_bytes).  Raises ProxyProtocolError when the
    bytes are neither a valid v1 nor a valid v2 header.
    """
    if data.startswith(V2_SIGNATURE):
        return _parse_v2(data)
    if data.startswith(b"PROXY"):
        return _parse_v1(data)
    raise ProxyProtocolError("not a PROXY protocol header")


def _parse_v1(data):
    # type: (bytes) -> Tuple[ProxyHeader, int]
    end = data.find(b"\r\n")
    if end < 0:
        raise ProxyProtocolError("v1 header missing CRLF terminator")
    line = data[:end].decode("ascii", "replace")
    parts = line.split(" ")
    if len(parts) == 2 and parts[1] == "UNKNOWN":
        return ProxyHeader(1, "PROXY", "unknown"), end + 2
    if len(parts) != 6:
        raise ProxyProtocolError("v1 header needs 6 fields, got %d" % len(parts))
    _, proto, src_ip, dst_ip, src_port, dst_port = parts
    if proto in ("TCP4", "UDP4"):
        family = "ipv4"
        IPv4Address(src_ip)
        IPv4Address(dst_ip)
    elif proto in ("TCP6", "UDP6"):
        family = "ipv6"
        IPv6Address(src_ip)
        IPv6Address(dst_ip)
    else:
        raise ProxyProtocolError("unknown v1 transport: %s" % proto)
    header = ProxyHeader(
        version=1,
        command="PROXY",
        family=family,
        protocol="udp" if proto.startswith("UDP") else "tcp",
        src_ip=src_ip,
        src_port=_port(src_port),
        dst_ip=dst_ip,
        dst_port=_port(dst_port),
    )
    return header, end + 2


def _port(text):
    value = int(text)
    if not 0 <= value <= 65535:
        raise ProxyProtocolError("port out of range: %d" % value)
    return value


def _parse_v2(data):
    # type: (bytes) -> Tuple[ProxyHeader, int]
    if len(data) < 16:
        raise ProxyProtocolError("v2 header truncated")
    ver_cmd, fam_proto, length = struct.unpack("!BBH", data[12:16])
    if ver_cmd >> 4 != 0x2:
        raise ProxyProtocolError("bad v2 version nibble")
    command = "LOCAL" if ver_cmd == V2_CMD_LOCAL else "PROXY"
    total = 16 + length
    if len(data) < total:
        raise ProxyProtocolError("v2 address block truncated")
    body = data[16:total]
    if fam_proto in (V2_FAM_TCP4, V2_FAM_UDP4):
        if length < 12:
            raise ProxyProtocolError("v2 IPv4 block too short")
        src_ip = str(IPv4Address(body[0:4]))
        dst_ip = str(IPv4Address(body[4:8]))
        src_port, dst_port = struct.unpack("!HH", body[8:12])
        family = "ipv4"
    elif fam_proto in (V2_FAM_TCP6, V2_FAM_UDP6):
        if length < 36:
            raise ProxyProtocolError("v2 IPv6 block too short")
        src_ip = str(IPv6Address(body[0:16]))
        dst_ip = str(IPv6Address(body[16:32]))
        src_port, dst_port = struct.unpack("!HH", body[32:36])
        family = "ipv6"
    else:
        return ProxyHeader(2, command, "unknown"), total
    protocol = "udp" if fam_proto in (V2_FAM_UDP4, V2_FAM_UDP6) else "tcp"
    header = ProxyHeader(
        version=2,
        command=command,
        family=family,
        protocol=protocol,
        src_ip=src_ip,
        src_port=src_port,
        dst_ip=dst_ip,
        dst_port=dst_port,
    )
    return header, total


def build(header):
    # type: (ProxyHeader) -> bytes
    """Serialise ``header`` according to its ``version``."""
    if header.version == 1:
        return build_v1(header)
    if header.version == 2:
        return build_v2(header)
    raise ProxyProtocolError("unsupported version: %r" % header.version)


def build_v1(header):
    # type: (ProxyHeader) -> bytes
    if header.is_unknown:
        return b"PROXY UNKNOWN\r\n"
    proto = ("UDP" if header.protocol == "udp" else "TCP") + (
        "4" if header.family == "ipv4" else "6"
    )
    line = "PROXY %s %s %s %d %d\r\n" % (
        proto,
        header.src_ip,
        header.dst_ip,
        header.src_port,
        header.dst_port,
    )
    return line.encode("ascii")


def build_v2(header):
    # type: (ProxyHeader) -> bytes
    ver_cmd = V2_CMD_LOCAL if header.command == "LOCAL" else V2_CMD_PROXY
    if header.is_unknown:
        return V2_SIGNATURE + struct.pack("!BBH", ver_cmd, 0x00, 0)
    if header.family == "ipv4":
        fam_proto = V2_FAM_UDP4 if header.protocol == "udp" else V2_FAM_TCP4
        body = IPv4Address(header.src_ip).packed + IPv4Address(header.dst_ip).packed
        body += struct.pack("!HH", header.src_port, header.dst_port)
    else:
        fam_proto = V2_FAM_UDP6 if header.protocol == "udp" else V2_FAM_TCP6
        body = IPv6Address(header.src_ip).packed + IPv6Address(header.dst_ip).packed
        body += struct.pack("!HH", header.src_port, header.dst_port)
    return V2_SIGNATURE + struct.pack("!BBH", ver_cmd, fam_proto, len(body)) + body
