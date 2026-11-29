"""Original destination validator.

Simulates the path of one connection through redirect rules, a chain of
proxy hops, route lookup and the backend, and reports which fields of
the original destination each backend actually observes, which routes
go wrong, and in which order the problems should be fixed.

This is a pure computation: no sockets, no packets, no connections.
"""

from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

from .models import (
    Endpoint,
    ProxyHop,
    RedirectRule,
    Scenario,
    family_of,
)
from .proxyproto import (
    ProxyHeader,
    ProxyProtocolError,
    build as build_proxy_header,
    parse as parse_proxy_header,
)

# Socket option required to recover the original destination, per family.
_REQUIRED_SOCKOPT = {
    "ipv4": "SO_ORIGINAL_DST",
    "ipv6": "IP6T_SO_ORIGINAL_DST",
}

# Lower number == fix earlier.  Trust boundary first (spoofed headers
# poison everything downstream), then recovery mechanism, then redirect
# and chain wiring, then routing, then return path.
_REPAIR_PRIORITY = {
    "HEADER_SPOOF": 10,
    "MALFORMED_HEADER": 10,
    "UNEXPECTED_HEADER": 20,
    "SOCKOPT_FAMILY_MISMATCH": 30,
    "SOCKOPT_UNAVAILABLE": 30,
    "MECHANISM_MISMATCH": 35,
    "CHAIN_BREAK": 40,
    "PORT_CONFLICT": 45,
    "WRONG_ROUTE": 50,
    "LOST_FIELD": 55,
    "RETURN_ROUTE_INCONSISTENT": 60,
}

_SEVERITY = {
    "HEADER_SPOOF": "critical",
    "MALFORMED_HEADER": "high",
    "UNEXPECTED_HEADER": "medium",
    "SOCKOPT_FAMILY_MISMATCH": "high",
    "SOCKOPT_UNAVAILABLE": "high",
    "MECHANISM_MISMATCH": "high",
    "CHAIN_BREAK": "critical",
    "PORT_CONFLICT": "high",
    "WRONG_ROUTE": "critical",
    "LOST_FIELD": "high",
    "RETURN_ROUTE_INCONSISTENT": "high",
}


@dataclass
class Finding:
    code: str
    message: str
    hop: Optional[str] = None
    severity: str = "medium"

    def __str__(self):
        where = "[%s] " % self.hop if self.hop else ""
        return "%s %s(%s)" % (where, self.message, self.code)


@dataclass
class ObservedDestination:
    """What one backend ends up believing about the connection."""

    backend: str
    original_dst: Optional[Endpoint]
    client_src: Optional[Endpoint]
    recovered_via: Optional[str]  # "proxy_protocol" | "socket_option" | None
    lost_fields: List[str] = field(default_factory=list)


@dataclass
class Report:
    original_dst: Endpoint
    rewritten_dst: Endpoint
    applied_redirects: List[str]
    backend_observations: Dict[str, ObservedDestination]
    actual_backend: Optional[str]
    expected_backend: Optional[str]
    lost_fields: List[str]
    wrong_routes: List[str]
    findings: List[Finding]
    repair_order: List[str]

    @property
    def ok(self):
        return not self.findings


class _HopView(object):
    """Per-hop knowledge accumulated while walking the chain."""

    def __init__(self, hop):
        self.hop = hop
        self.header_dst = None  # type: Optional[Endpoint]
        self.sockopt_dst = None  # type: Optional[Endpoint]
        self.recovered_dst = None  # type: Optional[Endpoint]
        self.recovered_via = None  # type: Optional[str]


class OriginalDestinationValidator(object):
    """Validates original-destination preservation for one scenario."""

    def validate(self, scenario):
        # type: (Scenario) -> Report
        findings = []  # type: List[Finding]
        five = scenario.five_tuple
        original_dst = five.destination
        client = five.source

        # 1. Redirects -------------------------------------------------
        current = original_dst
        applied = []  # type: List[str]
        conntrack_original = None  # type: Optional[Endpoint]
        for rule in scenario.redirects:
            if rule.matches(current.ip, current.port, five.protocol):
                current = rule.rewrite(current)
                applied.append(rule.name)
                conntrack_original = original_dst
        self._check_port_conflicts(scenario, findings)

        # 2. Walk the proxy chain --------------------------------------
        views = []  # type: List[_HopView]
        pending = None  # type: Optional[Tuple[ProxyHeader, str]]
        if scenario.client_proxy_header is not None:
            header = self._parse_client_header(scenario, findings)
            if header is not None:
                pending = (header, client.ip)

        for index, hop in enumerate(scenario.hops):
            view = _HopView(hop)
            views.append(view)
            if index == 0:
                # Only the first hop is reachable directly from the
                # redirect stage; later hops are dialled by their
                # predecessor, which targets their listen endpoint.
                if hop.listen_port and hop.listen_port != current.port:
                    findings.append(self._finding(
                        "CHAIN_BREAK", hop.name,
                        "first hop listens on port %d but the redirect "
                        "stage delivers %s" % (hop.listen_port, current),
                    ))
            else:
                current = Endpoint(hop.listen_ip, hop.listen_port)
            pending = self._consume_header(hop, pending, view, findings)
            self._query_sockopt(hop, conntrack_original, five.family, view, findings)
            view.known_client = client
            if view.recovered_dst is None:
                view.recovered_dst = current
            if hop.emits_proxy_protocol:
                pending = (self._emit_header(hop, view, client), hop.listen_ip)

        # 3. Backend observation (needed before final route lookup: a
        # backend may recover the original destination itself) ----------
        observations = {}  # type: Dict[str, ObservedDestination]
        backend_views = []  # type: List[_HopView]
        for name, backend in scenario.backends.items():
            observations[name] = self._observe_backend(
                name, backend, pending, conntrack_original, five.family,
                current, original_dst, client, findings,
                direct=not scenario.hops,
                view_sink=backend_views,
            )
        self._check_mechanism_mismatch(views, backend_views, findings)

        # 4. Route lookup ----------------------------------------------
        routing_dst = views[-1].recovered_dst if views else current
        candidates = [routing_dst] + [
            obs.original_dst for obs in observations.values()
            if obs.original_dst is not None
        ]
        actual_backend = None
        for candidate in candidates:
            actual_backend = self._lookup(scenario, candidate)
            if actual_backend is not None:
                routing_dst = candidate
                break
        expected_backend = scenario.expected_backend
        if expected_backend is None:
            expected_backend = self._lookup(scenario, original_dst)
        wrong_routes = []  # type: List[str]
        if actual_backend != expected_backend:
            wrong_routes.append(
                "routed to %r via %s, expected %r via %s"
                % (actual_backend, routing_dst, expected_backend, original_dst)
            )
            findings.append(self._finding(
                "WRONG_ROUTE", None,
                "connection lands on backend %r but original destination "
                "%s routes to %r" % (actual_backend, original_dst, expected_backend),
            ))

        # 5. Lost fields ------------------------------------------------
        lost_fields = []  # type: List[str]
        observed = observations.get(actual_backend) if actual_backend else None
        if observed is not None:
            lost_fields = list(observed.lost_fields)
        else:
            # No route matched: the receiver still gets the rewritten
            # destination, so anything the rewrite changed is lost.
            if current.ip != original_dst.ip:
                lost_fields.append("dst_ip")
            if current.port != original_dst.port:
                lost_fields.append("dst_port")
            if scenario.hops:
                lost_fields.extend(["src_ip", "src_port"])
        for lost in lost_fields:
            findings.append(self._finding(
                "LOST_FIELD", actual_backend,
                "backend %r cannot see original %s" % (actual_backend, lost),
            ))

        # 6. Return path -------------------------------------------------
        self._check_responses(scenario, original_dst, client, findings)

        return Report(
            original_dst=original_dst,
            rewritten_dst=current,
            applied_redirects=applied,
            backend_observations=observations,
            actual_backend=actual_backend,
            expected_backend=expected_backend,
            lost_fields=lost_fields,
            wrong_routes=wrong_routes,
            findings=findings,
            repair_order=self._repair_order(findings),
        )

    # -- helpers ------------------------------------------------------

    def _finding(self, code, hop, message):
        return Finding(
            code=code,
            hop=hop,
            message=message,
            severity=_SEVERITY.get(code, "medium"),
        )

    def _parse_client_header(self, scenario, findings):
        try:
            header, _ = parse_proxy_header(scenario.client_proxy_header)
            return header
        except ProxyProtocolError as exc:
            findings.append(self._finding(
                "MALFORMED_HEADER", None,
                "client-sent PROXY header is malformed: %s" % exc,
            ))
            return None

    def _consume_header(self, hop, pending, view, findings):
        # type: (ProxyHop, Optional[Tuple[ProxyHeader, str]], _HopView, List[Finding]) -> Optional[Tuple[ProxyHeader, str]]
        """Apply a pending PROXY header at ``hop``; returns leftover."""
        if pending is None:
            return None
        header, source = pending
        if not hop.accepts_proxy_protocol:
            findings.append(self._finding(
                "UNEXPECTED_HEADER", hop.name,
                "PROXY header from %s arrives but hop does not accept it; "
                "bytes will corrupt the payload" % source,
            ))
            return None
        if not hop.trusts(source):
            findings.append(self._finding(
                "HEADER_SPOOF", hop.name,
                "PROXY header from untrusted source %s claims %s:%s -> "
                "%s:%s and would be honoured"
                % (source, header.src_ip, header.src_port,
                   header.dst_ip, header.dst_port),
            ))
        if not header.is_unknown and header.dst_ip is not None:
            view.header_dst = Endpoint(header.dst_ip, header.dst_port)
            if view.recovered_dst is None:
                view.recovered_dst = view.header_dst
                view.recovered_via = "proxy_protocol"
        return None

    def _query_sockopt(self, hop, conntrack_original, family, view, findings):
        # type: (ProxyHop, Optional[Endpoint], str, _HopView, List[Finding]) -> None
        if not hop.queries_original_dst:
            return
        required = _REQUIRED_SOCKOPT[family]
        if hop.original_dst_option != required:
            findings.append(self._finding(
                "SOCKOPT_FAMILY_MISMATCH", hop.name,
                "%s connection requires %s but hop queries %s"
                % (family, required, hop.original_dst_option),
            ))
            return
        if conntrack_original is None:
            findings.append(self._finding(
                "SOCKOPT_UNAVAILABLE", hop.name,
                "no redirect rule matched, so %s has no original "
                "destination to return" % hop.original_dst_option,
            ))
            return
        view.sockopt_dst = conntrack_original
        if view.recovered_dst is None:
            view.recovered_dst = conntrack_original
            view.recovered_via = "socket_option"

    def _emit_header(self, hop, view, client):
        # type: (ProxyHop, _HopView, Endpoint) -> ProxyHeader
        version = 1 if hop.emits_proxy_protocol == "v1" else 2
        dst = view.recovered_dst
        header = ProxyHeader(
            version=version,
            command="PROXY",
            family=family_of(dst.ip),
            src_ip=client.ip,
            src_port=client.port,
            dst_ip=dst.ip,
            dst_port=dst.port,
        )
        build_proxy_header(header)  # validate it is serialisable
        return header

    def _lookup(self, scenario, endpoint):
        # type: (Scenario, Endpoint) -> Optional[str]
        best = None
        for route in scenario.routes:
            if not route.matches(endpoint):
                continue
            if best is None or route.prefixlen > best.prefixlen:
                best = route
        return best.backend if best else None

    def _observe_backend(self, name, backend, pending, conntrack_original,
                         family, current, original_dst, client, findings,
                         direct=False, view_sink=None):
        view = _HopView(backend)
        if view_sink is not None:
            view_sink.append(view)
        self._consume_header(backend, pending, view, findings)
        self._query_sockopt(backend, conntrack_original, family, view, findings)
        # Without any recovery mechanism the backend believes the
        # (possibly rewritten) destination it was called with.
        observed_dst = view.recovered_dst if view.recovered_dst else current
        lost = []  # type: List[str]
        if observed_dst.ip != original_dst.ip:
            lost.append("dst_ip")
        if observed_dst.port != original_dst.port:
            lost.append("dst_port")
        # The peer address is the real client only for direct connections
        # or when a trusted PROXY header carried it through the chain.
        if view.recovered_via == "proxy_protocol" or direct:
            observed_client = client
        else:
            observed_client = None
        if observed_client is None:
            lost.extend(["src_ip", "src_port"])
        return ObservedDestination(
            backend=name,
            original_dst=observed_dst,
            client_src=observed_client,
            recovered_via=view.recovered_via,
            lost_fields=lost,
        )

    def _check_mechanism_mismatch(self, views, backend_views, findings):
        recovered = {"proxy_protocol": set(), "socket_option": set()}
        for view in list(views) + list(backend_views):
            if view.header_dst is not None:
                recovered["proxy_protocol"].add(
                    (view.header_dst.ip, view.header_dst.port))
            if view.sockopt_dst is not None:
                recovered["socket_option"].add(
                    (view.sockopt_dst.ip, view.sockopt_dst.port))
        proxy_dsts = recovered["proxy_protocol"]
        sockopt_dsts = recovered["socket_option"]
        if proxy_dsts and sockopt_dsts and proxy_dsts != sockopt_dsts:
            findings.append(self._finding(
                "MECHANISM_MISMATCH", None,
                "PROXY protocol recovery sees %s but socket option "
                "recovery sees %s; return routing becomes inconsistent"
                % (sorted(proxy_dsts), sorted(sockopt_dsts)),
            ))

    def _check_port_conflicts(self, scenario, findings):
        seen = {}  # type: Dict[Tuple[str, int], str]
        for route in scenario.routes:
            key = (route.prefix, route.port)
            owner = seen.get(key)
            if owner is not None and owner != route.backend:
                findings.append(self._finding(
                    "PORT_CONFLICT", None,
                    "routes for %s port %d point to both %r and %r"
                    % (route.prefix, route.port, owner, route.backend),
                ))
            seen[key] = route.backend
        listen = {}  # type: Dict[int, str]
        for hop in scenario.hops:
            if hop.listen_port in listen and listen[hop.listen_port] != hop.name:
                findings.append(self._finding(
                    "PORT_CONFLICT", hop.name,
                    "listen port %d shared with hop %r"
                    % (hop.listen_port, listen[hop.listen_port]),
                ))
            listen[hop.listen_port] = hop.name

    def _check_responses(self, scenario, original_dst, client, findings):
        for response in scenario.responses:
            if response.src != original_dst:
                findings.append(self._finding(
                    "RETURN_ROUTE_INCONSISTENT", response.backend,
                    "response leaves from %s but reverse path expects the "
                    "original destination %s; client %s cannot match it"
                    % (response.src, original_dst, client),
                ))
            if response.dst != client:
                findings.append(self._finding(
                    "RETURN_ROUTE_INCONSISTENT", response.backend,
                    "response targets %s instead of the original client %s"
                    % (response.dst, client),
                ))

    def _repair_order(self, findings):
        ordered = sorted(
            findings,
            key=lambda f: (_REPAIR_PRIORITY.get(f.code, 99), f.hop or ""),
        )
        steps = []
        for index, finding in enumerate(ordered, 1):
            steps.append("%d. %s" % (index, self._fix_hint(finding)))
        return steps

    def _fix_hint(self, finding):
        where = " on hop %r" % finding.hop if finding.hop else ""
        hints = {
            "HEADER_SPOOF": "restrict trusted_sources%s so only known "
                            "proxies may present PROXY headers",
            "MALFORMED_HEADER": "reject malformed PROXY headers at the "
                                "first hop%s before parsing payload",
            "UNEXPECTED_HEADER": "enable PROXY header parsing%s or stop "
                                 "the previous hop from emitting it",
            "SOCKOPT_FAMILY_MISMATCH": "query the correct socket option%s "
                                       "(SO_ORIGINAL_DST for IPv4, "
                                       "IP6T_SO_ORIGINAL_DST for IPv6)",
            "SOCKOPT_UNAVAILABLE": "add a matching REDIRECT/TPROXY rule so "
                                   "conntrack records the original "
                                   "destination%s",
            "MECHANISM_MISMATCH": "pick one recovery mechanism (PROXY "
                                  "protocol or socket option) for the "
                                  "whole chain",
            "CHAIN_BREAK": "align redirect target ports with hop listen "
                           "ports%s",
            "PORT_CONFLICT": "resolve the port collision%s before "
                             "re-routing traffic",
            "WRONG_ROUTE": "restore original-destination visibility so "
                           "route lookup uses the real destination",
            "LOST_FIELD": "recover the lost field%s via PROXY protocol or "
                          "the original-dst socket option",
            "RETURN_ROUTE_INCONSISTENT": "make the response source equal "
                                         "the original destination so "
                                         "reverse NAT can be undone",
        }
        hint = hints.get(finding.code, "investigate")
        if "%s" in hint:
            hint = hint % where
        return hint + " -- " + finding.message
