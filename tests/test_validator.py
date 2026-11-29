import unittest

from original_dst import (
    Endpoint,
    FiveTuple,
    OriginalDestinationValidator,
    ProxyHop,
    RedirectRule,
    Response,
    Route,
    Scenario,
)


def codes(report):
    return [f.code for f in report.findings]


def base_scenario(**kw):
    args = dict(
        five_tuple=FiveTuple("tcp", "192.0.2.10", 51000, "198.51.100.20", 443),
        backends={"web": ProxyHop("web")},
        routes=[Route("198.51.100.0/24", 443, "web")],
    )
    args.update(kw)
    return Scenario(**args)


class TestDirectConnection(unittest.TestCase):
    def test_no_redirect_no_proxy_is_clean(self):
        report = OriginalDestinationValidator().validate(base_scenario())
        self.assertTrue(report.ok, report.findings)
        self.assertEqual(report.lost_fields, [])
        obs = report.backend_observations["web"]
        self.assertEqual(obs.original_dst, Endpoint("198.51.100.20", 443))
        self.assertEqual(obs.client_src, Endpoint("192.0.2.10", 51000))


class TestRedirectAndSocketOption(unittest.TestCase):
    def test_port_rewrite_recovered_by_sockopt(self):
        scenario = base_scenario(
            redirects=[RedirectRule("r1", "REDIRECT", dst_port=443, to_port=15001)],
            backends={"web": ProxyHop("web", queries_original_dst=True)},
        )
        report = OriginalDestinationValidator().validate(scenario)
        self.assertEqual(report.rewritten_dst, Endpoint("198.51.100.20", 15001))
        self.assertEqual(report.applied_redirects, ["r1"])
        # REDIRECT is transparent: the peer is still the real client.
        self.assertEqual(report.lost_fields, [])
        obs = report.backend_observations["web"]
        self.assertEqual(obs.original_dst, Endpoint("198.51.100.20", 443))
        self.assertEqual(obs.recovered_via, "socket_option")
        self.assertNotIn("dst_port", obs.lost_fields)

    def test_port_rewrite_without_recovery_loses_port(self):
        scenario = base_scenario(
            redirects=[RedirectRule("r1", "REDIRECT", dst_port=443, to_port=15001)],
        )
        report = OriginalDestinationValidator().validate(scenario)
        self.assertIn("dst_port", report.lost_fields)
        self.assertIn("LOST_FIELD", codes(report))

    def test_ipv6_requires_ipv6_sockopt(self):
        scenario = base_scenario(
            five_tuple=FiveTuple("tcp", "2001:db8::10", 51000, "2001:db8::20", 443),
            redirects=[RedirectRule("r6", "TPROXY", to_ip="2001:db8::1",
                                    to_port=15001)],
            backends={"web": ProxyHop("web", queries_original_dst=True,
                                      original_dst_option="SO_ORIGINAL_DST")},
            routes=[Route("2001:db8::/64", 443, "web")],
        )
        report = OriginalDestinationValidator().validate(scenario)
        self.assertIn("SOCKOPT_FAMILY_MISMATCH", codes(report))
        self.assertIn("dst_port", report.lost_fields)

    def test_sockopt_without_redirect_is_unavailable(self):
        scenario = base_scenario(
            backends={"web": ProxyHop("web", queries_original_dst=True)},
        )
        report = OriginalDestinationValidator().validate(scenario)
        self.assertIn("SOCKOPT_UNAVAILABLE", codes(report))


class TestProxyChain(unittest.TestCase):
    def _chain(self, version):
        return [
            ProxyHop("edge", listen_ip="192.0.2.1", listen_port=15001,
                     emits_proxy_protocol=version,
                     accepts_proxy_protocol=False,
                     queries_original_dst=True),
            ProxyHop("mid", listen_ip="192.0.2.2", listen_port=15002,
                     emits_proxy_protocol=version,
                     accepts_proxy_protocol=True,
                     trusted_sources=("192.0.2.0/24", "10.0.0.0/8")),
            ProxyHop("inner", listen_ip="192.0.2.3", listen_port=15003,
                     emits_proxy_protocol=version,
                     accepts_proxy_protocol=True,
                     trusted_sources=("192.0.2.0/24", "10.0.0.0/8")),
        ]

    def test_multi_hop_chain_preserves_original_dst(self):
        for version in ("v1", "v2"):
            scenario = base_scenario(
                redirects=[RedirectRule("r1", "REDIRECT", dst_port=443,
                                        to_port=15001)],
                hops=self._chain(version),
                backends={"web": ProxyHop(
                    "web", accepts_proxy_protocol=True,
                    trusted_sources=("192.0.2.0/24", "10.0.0.0/8"))},
            )
            # edge trusts the client connection's conntrack via sockopt,
            # then forwards via PROXY headers.
            report = OriginalDestinationValidator().validate(scenario)
            self.assertEqual(report.lost_fields, [],
                             (version, [str(f) for f in report.findings]))
            obs = report.backend_observations["web"]
            self.assertEqual(obs.original_dst, Endpoint("198.51.100.20", 443))
            self.assertEqual(obs.client_src, Endpoint("192.0.2.10", 51000))
            self.assertEqual(obs.recovered_via, "proxy_protocol")

    def test_spoofed_client_header_is_flagged(self):
        spoofed = b"PROXY TCP4 203.0.113.99 10.9.9.9 1111 443\r\n"
        scenario = base_scenario(
            client_proxy_header=spoofed,
            backends={"web": ProxyHop("web", accepts_proxy_protocol=True,
                                      trusted_sources=("10.0.0.0/8",))},
        )
        report = OriginalDestinationValidator().validate(scenario)
        self.assertIn("HEADER_SPOOF", codes(report))
        spoof = [f for f in report.findings if f.code == "HEADER_SPOOF"][0]
        self.assertEqual(spoof.severity, "critical")
        # The spoofed destination is adopted by the trusting backend.
        obs = report.backend_observations["web"]
        self.assertEqual(obs.original_dst, Endpoint("10.9.9.9", 443))
        self.assertIn("dst_ip", report.lost_fields)

    def test_trusted_header_not_flagged(self):
        header = b"PROXY TCP4 192.0.2.10 198.51.100.20 51000 443\r\n"
        scenario = base_scenario(
            client_proxy_header=header,
            backends={"web": ProxyHop("web", accepts_proxy_protocol=True,
                                      trusted_sources=("192.0.2.0/24",))},
        )
        report = OriginalDestinationValidator().validate(scenario)
        self.assertNotIn("HEADER_SPOOF", codes(report))
        self.assertEqual(report.lost_fields, [])

    def test_malformed_client_header(self):
        scenario = base_scenario(client_proxy_header=b"PROXY GARBAGE\r\n")
        report = OriginalDestinationValidator().validate(scenario)
        self.assertIn("MALFORMED_HEADER", codes(report))

    def test_unexpected_header_corrupts_payload(self):
        scenario = base_scenario(
            client_proxy_header=b"PROXY TCP4 192.0.2.10 198.51.100.20 1 443\r\n",
            backends={"web": ProxyHop("web", accepts_proxy_protocol=False)},
        )
        report = OriginalDestinationValidator().validate(scenario)
        self.assertIn("UNEXPECTED_HEADER", codes(report))

    def test_mechanism_mismatch_between_hops(self):
        # edge recovers the real dst via sockopt; the backend instead
        # honours a spoofed header -> the two mechanisms disagree.
        spoofed = b"PROXY TCP4 203.0.113.99 10.9.9.9 1111 443\r\n"
        scenario = base_scenario(
            redirects=[RedirectRule("r1", "REDIRECT", dst_port=443,
                                    to_port=15001)],
            client_proxy_header=spoofed,
            hops=[ProxyHop("edge", listen_port=15001,
                           accepts_proxy_protocol=True,
                           trusted_sources=("10.0.0.0/8",),
                           queries_original_dst=True)],
            backends={"web": ProxyHop("web", accepts_proxy_protocol=True,
                                      trusted_sources=("10.0.0.0/8",))},
        )
        report = OriginalDestinationValidator().validate(scenario)
        self.assertIn("MECHANISM_MISMATCH", codes(report))


class TestRouting(unittest.TestCase):
    def test_wrong_route_after_port_rewrite(self):
        scenario = base_scenario(
            redirects=[RedirectRule("r1", "REDIRECT", dst_port=443,
                                    to_port=8443)],
            backends={"web": ProxyHop("web"), "admin": ProxyHop("admin")},
            routes=[
                Route("198.51.100.0/24", 443, "web"),
                Route("198.51.100.0/24", 8443, "admin"),
            ],
        )
        report = OriginalDestinationValidator().validate(scenario)
        self.assertEqual(report.actual_backend, "admin")
        self.assertEqual(report.expected_backend, "web")
        self.assertIn("WRONG_ROUTE", codes(report))
        self.assertTrue(report.wrong_routes)

    def test_route_restored_when_sockopt_recovers(self):
        scenario = base_scenario(
            redirects=[RedirectRule("r1", "REDIRECT", dst_port=443,
                                    to_port=8443)],
            hops=[ProxyHop("edge", listen_port=8443,
                           queries_original_dst=True)],
            backends={"web": ProxyHop("web"), "admin": ProxyHop("admin")},
            routes=[
                Route("198.51.100.0/24", 443, "web"),
                Route("198.51.100.0/24", 8443, "admin"),
            ],
        )
        report = OriginalDestinationValidator().validate(scenario)
        self.assertEqual(report.actual_backend, "web")
        self.assertNotIn("WRONG_ROUTE", codes(report))

    def test_port_conflict_between_routes(self):
        scenario = base_scenario(
            backends={"web": ProxyHop("web"), "admin": ProxyHop("admin")},
            routes=[
                Route("198.51.100.0/24", 443, "web"),
                Route("198.51.100.0/24", 443, "admin"),
            ],
        )
        report = OriginalDestinationValidator().validate(scenario)
        self.assertIn("PORT_CONFLICT", codes(report))

    def test_redirect_port_collides_with_listener(self):
        scenario = base_scenario(
            redirects=[RedirectRule("r1", "REDIRECT", dst_port=443,
                                    to_port=15002)],
            hops=[ProxyHop("edge", listen_port=15002),
                  ProxyHop("mid", listen_port=15002)],
        )
        report = OriginalDestinationValidator().validate(scenario)
        self.assertIn("PORT_CONFLICT", codes(report))

    def test_chain_break_on_listen_mismatch(self):
        scenario = base_scenario(
            redirects=[RedirectRule("r1", "REDIRECT", dst_port=443,
                                    to_port=15001)],
            hops=[ProxyHop("edge", listen_port=9999)],
        )
        report = OriginalDestinationValidator().validate(scenario)
        self.assertIn("CHAIN_BREAK", codes(report))


class TestReturnPath(unittest.TestCase):
    def test_response_from_rewritten_dst_is_inconsistent(self):
        scenario = base_scenario(
            redirects=[RedirectRule("r1", "REDIRECT", dst_port=443,
                                    to_port=15001)],
            responses=[Response(
                "web",
                src=Endpoint("198.51.100.20", 15001),
                dst=Endpoint("192.0.2.10", 51000),
            )],
        )
        report = OriginalDestinationValidator().validate(scenario)
        self.assertIn("RETURN_ROUTE_INCONSISTENT", codes(report))

    def test_response_from_original_dst_is_consistent(self):
        scenario = base_scenario(
            responses=[Response(
                "web",
                src=Endpoint("198.51.100.20", 443),
                dst=Endpoint("192.0.2.10", 51000),
            )],
        )
        report = OriginalDestinationValidator().validate(scenario)
        self.assertNotIn("RETURN_ROUTE_INCONSISTENT", codes(report))


class TestRepairOrder(unittest.TestCase):
    def test_spoof_fix_comes_before_route_fix(self):
        spoofed = b"PROXY TCP4 203.0.113.99 10.9.9.9 1111 443\r\n"
        scenario = base_scenario(
            redirects=[RedirectRule("r1", "REDIRECT", dst_port=443,
                                    to_port=8443)],
            client_proxy_header=spoofed,
            backends={"web": ProxyHop("web", accepts_proxy_protocol=True),
                      "admin": ProxyHop("admin")},
            routes=[
                Route("198.51.100.0/24", 443, "web"),
                Route("198.51.100.0/24", 8443, "admin"),
            ],
        )
        report = OriginalDestinationValidator().validate(scenario)
        self.assertTrue(report.repair_order)
        text = "\n".join(report.repair_order)
        spoof_at = text.index("trusted_sources")
        route_at = text.index("route lookup")
        self.assertLess(spoof_at, route_at)
        # Numbered steps.
        self.assertTrue(report.repair_order[0].startswith("1. "))


if __name__ == "__main__":
    unittest.main()
