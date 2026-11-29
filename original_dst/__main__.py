"""Demo: validate a small scenario end to end (no real connections)."""

from .models import (
    Endpoint,
    FiveTuple,
    ProxyHop,
    RedirectRule,
    Response,
    Route,
    Scenario,
)
from .validator import OriginalDestinationValidator


def build_demo_scenario():
    return Scenario(
        five_tuple=FiveTuple("tcp", "192.0.2.10", 51000, "198.51.100.20", 443),
        redirects=[RedirectRule("r1", "REDIRECT", dst_port=443, to_port=15001)],
        hops=[
            ProxyHop("edge", listen_ip="192.0.2.1", listen_port=15001,
                     emits_proxy_protocol="v2", queries_original_dst=True),
            ProxyHop("inner", listen_ip="192.0.2.2", listen_port=15002,
                     emits_proxy_protocol="v2", accepts_proxy_protocol=True,
                     trusted_sources=("192.0.2.0/24",)),
        ],
        backends={"web": ProxyHop("web", accepts_proxy_protocol=True,
                                  trusted_sources=("192.0.2.0/24",))},
        routes=[Route("198.51.100.0/24", 443, "web")],
        responses=[Response("web",
                            src=Endpoint("198.51.100.20", 443),
                            dst=Endpoint("192.0.2.10", 51000))],
    )


def main():
    report = OriginalDestinationValidator().validate(build_demo_scenario())
    print("original dst :", report.original_dst)
    print("rewritten dst:", report.rewritten_dst,
          "(redirects: %s)" % ", ".join(report.applied_redirects))
    print("backend      :", report.actual_backend,
          "(expected: %s)" % report.expected_backend)
    for name, obs in report.backend_observations.items():
        print("backend %r sees original dst %s, client %s (via %s)"
              % (name, obs.original_dst, obs.client_src, obs.recovered_via))
    print("lost fields  :", report.lost_fields or "none")
    print("wrong routes :", report.wrong_routes or "none")
    print("findings     :")
    for finding in report.findings:
        print("  -", finding)
    print("repair order :")
    for step in report.repair_order or ["  (nothing to fix)"]:
        print(" ", step)


if __name__ == "__main__":
    main()
