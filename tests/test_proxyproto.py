import unittest

from original_dst.proxyproto import (
    ProxyHeader,
    ProxyProtocolError,
    build,
    parse,
)


class TestProxyV1(unittest.TestCase):
    def test_roundtrip_ipv4(self):
        header = ProxyHeader(1, "PROXY", "ipv4", src_ip="192.0.2.1",
                             src_port=44324, dst_ip="198.51.100.9", dst_port=443)
        data = build(header)
        self.assertEqual(data, b"PROXY TCP4 192.0.2.1 198.51.100.9 44324 443\r\n")
        parsed, used = parse(data + b"payload")
        self.assertEqual(used, len(data))
        self.assertEqual(parsed.dst_ip, "198.51.100.9")
        self.assertEqual(parsed.dst_port, 443)
        self.assertEqual(parsed.src_port, 44324)

    def test_roundtrip_ipv6(self):
        header = ProxyHeader(1, "PROXY", "ipv6", src_ip="2001:db8::1",
                             src_port=1000, dst_ip="2001:db8::2", dst_port=8443)
        parsed, _ = parse(build(header))
        self.assertEqual(parsed.family, "ipv6")
        self.assertEqual(parsed.dst_ip, "2001:db8::2")

    def test_unknown(self):
        parsed, used = parse(b"PROXY UNKNOWN\r\n")
        self.assertTrue(parsed.is_unknown)
        self.assertEqual(used, len(b"PROXY UNKNOWN\r\n"))

    def test_malformed(self):
        with self.assertRaises(ProxyProtocolError):
            parse(b"PROXY TCP4 192.0.2.1\r\n")
        with self.assertRaises(ProxyProtocolError):
            parse(b"PROXY TCP9 1.1.1.1 2.2.2.2 1 2\r\n")
        with self.assertRaises(ProxyProtocolError):
            parse(b"GET / HTTP/1.1\r\n")


class TestProxyV2(unittest.TestCase):
    def test_roundtrip_ipv4(self):
        header = ProxyHeader(2, "PROXY", "ipv4", src_ip="192.0.2.1",
                             src_port=44324, dst_ip="198.51.100.9", dst_port=443)
        parsed, used = parse(build(header))
        self.assertEqual(used, 16 + 12)
        self.assertEqual(parsed.version, 2)
        self.assertEqual(parsed.src_ip, "192.0.2.1")
        self.assertEqual(parsed.dst_port, 443)

    def test_roundtrip_ipv6(self):
        header = ProxyHeader(2, "PROXY", "ipv6", src_ip="2001:db8::1",
                             src_port=5000, dst_ip="2001:db8::2", dst_port=443)
        parsed, used = parse(build(header))
        self.assertEqual(used, 16 + 36)
        self.assertEqual(parsed.family, "ipv6")
        self.assertEqual(parsed.dst_ip, "2001:db8::2")

    def test_local_command(self):
        header = ProxyHeader(2, "LOCAL", "unknown")
        parsed, _ = parse(build(header))
        self.assertEqual(parsed.command, "LOCAL")

    def test_truncated(self):
        header = ProxyHeader(2, "PROXY", "ipv4", src_ip="192.0.2.1",
                             src_port=1, dst_ip="198.51.100.9", dst_port=2)
        with self.assertRaises(ProxyProtocolError):
            parse(build(header)[:20])


if __name__ == "__main__":
    unittest.main()
