import unittest

from ip_multitool.cli import (
    analyze_headers,
    build_subnet,
    build_phone,
    clean_domain,
    domain_candidates,
    extract_vcard_value,
    guess_device_type,
    normalize_privacy,
    normalize_http_url,
    normalize_mac,
    parse_ifconfig_netmask,
    parse_ports,
)


class ParsePortsTests(unittest.TestCase):
    def test_named_port_set(self):
        self.assertIn(443, parse_ports("web"))
        self.assertIn(3389, parse_ports("admin"))

    def test_range_and_list(self):
        self.assertEqual(parse_ports("80,443,8000-8002"), [80, 443, 8000, 8001, 8002])


class VcardTests(unittest.TestCase):
    def test_extract_string_value(self):
        vcard = ["vcard", [["fn", {}, "text", "Example Org"]]]
        self.assertEqual(extract_vcard_value(vcard, "fn"), "Example Org")


class DomainTests(unittest.TestCase):
    def test_clean_domain_from_url(self):
        self.assertEqual(clean_domain("https://www.example.com/path?q=1"), "www.example.com")

    def test_domain_candidates_include_parent_domain(self):
        self.assertEqual(domain_candidates("moodle.htl-kaindorf.at"), ["moodle.htl-kaindorf.at", "htl-kaindorf.at"])


class HttpTests(unittest.TestCase):
    def test_normalize_http_url_adds_https(self):
        self.assertEqual(normalize_http_url("example.com"), "https://example.com")

    def test_normalize_http_url_rejects_non_http(self):
        with self.assertRaises(Exception):
            normalize_http_url("ftp://example.com/file")


class SubnetTests(unittest.TestCase):
    def test_build_subnet_ipv4_cidr(self):
        data = build_subnet("192.168.1.42/24")
        self.assertEqual(data["network"], "192.168.1.0/24")
        self.assertEqual(data["first_usable"], "192.168.1.1")
        self.assertEqual(data["last_usable"], "192.168.1.254")
        self.assertEqual(data["usable_hosts"], 254)

    def test_build_subnet_single_host(self):
        data = build_subnet("8.8.8.8")
        self.assertEqual(data["network"], "8.8.8.8/32")
        self.assertEqual(data["usable_hosts"], 1)

    def test_build_subnet_single_ipv6_host(self):
        data = build_subnet("2001:db8::1")
        self.assertEqual(data["network"], "2001:db8::1/128")
        self.assertEqual(data["usable_hosts"], 1)


class PrivacyTests(unittest.TestCase):
    def test_normalize_privacy_marks_vpn_high_risk(self):
        data = normalize_privacy("203.0.113.10", {"is_vpn": True, "vpn": {"service": "ExampleVPN"}})
        self.assertEqual(data["risk"], "high")
        self.assertTrue(data["flags"]["vpn"])

    def test_normalize_privacy_marks_datacenter_medium_risk(self):
        data = normalize_privacy("203.0.113.10", {"is_datacenter": True})
        self.assertEqual(data["risk"], "medium")
        self.assertTrue(data["flags"]["datacenter"])


class PhoneTests(unittest.TestCase):
    def test_build_phone_parses_austrian_mobile(self):
        data = build_phone("+436641234567", "AT")
        self.assertEqual(data["country_code"], 43)
        self.assertEqual(data["region_code"], "AT")
        self.assertEqual(data["formats"]["e164"], "+436641234567")


class HeaderAnalysisTests(unittest.TestCase):
    def test_analyze_headers_detects_safari_ios(self):
        ua = "Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.0 Mobile/15E148 Safari/604.1"
        data = analyze_headers("127.0.0.1", {"User-Agent": ua, "Accept-Language": "de-AT,de;q=0.9"})
        self.assertEqual(data["browser"], "Safari")
        self.assertEqual(data["os"], "iOS/iPadOS")
        self.assertEqual(data["device_class"], "mobile")
        self.assertEqual(data["accept_language"], "de-AT,de;q=0.9")

    def test_analyze_headers_detects_curl(self):
        data = analyze_headers("127.0.0.1", {"User-Agent": "curl/8.7.1"})
        self.assertEqual(data["browser"], "curl")
        self.assertEqual(data["device_class"], "cli/client")


class LanTests(unittest.TestCase):
    def test_parse_ifconfig_hex_netmask(self):
        self.assertEqual(parse_ifconfig_netmask("0xffffff00"), "255.255.255.0")

    def test_normalize_mac_pads_octets(self):
        self.assertEqual(normalize_mac("a4:e:75:aa:c9:c0"), "a4:0e:75:aa:c9:c0")

    def test_guess_device_type_from_vendor(self):
        self.assertEqual(guess_device_type("iphone.local", "Apple, Inc."), "Apple device")

if __name__ == "__main__":
    unittest.main()
