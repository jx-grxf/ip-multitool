from __future__ import annotations

import argparse
import http.server
import ipaddress
import json
import shutil
import socket
import socketserver
import ssl
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from typing import Any

USER_AGENT = "ip-multitool/0.2 (+https://github.com/jx-grxf/ip-multitool)"
IP_API_FIELDS = ",".join(
    [
        "status",
        "message",
        "continent",
        "country",
        "countryCode",
        "regionName",
        "city",
        "district",
        "zip",
        "lat",
        "lon",
        "timezone",
        "offset",
        "currency",
        "isp",
        "org",
        "as",
        "asname",
        "reverse",
        "mobile",
        "proxy",
        "hosting",
        "query",
    ]
)

COMMON_PORTS = {
    "top": [21, 22, 23, 25, 53, 80, 110, 123, 143, 443, 465, 587, 993, 995, 3306, 3389, 5432, 6379, 8080, 8443],
    "web": [80, 443, 8000, 8080, 8443],
    "mail": [25, 110, 143, 465, 587, 993, 995],
    "admin": [22, 80, 443, 3389, 5900, 8080, 8443],
}

PHONE_TYPE_NAMES = {
    0: "fixed line",
    1: "mobile",
    2: "fixed line or mobile",
    3: "toll free",
    4: "premium rate",
    5: "shared cost",
    6: "voip",
    7: "personal number",
    8: "pager",
    9: "uan",
    10: "voicemail",
    27: "unknown",
}


@dataclass(frozen=True)
class ResolvedTarget:
    input: str
    ip: str
    family: int
    is_domain: bool


class CliError(RuntimeError):
    pass


def load_phonenumbers():
    try:
        import phonenumbers
        from phonenumbers import carrier, geocoder, timezone
    except ImportError as exc:
        raise CliError("Phone lookup requires the 'phonenumbers' package. Run: python3 -m pip install -e .") from exc
    return phonenumbers, carrier, geocoder, timezone


def load_mac_lookup():
    try:
        from mac_vendor_lookup import MacLookup
    except ImportError as exc:
        raise CliError("LAN vendor lookup requires 'mac-vendor-lookup'. Run: python3 -m pip install -e .") from exc
    return MacLookup()


def http_json(url: str, timeout: float) -> dict[str, Any]:
    raw = curl_json_fallback(url, timeout)
    if raw is not None:
        return parse_json_response(raw, url)

    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, "Accept": "application/json"})
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            raw = response.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as exc:
        raise CliError(f"HTTP {exc.code} from {url}") from exc
    except urllib.error.URLError as exc:
        raw = curl_json_fallback(url, timeout)
        if raw is None:
            raise CliError(f"Network error for {url}: {exc.reason}") from exc

    return parse_json_response(raw, url)


def parse_json_response(raw: str, url: str) -> dict[str, Any]:
    try:
        parsed = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise CliError(f"Invalid JSON from {url}") from exc
    if not isinstance(parsed, dict):
        raise CliError(f"Unexpected JSON from {url}")
    return parsed


def curl_text_fallback(url: str, timeout: float, accept: str = "*/*") -> str | None:
    if not url.startswith("https://") or not shutil.which("curl"):
        return None
    try:
        completed = subprocess.run(
            [
                "curl",
                "--fail",
                "--silent",
                "--show-error",
                "--location",
                "--max-time",
                str(max(1, int(timeout))),
                "--user-agent",
                USER_AGENT,
                "--header",
                f"Accept: {accept}",
                url,
            ],
            check=False,
            capture_output=True,
            text=True,
            timeout=timeout + 2,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    if completed.returncode != 0:
        return None
    return completed.stdout


def curl_json_fallback(url: str, timeout: float) -> str | None:
    return curl_text_fallback(url, timeout, accept="application/rdap+json, application/json")


def http_text(url: str, timeout: float) -> str:
    raw = curl_text_fallback(url, timeout)
    if raw is not None:
        return raw

    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, "Accept": "text/plain, */*"})
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            return response.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as exc:
        raise CliError(f"HTTP {exc.code} from {url}") from exc
    except urllib.error.URLError as exc:
        raw = curl_text_fallback(url, timeout)
        if raw is None:
            raise CliError(f"Network error for {url}: {exc.reason}") from exc
        return raw


@dataclass(frozen=True)
class PublicIpSource:
    url: str
    kind: str
    json_field: str | None = None


PUBLIC_IP_SOURCES = (
    PublicIpSource("https://api.ipify.org?format=json", "json", "ip"),
    PublicIpSource("https://api64.ipify.org?format=json", "json", "ip"),
    PublicIpSource("https://ifconfig.me/ip", "plain"),
    PublicIpSource("https://icanhazip.com", "plain"),
    PublicIpSource("https://checkip.amazonaws.com", "plain"),
    PublicIpSource("https://ipecho.net/plain", "plain"),
    PublicIpSource("https://1.1.1.1/cdn-cgi/trace", "cloudflare_trace"),
)


def parse_cloudflare_trace_ip(text: str) -> str:
    for line in text.splitlines():
        if line.startswith("ip="):
            return line.split("=", 1)[1].strip()
    raise CliError("Cloudflare trace response did not include an IP address")


def fetch_public_ip_from_source(source: PublicIpSource, timeout: float) -> str:
    if source.kind == "json":
        data = http_json(source.url, timeout)
        ip = data.get(source.json_field or "ip")
    elif source.kind == "cloudflare_trace":
        ip = parse_cloudflare_trace_ip(http_text(source.url, timeout))
    else:
        ip = http_text(source.url, timeout).strip()

    if not isinstance(ip, str) or not ip:
        raise CliError(f"{source.url} did not return an IP address")
    return str(ipaddress.ip_address(ip.strip()))


def get_public_ip(timeout: float) -> str:
    errors: list[str] = []
    for source in PUBLIC_IP_SOURCES:
        try:
            return fetch_public_ip_from_source(source, timeout)
        except (CliError, ValueError) as exc:
            errors.append(f"{source.url}: {exc}")
    raise CliError("Could not determine public IP. " + "; ".join(errors))


def resolve_target(target: str | None, timeout: float) -> ResolvedTarget:
    raw = (target or "").strip()
    if not raw:
        raw = get_public_ip(timeout)

    try:
        ip_obj = ipaddress.ip_address(raw)
        return ResolvedTarget(input=raw, ip=str(ip_obj), family=socket.AF_INET6 if ip_obj.version == 6 else socket.AF_INET, is_domain=False)
    except ValueError:
        pass

    raw = clean_domain(raw)

    try:
        infos = socket.getaddrinfo(raw, None, proto=socket.IPPROTO_TCP)
    except socket.gaierror as exc:
        raise CliError(f"Could not resolve target '{raw}': {exc}") from exc

    if not infos:
        raise CliError(f"Could not resolve target '{raw}'")

    family, _, _, _, sockaddr = infos[0]
    return ResolvedTarget(input=raw, ip=sockaddr[0], family=family, is_domain=True)


def reverse_dns(ip: str) -> str | None:
    try:
        return socket.gethostbyaddr(ip)[0]
    except (socket.herror, socket.gaierror, OSError):
        return None


def ip_api_lookup(ip: str, timeout: float) -> dict[str, Any]:
    url = f"http://ip-api.com/json/{ip}?fields={urllib.parse.quote(IP_API_FIELDS)}"
    data = http_json(url, timeout)
    if data.get("status") == "fail":
        raise CliError(str(data.get("message") or "IP-API lookup failed"))
    return data


def privacy_lookup(ip: str, timeout: float, geo: dict[str, Any] | None = None) -> dict[str, Any]:
    ip_obj = ipaddress.ip_address(ip)
    if ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_link_local:
        return {
            "ip": ip,
            "source": "local",
            "verdict": "local/private",
            "risk": "low",
            "flags": {
                "vpn": False,
                "proxy": False,
                "tor": False,
                "datacenter": False,
                "hosting": False,
                "abuser": False,
                "mobile": False,
            },
            "note": "Private/local IPs cannot be checked against public VPN exit-node datasets.",
        }

    url = f"https://api.ipapi.is/?q={urllib.parse.quote(ip)}"
    data = http_json(url, timeout)
    return normalize_privacy(ip, data, geo)


def normalize_privacy(ip: str, data: dict[str, Any], geo: dict[str, Any] | None = None) -> dict[str, Any]:
    flags = {
        "vpn": bool(data.get("is_vpn")),
        "proxy": bool(data.get("is_proxy")),
        "tor": bool(data.get("is_tor")),
        "datacenter": bool(data.get("is_datacenter")),
        "hosting": bool(data.get("is_datacenter") or (geo or {}).get("hosting")),
        "abuser": bool(data.get("is_abuser")),
        "mobile": bool(data.get("is_mobile") or (geo or {}).get("mobile")),
    }
    ip_api_proxy = (geo or {}).get("proxy")
    if ip_api_proxy is True and not any(flags[name] for name in ("vpn", "proxy", "tor")):
        flags["proxy"] = True

    if flags["vpn"] or flags["proxy"] or flags["tor"]:
        verdict = "anonymous network detected"
        risk = "high"
    elif flags["datacenter"] or flags["hosting"]:
        verdict = "hosting/datacenter network"
        risk = "medium"
    elif flags["abuser"]:
        verdict = "abuse-listed network"
        risk = "medium"
    else:
        verdict = "no VPN/proxy indicators found"
        risk = "low"

    vpn = data.get("vpn") if isinstance(data.get("vpn"), dict) else {}
    company = data.get("company") if isinstance(data.get("company"), dict) else {}
    asn = data.get("asn") if isinstance(data.get("asn"), dict) else {}
    datacenter = data.get("datacenter") if isinstance(data.get("datacenter"), dict) else {}

    return {
        "ip": ip,
        "source": "ipapi.is",
        "verdict": verdict,
        "risk": risk,
        "flags": flags,
        "vpn_service": vpn.get("service"),
        "vpn_type": vpn.get("type"),
        "vpn_last_seen": vpn.get("last_seen_str"),
        "company": company.get("name"),
        "company_type": company.get("type"),
        "datacenter": datacenter.get("datacenter"),
        "asn": asn.get("asn"),
        "asn_org": asn.get("org") or asn.get("descr"),
        "abuse_contact": (data.get("abuse") or {}).get("email") if isinstance(data.get("abuse"), dict) else None,
        "ip_api_proxy_flag": ip_api_proxy,
        "note": "VPN/proxy detection is heuristic and can be wrong or stale.",
    }


def clean_domain(value: str) -> str:
    raw = value.strip()
    if "://" in raw:
        parsed = urllib.parse.urlparse(raw)
        raw = parsed.hostname or raw
    else:
        raw = raw.split("/", 1)[0]
        raw = raw.split("?", 1)[0]
        raw = raw.split("#", 1)[0]
        raw = raw.rsplit("@", 1)[-1]
        raw = raw.split(":", 1)[0] if raw.count(":") < 2 else raw
    domain = raw.strip().strip(".").lower()
    if not domain or "." not in domain:
        raise CliError(f"Invalid domain: {value}")
    try:
        domain.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise CliError(f"Invalid internationalized domain: {value}") from exc
    return domain


def normalize_http_url(value: str) -> str:
    raw = value.strip()
    if not raw:
        raise CliError("URL or domain is required")
    if "://" not in raw:
        raw = f"https://{raw}"
    parsed = urllib.parse.urlparse(raw)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        raise CliError(f"Invalid HTTP URL: {value}")
    return urllib.parse.urlunparse(parsed)


def build_subnet(value: str) -> dict[str, Any]:
    raw = value.strip()
    if not raw:
        raise CliError("IP address or CIDR network is required")
    if "/" not in raw:
        try:
            ip_obj = ipaddress.ip_address(raw)
        except ValueError as exc:
            raise CliError(f"Invalid IP/CIDR value: {value}") from exc
        raw = f"{ip_obj}/{ip_obj.max_prefixlen}"
    try:
        interface = ipaddress.ip_interface(raw)
    except ValueError as exc:
        raise CliError(f"Invalid IP/CIDR value: {value}") from exc

    network = interface.network
    address_count = network.num_addresses
    first_host, last_host, usable_hosts = subnet_host_bounds(network)
    result: dict[str, Any] = {
        "input": raw,
        "ip": str(interface.ip),
        "network": str(network),
        "version": interface.version,
        "prefix_length": network.prefixlen,
        "netmask": str(network.netmask),
        "hostmask": str(network.hostmask),
        "address_count": address_count,
        "usable_hosts": usable_hosts,
        "first_usable": str(first_host) if first_host else None,
        "last_usable": str(last_host) if last_host else None,
        "is_private": interface.ip.is_private,
        "is_global": interface.ip.is_global,
        "is_loopback": interface.ip.is_loopback,
        "is_multicast": interface.ip.is_multicast,
    }
    if interface.version == 4:
        result["broadcast"] = str(network.broadcast_address)
        result["wildcard_mask"] = str(network.hostmask)
    return result


def subnet_host_bounds(network: ipaddress._BaseNetwork) -> tuple[ipaddress._BaseAddress | None, ipaddress._BaseAddress | None, int]:
    if network.version == 4 and network.prefixlen < 31:
        first = network.network_address + 1
        last = network.broadcast_address - 1
        return first, last, max(0, network.num_addresses - 2)
    if network.num_addresses == 1:
        return network.network_address, network.network_address, 1
    first = network.network_address
    last = network.network_address + network.num_addresses - 1
    return first, last, network.num_addresses


def print_subnet(result: dict[str, Any]) -> None:
    print("Subnet Calculator")
    print(f"  Input: {result.get('input')}")
    print(f"  IP: {result.get('ip')}")
    print(f"  Network: {result.get('network')}")
    print(f"  Version: IPv{result.get('version')}")
    print(f"  Prefix: /{result.get('prefix_length')}")
    print(f"  Netmask: {result.get('netmask')}")
    if result.get("broadcast"):
        print(f"  Broadcast: {result.get('broadcast')}")
    print(f"  Address count: {result.get('address_count')}")
    usable = result.get("usable_hosts")
    print(f"  Usable hosts: {usable if usable is not None else 'large network; not enumerated'}")
    print(f"  First usable: {result.get('first_usable') or '-'}")
    print(f"  Last usable: {result.get('last_usable') or '-'}")
    print(f"  Scope: private={yesno(result.get('is_private'))}, global={yesno(result.get('is_global'))}, loopback={yesno(result.get('is_loopback'))}")


def build_http_check(url: str, timeout: float, method: str = "HEAD") -> dict[str, Any]:
    normalized = normalize_http_url(url)
    parsed = urllib.parse.urlparse(normalized)
    host = parsed.hostname or ""
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    started = time.monotonic()
    response_headers: dict[str, str] = {}
    status = None
    final_url = normalized
    error = None
    request_method = method.upper()

    try:
        request = urllib.request.Request(normalized, method=request_method, headers={"User-Agent": USER_AGENT})
        with urllib.request.urlopen(request, timeout=timeout) as response:
            status = response.status
            final_url = response.geturl()
            response_headers = dict(response.headers.items())
    except urllib.error.HTTPError as exc:
        status = exc.code
        final_url = exc.geturl()
        response_headers = dict(exc.headers.items())
        if exc.code in {405, 501} and request_method == "HEAD":
            return build_http_check(url, timeout, "GET")
    except urllib.error.URLError as exc:
        error = str(exc.reason)

    elapsed_ms = round((time.monotonic() - started) * 1000)
    resolved_ips = []
    try:
        resolved_ips = sorted({sockaddr[0] for _, _, _, _, sockaddr in socket.getaddrinfo(host, port, proto=socket.IPPROTO_TCP)})
    except socket.gaierror:
        pass

    return {
        "url": normalized,
        "final_url": final_url,
        "method": request_method,
        "status": status,
        "ok": status is not None and 200 <= status < 400,
        "elapsed_ms": elapsed_ms,
        "host": host,
        "port": port,
        "resolved_ips": resolved_ips,
        "server": response_headers.get("Server"),
        "content_type": response_headers.get("Content-Type"),
        "content_length": response_headers.get("Content-Length"),
        "location": response_headers.get("Location"),
        "tls": tls_certificate_info(host, port, timeout) if parsed.scheme == "https" else None,
        "error": error,
    }


def tls_certificate_info(host: str, port: int, timeout: float) -> dict[str, Any] | None:
    context = ssl.create_default_context()
    try:
        with socket.create_connection((host, port), timeout=timeout) as raw_sock:
            with context.wrap_socket(raw_sock, server_hostname=host) as tls_sock:
                cert = tls_sock.getpeercert()
    except (OSError, ssl.SSLError, TimeoutError):
        return None
    subject = cert.get("subject", [])
    issuer = cert.get("issuer", [])
    sans = [value for key, value in cert.get("subjectAltName", []) if key == "DNS"]
    return {
        "subject": extract_cert_name(subject),
        "issuer": extract_cert_name(issuer),
        "not_before": cert.get("notBefore"),
        "not_after": cert.get("notAfter"),
        "san_count": len(sans),
        "san_preview": sans[:5],
    }


def extract_cert_name(parts: Any) -> str | None:
    for group in parts or []:
        for key, value in group:
            if key == "commonName":
                return value
    return None


def print_http_check(result: dict[str, Any]) -> None:
    print("HTTP Check")
    print(f"  URL: {result.get('url')}")
    if result.get("final_url") != result.get("url"):
        print(f"  Final URL: {result.get('final_url')}")
    print(f"  Status: {result.get('status') or '-'}")
    print(f"  OK: {yesno(result.get('ok'))}")
    print(f"  Latency: {result.get('elapsed_ms')} ms")
    print(f"  Resolved IPs: {', '.join(result.get('resolved_ips') or []) or '-'}")
    print(f"  Server: {result.get('server') or '-'}")
    print(f"  Content-Type: {result.get('content_type') or '-'}")
    if result.get("location"):
        print(f"  Location: {result.get('location')}")
    tls = result.get("tls") or {}
    if tls:
        print("  TLS:")
        print(f"    Subject: {tls.get('subject') or '-'}")
        print(f"    Issuer: {tls.get('issuer') or '-'}")
        print(f"    Valid from: {tls.get('not_before') or '-'}")
        print(f"    Valid until: {tls.get('not_after') or '-'}")
        print(f"    SANs: {tls.get('san_count', 0)}")
    if result.get("error"):
        print(f"  Error: {result.get('error')}")


def rdap_bootstrap_url(ip: str, timeout: float) -> str | None:
    ip_obj = ipaddress.ip_address(ip)
    source = "https://data.iana.org/rdap/ipv6.json" if ip_obj.version == 6 else "https://data.iana.org/rdap/ipv4.json"
    data = http_json(source, timeout)
    for service in data.get("services", []):
        if not isinstance(service, list) or len(service) != 2:
            continue
        prefixes, urls = service
        if not isinstance(prefixes, list) or not isinstance(urls, list):
            continue
        for prefix in prefixes:
            try:
                if ip_obj in ipaddress.ip_network(prefix, strict=False):
                    return str(urls[0]).rstrip("/") if urls else None
            except ValueError:
                continue
    return None


def rdap_lookup(ip: str, timeout: float) -> dict[str, Any]:
    base = rdap_bootstrap_url(ip, timeout)
    if not base:
        raise CliError("No RDAP bootstrap server found")
    data = http_json(f"{base}/ip/{ip}", timeout)
    return normalize_rdap(data, base)


def domain_rdap_bootstrap_url(domain: str, timeout: float) -> str | None:
    clean = clean_domain(domain)
    tld = clean.rsplit(".", 1)[-1]
    data = http_json("https://data.iana.org/rdap/dns.json", timeout)
    for service in data.get("services", []):
        if not isinstance(service, list) or len(service) != 2:
            continue
        tlds, urls = service
        if not isinstance(tlds, list) or not isinstance(urls, list):
            continue
        if tld in [str(item).lower() for item in tlds]:
            return str(urls[0]).rstrip("/") if urls else None
    return None


def domain_rdap_lookup(domain: str, timeout: float) -> dict[str, Any]:
    clean = clean_domain(domain)
    base = domain_rdap_bootstrap_url(clean, timeout)
    if not base:
        raise CliError(f"No RDAP bootstrap server found for .{clean.rsplit('.', 1)[-1]}")

    labels = clean.split(".")
    errors: list[str] = []
    for start in range(0, max(1, len(labels) - 1)):
        candidate = ".".join(labels[start:])
        try:
            data = http_json(f"{base}/domain/{urllib.parse.quote(candidate)}", timeout)
            return normalize_domain_rdap(data, base, candidate)
        except CliError as exc:
            errors.append(f"{candidate}: {exc}")
            continue
    raise CliError("; ".join(errors) or f"Domain RDAP lookup failed for {clean}")


def run_whois(server: str, query: str, timeout: float) -> str:
    if shutil.which("whois"):
        try:
            completed = subprocess.run(
                ["whois", "-h", server, query],
                check=False,
                capture_output=True,
                text=True,
                timeout=timeout,
            )
        except subprocess.TimeoutExpired as exc:
            raise CliError(f"WHOIS query timed out at {server}") from exc
        except OSError as exc:
            raise CliError(f"Could not run whois: {exc}") from exc
        output = (completed.stdout or completed.stderr).strip()
        if completed.returncode != 0 and not output:
            raise CliError(f"WHOIS query failed at {server}")
        return output

    try:
        with socket.create_connection((server, 43), timeout=timeout) as sock:
            sock.sendall((query + "\r\n").encode("utf-8"))
            chunks = []
            while True:
                chunk = sock.recv(4096)
                if not chunk:
                    break
                chunks.append(chunk)
    except OSError as exc:
        raise CliError(f"WHOIS connection failed at {server}: {exc}") from exc
    return b"".join(chunks).decode("utf-8", errors="replace").strip()


def whois_server_for_domain(domain: str, timeout: float) -> str:
    tld = clean_domain(domain).rsplit(".", 1)[-1]
    common = {"at": "whois.nic.at"}
    if tld in common:
        return common[tld]

    iana = run_whois("whois.iana.org", tld, timeout)
    for line in iana.splitlines():
        key, value = split_whois_line(line)
        if key == "whois" and value:
            return value
    raise CliError(f"No WHOIS server found for .{tld}")


def domain_whois_lookup(domain: str, timeout: float) -> dict[str, Any]:
    clean = clean_domain(domain)
    server = whois_server_for_domain(clean, timeout)
    errors: list[str] = []
    for candidate in domain_candidates(clean):
        raw = run_whois(server, candidate, timeout)
        if whois_not_found(raw):
            errors.append(f"{candidate}: not found")
            continue
        parsed = parse_whois(raw)
        parsed.update({"server": server, "queriedDomain": candidate, "raw": raw})
        return parsed
    raise CliError("; ".join(errors) or f"WHOIS lookup failed for {clean}")


def domain_candidates(domain: str) -> list[str]:
    labels = clean_domain(domain).split(".")
    return [".".join(labels[index:]) for index in range(0, max(1, len(labels) - 1))]


def whois_not_found(raw: str) -> bool:
    lowered = raw.lower()
    markers = [
        "nothing found",
        "no match",
        "not found",
        "no entries found",
        "status: free",
        "domain not found",
    ]
    return any(marker in lowered for marker in markers)


def parse_whois(raw: str) -> dict[str, Any]:
    fields: dict[str, Any] = {"records": {}, "nameservers": []}
    interesting_keys = {
        "domain",
        "registrar",
        "registrant",
        "personname",
        "organization",
        "street address",
        "postal code",
        "city",
        "country",
        "changed",
        "created",
        "expires",
        "expiry date",
        "expiration date",
        "source",
        "nic-hdl",
    }
    for line in raw.splitlines():
        key, value = split_whois_line(line)
        if not key or not value:
            continue
        if key in {"nserver", "name server", "nameserver"}:
            ns = value.split()[0].rstrip(".")
            if ns and ns not in fields["nameservers"]:
                fields["nameservers"].append(ns)
            continue
        if key in interesting_keys:
            normalized = key.replace(" ", "_").replace("-", "_")
            current = fields["records"].get(normalized)
            if current is None:
                fields["records"][normalized] = value
            elif isinstance(current, list):
                current.append(value)
            else:
                fields["records"][normalized] = [current, value]
    return fields


def split_whois_line(line: str) -> tuple[str | None, str | None]:
    if ":" not in line:
        return None, None
    key, value = line.split(":", 1)
    return key.strip().lower(), value.strip()


def normalize_rdap(data: dict[str, Any], server: str) -> dict[str, Any]:
    events = []
    for event in data.get("events", []) or []:
        if isinstance(event, dict):
            events.append({"action": event.get("eventAction"), "date": event.get("eventDate")})

    entities = []
    for entity in data.get("entities", []) or []:
        if not isinstance(entity, dict):
            continue
        entities.append(
            {
                "handle": entity.get("handle"),
                "roles": entity.get("roles") or [],
                "name": extract_vcard_value(entity.get("vcardArray"), "fn"),
                "email": extract_vcard_value(entity.get("vcardArray"), "email"),
                "telephone": extract_vcard_value(entity.get("vcardArray"), "tel"),
            }
        )

    return {
        "server": server,
        "handle": data.get("handle"),
        "name": data.get("name"),
        "type": data.get("type"),
        "country": data.get("country"),
        "startAddress": data.get("startAddress"),
        "endAddress": data.get("endAddress"),
        "parentHandle": data.get("parentHandle"),
        "status": data.get("status") or [],
        "events": events,
        "entities": entities,
    }


def normalize_domain_rdap(data: dict[str, Any], server: str, queried_domain: str) -> dict[str, Any]:
    events = []
    for event in data.get("events", []) or []:
        if isinstance(event, dict):
            events.append({"action": event.get("eventAction"), "date": event.get("eventDate")})

    entities = []
    for entity in data.get("entities", []) or []:
        if not isinstance(entity, dict):
            continue
        entities.append(
            {
                "handle": entity.get("handle"),
                "roles": entity.get("roles") or [],
                "name": extract_vcard_value(entity.get("vcardArray"), "fn"),
                "email": extract_vcard_value(entity.get("vcardArray"), "email"),
                "telephone": extract_vcard_value(entity.get("vcardArray"), "tel"),
            }
        )

    nameservers = []
    for ns in data.get("nameservers", []) or []:
        if isinstance(ns, dict) and ns.get("ldhName"):
            nameservers.append(ns["ldhName"])

    return {
        "server": server,
        "queriedDomain": queried_domain,
        "ldhName": data.get("ldhName"),
        "unicodeName": data.get("unicodeName"),
        "handle": data.get("handle"),
        "status": data.get("status") or [],
        "events": events,
        "entities": entities,
        "nameservers": nameservers,
    }


def extract_vcard_value(vcard: Any, key: str) -> str | None:
    if not isinstance(vcard, list) or len(vcard) < 2 or not isinstance(vcard[1], list):
        return None
    for item in vcard[1]:
        if isinstance(item, list) and len(item) >= 4 and item[0] == key:
            value = item[3]
            if isinstance(value, str):
                return value
            if isinstance(value, list):
                return ", ".join(str(part) for part in value if part)
    return None


def dns_lookup(domain: str, timeout: float) -> dict[str, Any]:
    result: dict[str, Any] = {"domain": domain, "addresses": [], "records": {}, "dig_available": bool(shutil.which("dig"))}
    try:
        infos = socket.getaddrinfo(domain, None, proto=socket.IPPROTO_TCP)
        addresses = sorted({sockaddr[0] for _, _, _, _, sockaddr in infos})
        result["addresses"] = addresses
    except socket.gaierror as exc:
        result["resolver_error"] = str(exc)

    if not result["dig_available"]:
        return result

    for record_type in ["A", "AAAA", "MX", "NS", "TXT", "CNAME"]:
        try:
            completed = subprocess.run(
                ["dig", "+short", record_type, domain],
                check=False,
                capture_output=True,
                text=True,
                timeout=timeout,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            result["records"][record_type] = [f"error: {exc}"]
            continue
        lines = [line.strip() for line in completed.stdout.splitlines() if line.strip()]
        result["records"][record_type] = lines
    return result


def parse_ports(spec: str) -> list[int]:
    normalized = spec.strip().lower()
    if normalized in COMMON_PORTS:
        return COMMON_PORTS[normalized]

    ports: set[int] = set()
    for chunk in normalized.split(","):
        chunk = chunk.strip()
        if not chunk:
            continue
        if "-" in chunk:
            start_s, end_s = chunk.split("-", 1)
            start, end = int(start_s), int(end_s)
            if start > end:
                raise CliError(f"Invalid port range: {chunk}")
            ports.update(range(start, end + 1))
        else:
            ports.add(int(chunk))

    bad = [port for port in ports if port < 1 or port > 65535]
    if bad:
        raise CliError(f"Invalid port(s): {', '.join(map(str, sorted(bad)))}")
    return sorted(ports)


def scan_ports(host: str, ports: list[int], timeout: float, banner: bool) -> list[dict[str, Any]]:
    findings = []
    for port in ports:
        finding: dict[str, Any] = {"port": port, "state": "closed"}
        try:
            with socket.create_connection((host, port), timeout=timeout) as sock:
                finding["state"] = "open"
                if banner:
                    finding["banner"] = grab_banner(sock, host, port, timeout)
        except (OSError, TimeoutError):
            pass
        findings.append(finding)
    return findings


def grab_banner(sock: socket.socket, host: str, port: int, timeout: float) -> str | None:
    sock.settimeout(timeout)
    try:
        if port in {80, 8000, 8080}:
            sock.sendall(f"HEAD / HTTP/1.0\r\nHost: {host}\r\nUser-Agent: {USER_AGENT}\r\n\r\n".encode())
        elif port in {443, 8443}:
            context = ssl.create_default_context()
            with context.wrap_socket(sock, server_hostname=host) as tls_sock:
                tls_sock.settimeout(timeout)
                tls_sock.sendall(f"HEAD / HTTP/1.0\r\nHost: {host}\r\nUser-Agent: {USER_AGENT}\r\n\r\n".encode())
                return clean_banner(tls_sock.recv(512))
        data = sock.recv(512)
    except (OSError, ssl.SSLError, TimeoutError):
        return None
    return clean_banner(data)


def clean_banner(data: bytes) -> str | None:
    text = data.decode("utf-8", errors="replace").replace("\r", "")
    first_lines = [line.strip() for line in text.split("\n") if line.strip()]
    if not first_lines:
        return None
    return " | ".join(first_lines[:3])[:240]


def local_device_hint(ip: str) -> dict[str, Any]:
    ip_obj = ipaddress.ip_address(ip)
    hint: dict[str, Any] = {
        "reliable_device_identification": False,
        "message": "Public IP lookup cannot reliably identify a specific end-user device.",
    }
    if not ip_obj.is_private:
        return hint

    hint["message"] = "Private/LAN IP: local ARP data may reveal a MAC address if your machine has seen the host."
    try:
        completed = subprocess.run(["arp", "-n", ip], capture_output=True, text=True, timeout=2, check=False)
    except (OSError, subprocess.TimeoutExpired):
        return hint
    for token in completed.stdout.replace("(", " ").replace(")", " ").split():
        if token.count(":") == 5 and all(0 < len(part) <= 2 for part in token.split(":")):
            hint["mac_address"] = token
            break
    return hint


def build_lookup(target: str | None, args: argparse.Namespace) -> dict[str, Any]:
    resolved = resolve_target(target, args.timeout)
    result: dict[str, Any] = {
        "target": resolved.input,
        "resolved_ip": resolved.ip,
        "is_domain": resolved.is_domain,
        "reverse_dns": reverse_dns(resolved.ip),
        "device_visibility": local_device_hint(resolved.ip),
        "sources": [],
        "errors": [],
    }

    if resolved.is_domain:
        result["dns"] = dns_lookup(resolved.input, args.timeout)
        try:
            result["domain_rdap"] = domain_rdap_lookup(resolved.input, args.timeout)
            result["sources"].append("iana-domain-rdap")
        except CliError as exc:
            try:
                result["domain_whois"] = domain_whois_lookup(resolved.input, args.timeout)
                result["sources"].append("domain-whois")
                result["domain_rdap_warning"] = str(exc)
            except CliError as whois_exc:
                result["errors"].append(f"domain-rdap: {exc}")
                result["errors"].append(f"domain-whois: {whois_exc}")

    if not args.no_geo:
        try:
            result["geo"] = ip_api_lookup(resolved.ip, args.timeout)
            result["sources"].append("ip-api.com")
        except CliError as exc:
            result["errors"].append(f"geo: {exc}")

    if not getattr(args, "no_privacy", False):
        try:
            result["privacy"] = privacy_lookup(resolved.ip, args.timeout, result.get("geo"))
            result["sources"].append("ipapi.is")
        except CliError as exc:
            result["errors"].append(f"vpn/privacy: {exc}")

    if not args.no_rdap:
        try:
            result["rdap"] = rdap_lookup(resolved.ip, args.timeout)
            result["sources"].append("iana-rdap")
        except CliError as exc:
            result["errors"].append(f"rdap: {exc}")
    return result


def print_lookup(result: dict[str, Any]) -> None:
    print(f"Target: {result['target']}")
    print(f"Resolved IP: {result['resolved_ip']}")
    if result.get("reverse_dns"):
        print(f"Reverse DNS: {result['reverse_dns']}")
    print()

    geo = result.get("geo") or {}
    if geo:
        print("Geolocation")
        print(f"  Country: {fmt_pair(geo.get('country'), geo.get('countryCode'))}")
        print(f"  Region: {geo.get('regionName') or '-'}")
        print(f"  City: {geo.get('city') or '-'}")
        print(f"  Coordinates: {fmt_coords(geo.get('lat'), geo.get('lon'))}")
        print(f"  Timezone: {geo.get('timezone') or '-'}")
        print(f"  ISP: {geo.get('isp') or '-'}")
        print(f"  Organization: {geo.get('org') or '-'}")
        print(f"  ASN: {fmt_pair(geo.get('as'), geo.get('asname'))}")
        print(f"  Network flags: mobile={yesno(geo.get('mobile'))}, proxy={yesno(geo.get('proxy'))}, hosting={yesno(geo.get('hosting'))}")
        print()

    privacy = result.get("privacy") or {}
    if privacy:
        print_privacy(privacy)
        print()

    rdap = result.get("rdap") or {}
    if rdap:
        print("IP RDAP Registration")
        print(f"  Name: {rdap.get('name') or '-'}")
        print(f"  Handle: {rdap.get('handle') or '-'}")
        print(f"  Range: {rdap.get('startAddress') or '-'} - {rdap.get('endAddress') or '-'}")
        print(f"  Country: {rdap.get('country') or '-'}")
        print(f"  Server: {rdap.get('server') or '-'}")
        abuse = [entity for entity in rdap.get("entities", []) if "abuse" in entity.get("roles", [])]
        if abuse:
            entity = abuse[0]
            print(f"  Abuse contact: {entity.get('name') or '-'} {entity.get('email') or ''}".rstrip())
        print()

    domain_rdap = result.get("domain_rdap") or {}
    if domain_rdap:
        print("Domain WHOIS / RDAP")
        print(f"  Domain: {domain_rdap.get('ldhName') or domain_rdap.get('queriedDomain') or '-'}")
        print(f"  Handle: {domain_rdap.get('handle') or '-'}")
        print(f"  Status: {', '.join(domain_rdap.get('status') or []) or '-'}")
        print(f"  Nameservers: {', '.join(domain_rdap.get('nameservers') or []) or '-'}")
        registrar = first_entity_by_role(domain_rdap.get("entities", []), "registrar")
        abuse = first_entity_by_role(domain_rdap.get("entities", []), "abuse")
        if registrar:
            print(f"  Registrar: {registrar.get('name') or registrar.get('handle') or '-'}")
        if abuse:
            print(f"  Abuse contact: {abuse.get('name') or '-'} {abuse.get('email') or ''}".rstrip())
        for event in domain_rdap.get("events", []):
            if event.get("action") in {"registration", "expiration", "last changed"}:
                print(f"  {event.get('action').title()}: {event.get('date') or '-'}")
        print(f"  Server: {domain_rdap.get('server') or '-'}")
        print()

    domain_whois = result.get("domain_whois") or {}
    if domain_whois:
        print_domain_whois_block(domain_whois)
        print()

    device = result.get("device_visibility") or {}
    print("Device / Host Visibility")
    print(f"  {device.get('message')}")
    if device.get("mac_address"):
        print(f"  Local ARP MAC: {device['mac_address']}")
    print("  For more host clues, run an authorized scan: ipmt scan <host> --ports top --banner")

    if result.get("errors"):
        print()
        print("Warnings")
        for error in result["errors"]:
            print(f"  - {error}")


def fmt_pair(left: Any, right: Any) -> str:
    if left and right:
        return f"{left} ({right})"
    return str(left or right or "-")


def fmt_coords(lat: Any, lon: Any) -> str:
    if lat is None or lon is None:
        return "-"
    return f"{lat}, {lon}"


def yesno(value: Any) -> str:
    if value is True:
        return "yes"
    if value is False:
        return "no"
    return "unknown"


def first_entity_by_role(entities: list[dict[str, Any]], role: str) -> dict[str, Any] | None:
    for entity in entities:
        if role in entity.get("roles", []):
            return entity
    return None


def print_dns(result: dict[str, Any]) -> None:
    print(f"Domain: {result['domain']}")
    if result.get("addresses"):
        print(f"Addresses: {', '.join(result['addresses'])}")
    if not result.get("dig_available"):
        print("Detailed records: unavailable because 'dig' is not installed.")
        return
    print()
    print("DNS Records")
    for record_type, values in result.get("records", {}).items():
        if values:
            print(f"  {record_type}:")
            for value in values:
                print(f"    {value}")


def print_scan(host: str, findings: list[dict[str, Any]]) -> None:
    print(f"Host: {host}")
    print("Scan note: only scan systems you own or are authorized to test.")
    print()
    for finding in findings:
        line = f"{finding['port']:>5}/tcp  {finding['state']}"
        if finding.get("banner"):
            line += f"  {finding['banner']}"
        print(line)


def print_privacy(result: dict[str, Any]) -> None:
    flags = result.get("flags") or {}
    print("VPN / Proxy Detection")
    print(f"  Verdict: {result.get('verdict') or '-'}")
    print(f"  Risk: {result.get('risk') or '-'}")
    print(
        "  Flags: "
        f"vpn={yesno(flags.get('vpn'))}, "
        f"proxy={yesno(flags.get('proxy'))}, "
        f"tor={yesno(flags.get('tor'))}, "
        f"datacenter={yesno(flags.get('datacenter'))}, "
        f"hosting={yesno(flags.get('hosting'))}, "
        f"abuser={yesno(flags.get('abuser'))}, "
        f"mobile={yesno(flags.get('mobile'))}"
    )
    if result.get("vpn_service") or result.get("vpn_type"):
        print(f"  VPN service: {fmt_pair(result.get('vpn_service'), result.get('vpn_type'))}")
    if result.get("vpn_last_seen"):
        print(f"  VPN last seen: {result['vpn_last_seen']}")
    if result.get("company") or result.get("company_type"):
        print(f"  Company: {fmt_pair(result.get('company'), result.get('company_type'))}")
    if result.get("datacenter"):
        print(f"  Datacenter: {result['datacenter']}")
    if result.get("asn") or result.get("asn_org"):
        print(f"  ASN: {fmt_pair(result.get('asn'), result.get('asn_org'))}")
    if result.get("abuse_contact"):
        print(f"  Abuse contact: {result['abuse_contact']}")
    print(f"  Source: {result.get('source') or '-'}")
    print(f"  Note: {result.get('note') or 'Detection is heuristic.'}")


def print_whois(result: dict[str, Any]) -> None:
    if result.get("kind") == "ip":
        rdap = result.get("rdap") or {}
        print("IP WHOIS / RDAP")
        print(f"  IP: {result.get('target')}")
        print(f"  Name: {rdap.get('name') or '-'}")
        print(f"  Handle: {rdap.get('handle') or '-'}")
        print(f"  Range: {rdap.get('startAddress') or '-'} - {rdap.get('endAddress') or '-'}")
        print(f"  Type: {rdap.get('type') or '-'}")
        print(f"  Country: {rdap.get('country') or '-'}")
        print(f"  Server: {rdap.get('server') or '-'}")
        abuse = first_entity_by_role(rdap.get("entities", []), "abuse")
        if abuse:
            print(f"  Abuse contact: {abuse.get('name') or '-'} {abuse.get('email') or ''}".rstrip())
        return

    domain = result.get("domain_rdap") or {}
    if not domain and result.get("domain_whois"):
        print_domain_whois_block(result["domain_whois"])
        return
    print("Domain WHOIS / RDAP")
    print(f"  Domain: {domain.get('ldhName') or domain.get('queriedDomain') or '-'}")
    print(f"  Handle: {domain.get('handle') or '-'}")
    print(f"  Status: {', '.join(domain.get('status') or []) or '-'}")
    print(f"  Nameservers: {', '.join(domain.get('nameservers') or []) or '-'}")
    registrar = first_entity_by_role(domain.get("entities", []), "registrar")
    abuse = first_entity_by_role(domain.get("entities", []), "abuse")
    if registrar:
        print(f"  Registrar: {registrar.get('name') or registrar.get('handle') or '-'}")
    if abuse:
        print(f"  Abuse contact: {abuse.get('name') or '-'} {abuse.get('email') or ''}".rstrip())
    for event in domain.get("events", []):
        if event.get("action") in {"registration", "expiration", "last changed"}:
            print(f"  {event.get('action').title()}: {event.get('date') or '-'}")
    print(f"  Server: {domain.get('server') or '-'}")


def print_domain_whois_block(domain: dict[str, Any]) -> None:
    records = domain.get("records") or {}
    print("Domain WHOIS")
    print(f"  Domain: {fmt_record(records.get('domain') or domain.get('queriedDomain'))}")
    print(f"  Registrar: {fmt_record(records.get('registrar'))}")
    print(f"  Registrant: {fmt_record(records.get('registrant') or records.get('personname'))}")
    print(f"  Organization: {fmt_record(records.get('organization'))}")
    location = ", ".join(part for part in [fmt_record(records.get("postal_code"), empty=""), fmt_record(records.get("city"), empty=""), fmt_record(records.get("country"), empty="")] if part)
    if location:
        print(f"  Location: {location}")
    print(f"  Nameservers: {', '.join(domain.get('nameservers') or []) or '-'}")
    print(f"  Changed: {fmt_record(records.get('changed'))}")
    print(f"  Source: {fmt_record(records.get('source'))}")
    print(f"  Server: {domain.get('server') or '-'}")


def fmt_record(value: Any, empty: str = "-") -> str:
    if value is None or value == "":
        return empty
    if isinstance(value, list):
        unique = []
        for item in value:
            text = str(item)
            if text not in unique:
                unique.append(text)
        return "; ".join(unique) if unique else empty
    return str(value)


def build_whois(target: str, timeout: float) -> dict[str, Any]:
    try:
        ip = ipaddress.ip_address(target.strip())
    except ValueError:
        domain = clean_domain(target)
        try:
            return {"kind": "domain", "target": target, "domain_rdap": domain_rdap_lookup(domain, timeout)}
        except CliError as rdap_exc:
            whois = domain_whois_lookup(domain, timeout)
            return {"kind": "domain", "target": target, "domain_whois": whois, "domain_rdap_warning": str(rdap_exc)}
    return {"kind": "ip", "target": str(ip), "rdap": rdap_lookup(str(ip), timeout)}


def build_privacy(target: str | None, timeout: float) -> dict[str, Any]:
    resolved = resolve_target(target, timeout)
    geo = None
    try:
        geo = ip_api_lookup(resolved.ip, timeout)
    except CliError:
        pass
    data = privacy_lookup(resolved.ip, timeout, geo)
    data["target"] = resolved.input
    data["resolved_ip"] = resolved.ip
    return data


def build_phone(number: str, region: str = "AT") -> dict[str, Any]:
    phonenumbers, carrier, geocoder, timezone = load_phonenumbers()
    raw = number.strip()
    if not raw:
        raise CliError("Phone number is required")
    default_region = (region or "AT").strip().upper()
    try:
        parsed = phonenumbers.parse(raw, default_region)
    except phonenumbers.NumberParseException as exc:
        raise CliError(f"Could not parse phone number: {exc}") from exc

    possible = phonenumbers.is_possible_number(parsed)
    valid = phonenumbers.is_valid_number(parsed)
    number_type = phonenumbers.number_type(parsed)
    region_code = phonenumbers.region_code_for_number(parsed)
    country_name = geocoder.country_name_for_number(parsed, "en") or None
    location = geocoder.description_for_number(parsed, "en") or None
    carrier_name = carrier.name_for_number(parsed, "en") or None
    zones = list(timezone.time_zones_for_number(parsed))

    result = {
        "input": raw,
        "default_region": default_region,
        "possible": possible,
        "valid": valid,
        "country_code": parsed.country_code,
        "national_number": str(parsed.national_number),
        "region_code": region_code,
        "country": country_name,
        "location": location,
        "type": PHONE_TYPE_NAMES.get(number_type, "unknown"),
        "carrier": carrier_name,
        "timezones": zones,
        "formats": {
            "e164": phonenumbers.format_number(parsed, phonenumbers.PhoneNumberFormat.E164),
            "international": phonenumbers.format_number(parsed, phonenumbers.PhoneNumberFormat.INTERNATIONAL),
            "national": phonenumbers.format_number(parsed, phonenumbers.PhoneNumberFormat.NATIONAL),
            "rfc3966": phonenumbers.format_number(parsed, phonenumbers.PhoneNumberFormat.RFC3966),
        },
        "note": "Phone metadata is numbering-plan data. It does not identify the owner, address, or current device; carrier can be stale after number portability.",
    }
    return result


def print_phone(result: dict[str, Any]) -> None:
    print("Phone Number Info")
    print(f"  Input: {result.get('input') or '-'}")
    print(f"  Valid: {yesno(result.get('valid'))}")
    print(f"  Possible: {yesno(result.get('possible'))}")
    print(f"  Type: {result.get('type') or '-'}")
    print(f"  Country: {fmt_pair(result.get('country'), result.get('region_code'))}")
    print(f"  Country code: +{result.get('country_code')}")
    print(f"  National number: {result.get('national_number') or '-'}")
    print(f"  Location: {result.get('location') or '-'}")
    print(f"  Carrier: {result.get('carrier') or '-'}")
    print(f"  Timezones: {', '.join(result.get('timezones') or []) or '-'}")
    formats = result.get("formats") or {}
    print("  Formats:")
    print(f"    E.164: {formats.get('e164') or '-'}")
    print(f"    International: {formats.get('international') or '-'}")
    print(f"    National: {formats.get('national') or '-'}")
    print(f"    RFC3966: {formats.get('rfc3966') or '-'}")
    print(f"  Note: {result.get('note') or '-'}")


def local_lan_ip() -> str:
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.connect(("8.8.8.8", 80))
            return sock.getsockname()[0]
    except OSError:
        try:
            return socket.gethostbyname(socket.gethostname())
        except OSError:
            return "127.0.0.1"


def default_interface() -> str | None:
    try:
        completed = subprocess.run(["route", "-n", "get", "default"], capture_output=True, text=True, timeout=3, check=False)
    except (OSError, subprocess.TimeoutExpired):
        return None
    for line in completed.stdout.splitlines():
        if "interface:" in line:
            return line.split("interface:", 1)[1].strip()
    return None


def interface_ipv4_network(interface: str | None = None) -> dict[str, Any]:
    selected = interface or default_interface()
    if not selected:
        raise CliError("Could not determine default network interface")
    try:
        completed = subprocess.run(["ifconfig", selected], capture_output=True, text=True, timeout=3, check=False)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise CliError(f"Could not inspect interface {selected}") from exc

    ip = None
    netmask = None
    broadcast = None
    for line in completed.stdout.splitlines():
        parts = line.strip().split()
        if len(parts) >= 4 and parts[0] == "inet":
            ip = parts[1]
            for index, part in enumerate(parts):
                if part == "netmask" and index + 1 < len(parts):
                    netmask = parse_ifconfig_netmask(parts[index + 1])
                if part == "broadcast" and index + 1 < len(parts):
                    broadcast = parts[index + 1]
            break
    if not ip or not netmask:
        raise CliError(f"No IPv4 address/netmask found on interface {selected}")
    network = ipaddress.ip_network(f"{ip}/{netmask}", strict=False)
    return {"interface": selected, "ip": ip, "netmask": netmask, "broadcast": broadcast, "network": str(network)}


def parse_ifconfig_netmask(value: str) -> str:
    raw = value.lower()
    if raw.startswith("0x"):
        number = int(raw, 16)
        return ".".join(str((number >> shift) & 0xFF) for shift in (24, 16, 8, 0))
    return raw


def ping_host(ip: str, timeout_ms: int = 300) -> bool:
    if sys.platform == "darwin":
        cmd = ["ping", "-c", "1", "-W", str(timeout_ms), ip]
    else:
        cmd = ["ping", "-c", "1", "-W", str(max(1, timeout_ms // 1000)), ip]
    try:
        completed = subprocess.run(cmd, capture_output=True, text=True, timeout=max(1, timeout_ms / 1000 + 1), check=False)
    except (OSError, subprocess.TimeoutExpired):
        return False
    return completed.returncode == 0


def ping_sweep(network: str, max_hosts: int, timeout_ms: int, workers: int) -> list[str]:
    net = ipaddress.ip_network(network, strict=False)
    hosts = [str(host) for host in net.hosts()]
    if len(hosts) > max_hosts:
        raise CliError(f"Network {network} has {len(hosts)} hosts; increase --max-hosts to scan all of it")
    alive: list[str] = []
    with ThreadPoolExecutor(max_workers=max(1, workers)) as executor:
        futures = {executor.submit(ping_host, ip, timeout_ms): ip for ip in hosts}
        for future in as_completed(futures):
            if future.result():
                alive.append(futures[future])
    return sorted(alive, key=lambda value: ipaddress.ip_address(value))


def nmap_discover(network: str, timeout: float = 60) -> dict[str, dict[str, Any]]:
    if not shutil.which("nmap"):
        return {}
    try:
        completed = subprocess.run(
            ["nmap", "-sn", "-n", network],
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return {}
    entries: dict[str, dict[str, Any]] = {}
    current_ip = None
    for line in completed.stdout.splitlines():
        line = line.strip()
        if line.startswith("Nmap scan report for "):
            current_ip = line.rsplit(" ", 1)[-1]
            entries[current_ip] = {"ip": current_ip, "alive_by_nmap": True}
        elif current_ip and line.startswith("MAC Address:"):
            rest = line.split("MAC Address:", 1)[1].strip()
            mac = rest.split()[0]
            vendor = rest.split("(", 1)[1].rsplit(")", 1)[0] if "(" in rest and ")" in rest else None
            entries[current_ip]["mac"] = normalize_mac(mac)
            entries[current_ip]["vendor"] = vendor
    return entries


def arp_scan_discover(network: str, interface: str | None = None, timeout: float = 60) -> dict[str, dict[str, Any]]:
    if not shutil.which("arp-scan"):
        return {}
    cmd = ["arp-scan", "--plain", "--retry=2"]
    if interface:
        cmd.extend(["--interface", interface])
    cmd.append(network)
    try:
        completed = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, check=False)
    except (OSError, subprocess.TimeoutExpired):
        return {}
    entries: dict[str, dict[str, Any]] = {}
    for line in completed.stdout.splitlines():
        parts = line.split("\t")
        if len(parts) < 2:
            parts = line.split()
        if len(parts) < 2:
            continue
        ip, mac = parts[0], parts[1]
        try:
            ipaddress.ip_address(ip)
        except ValueError:
            continue
        vendor = " ".join(parts[2:]).strip() or None
        entries[ip] = {"ip": ip, "mac": normalize_mac(mac), "vendor": vendor, "alive_by_arp_scan": True}
    return entries


def parse_arp_table(interface: str | None = None) -> dict[str, dict[str, Any]]:
    try:
        completed = subprocess.run(["arp", "-an"], capture_output=True, text=True, timeout=5, check=False)
    except (OSError, subprocess.TimeoutExpired):
        return {}
    entries: dict[str, dict[str, Any]] = {}
    for line in completed.stdout.splitlines():
        if " at " not in line:
            continue
        ip = None
        if "(" in line and ")" in line:
            ip = line.split("(", 1)[1].split(")", 1)[0]
        chunks = line.split()
        mac = None
        iface = None
        for index, chunk in enumerate(chunks):
            if chunk == "at" and index + 1 < len(chunks):
                mac = chunks[index + 1].lower()
            if chunk == "on" and index + 1 < len(chunks):
                iface = chunks[index + 1]
        if not ip or not mac or mac == "(incomplete)" or ":" not in mac:
            continue
        mac = normalize_mac(mac)
        if interface and iface and iface != interface:
            continue
        entries[ip] = {"ip": ip, "mac": mac, "interface": iface}
    return entries


def normalize_mac(mac: str) -> str:
    parts = mac.lower().replace("-", ":").split(":")
    if len(parts) != 6:
        return mac.lower()
    return ":".join(part.zfill(2) for part in parts)


def reverse_name(ip: str) -> str | None:
    try:
        return socket.gethostbyaddr(ip)[0]
    except (socket.herror, socket.gaierror, OSError):
        return None


def mac_vendor(mac: str, lookup: Any | None = None) -> str | None:
    if not mac or ":" not in mac:
        return None
    try:
        resolver = lookup or load_mac_lookup()
        return resolver.lookup(mac)
    except Exception:
        return None


def guess_device_type(hostname: str | None, vendor: str | None, open_ports: list[dict[str, Any]] | None = None) -> str:
    haystack = " ".join(part.lower() for part in [hostname or "", vendor or ""])
    ports = {item.get("port") for item in (open_ports or []) if item.get("state") == "open"}
    if any(word in haystack for word in ["apple", "iphone", "ipad", "macbook", "imac"]):
        return "Apple device"
    if any(word in haystack for word in ["samsung", "android", "xiaomi", "huawei", "oneplus"]):
        return "phone/tablet"
    if any(word in haystack for word in ["raspberry", "espressif"]):
        return "iot/embedded"
    if any(word in haystack for word in ["ubiquiti", "mikrotik", "tp-link", "fritz", "router", "gateway"]):
        return "network device"
    if 9100 in ports or 515 in ports or 631 in ports:
        return "printer"
    if 22 in ports:
        return "server/dev box"
    if 80 in ports or 443 in ports:
        return "web-enabled device"
    return "unknown"


def build_lan_scan(
    network: str | None = None,
    interface: str | None = None,
    max_hosts: int = 1024,
    timeout_ms: int = 300,
    workers: int = 64,
    ports: str = "none",
    auto: bool = True,
) -> dict[str, Any]:
    info = interface_ipv4_network(interface)
    target_network = str(ipaddress.ip_network(network, strict=False)) if network else info["network"]
    target_net = ipaddress.ip_network(target_network, strict=False)
    usable_hosts = max(0, target_net.num_addresses - 2)
    if usable_hosts > max_hosts:
        raise CliError(f"Network {target_network} has {usable_hosts} usable hosts; increase --max-hosts to scan all of it")

    methods = []
    discovered: dict[str, dict[str, Any]] = {}
    arp_scan_entries = arp_scan_discover(target_network, info["interface"])
    if arp_scan_entries:
        methods.append("arp-scan")
        discovered.update(arp_scan_entries)
    nmap_entries = nmap_discover(target_network)
    if nmap_entries:
        methods.append("nmap -sn")
        for ip, entry in nmap_entries.items():
            discovered.setdefault(ip, {}).update({key: value for key, value in entry.items() if value})

    alive = ping_sweep(target_network, max_hosts, timeout_ms, workers)
    if alive:
        methods.append("ping sweep")
    arp_entries = parse_arp_table(info["interface"])
    if arp_entries:
        methods.append("arp table")
    arp_ips = {ip for ip in arp_entries if ipaddress.ip_address(ip) in target_net}
    discovered_ips = {ip for ip in discovered if ipaddress.ip_address(ip) in target_net}
    ips = sorted(set(alive) | arp_ips | discovered_ips, key=lambda value: ipaddress.ip_address(value))
    vendor_lookup = None
    try:
        vendor_lookup = load_mac_lookup()
    except CliError:
        vendor_lookup = None

    port_list = [] if ports == "none" else parse_ports(ports)
    devices = []
    for ip in ips:
        entry = {"ip": ip}
        entry.update(discovered.get(ip, {}))
        entry.update(arp_entries.get(ip, {}))
        mac = entry.get("mac")
        hostname = reverse_name(ip)
        vendor = entry.get("vendor") or (mac_vendor(mac, vendor_lookup) if mac else None)
        open_ports = []
        if port_list:
            open_ports = [item for item in scan_ports(ip, port_list, max(0.2, timeout_ms / 1000), False) if item.get("state") == "open"]
        devices.append(
            {
                "ip": ip,
                "mac": mac,
                "vendor": vendor,
                "hostname": hostname,
                "interface": entry.get("interface") or info["interface"],
                "alive_by_ping": ip in alive,
                "alive_by_arp_scan": bool(entry.get("alive_by_arp_scan")),
                "alive_by_nmap": bool(entry.get("alive_by_nmap")),
                "open_ports": open_ports,
                "device_guess": guess_device_type(hostname, vendor, open_ports),
                "note": "Model/brand is inferred from MAC OUI, hostname, and optional ports; exact device identity is not guaranteed.",
            }
        )
    return {"interface": info, "network": target_network, "count": len(devices), "methods": sorted(set(methods)), "auto": auto, "devices": devices}


def print_lan_scan(result: dict[str, Any]) -> None:
    interface = result.get("interface") or {}
    print("LAN Device Scan")
    print(f"  Interface: {interface.get('interface') or '-'}")
    print(f"  Local IP: {interface.get('ip') or '-'}")
    print(f"  Network: {result.get('network') or interface.get('network') or '-'}")
    print(f"  Methods: {', '.join(result.get('methods') or []) or '-'}")
    print(f"  Devices: {result.get('count', 0)}")
    print()
    if not result.get("devices"):
        print("No devices found. Try again, or use a smaller explicit --network range.")
        return
    print(f"{'IP':<16} {'MAC':<18} {'Vendor':<28} {'Name':<28} {'Guess':<18} Ports")
    print("-" * 120)
    for device in result["devices"]:
        ports = ",".join(str(item["port"]) for item in device.get("open_ports", [])) or "-"
        print(
            f"{device.get('ip') or '-':<16} "
            f"{device.get('mac') or '-':<18} "
            f"{(device.get('vendor') or '-')[:27]:<28} "
            f"{(device.get('hostname') or '-')[:27]:<28} "
            f"{(device.get('device_guess') or '-')[:17]:<18} "
            f"{ports}"
        )


def analyze_headers(client_ip: str, headers: dict[str, str], path: str = "/") -> dict[str, Any]:
    normalized = {key.lower(): value for key, value in headers.items()}
    user_agent = normalized.get("user-agent", "")
    return {
        "client_ip": client_ip,
        "path": path,
        "user_agent": user_agent,
        "browser": detect_browser(user_agent, normalized),
        "os": detect_os(user_agent, normalized),
        "device_class": detect_device_class(user_agent),
        "accept_language": normalized.get("accept-language"),
        "accept": normalized.get("accept"),
        "client_hints": {
            "sec_ch_ua": normalized.get("sec-ch-ua"),
            "sec_ch_ua_mobile": normalized.get("sec-ch-ua-mobile"),
            "sec_ch_ua_platform": normalized.get("sec-ch-ua-platform"),
            "sec_ch_ua_platform_version": normalized.get("sec-ch-ua-platform-version"),
            "sec_ch_ua_model": normalized.get("sec-ch-ua-model"),
        },
        "forwarding": {
            "x_forwarded_for": normalized.get("x-forwarded-for"),
            "x_real_ip": normalized.get("x-real-ip"),
            "cf_connecting_ip": normalized.get("cf-connecting-ip"),
        },
        "privacy_headers": {
            "dnt": normalized.get("dnt"),
            "gpc": normalized.get("sec-gpc"),
        },
        "raw_headers": dict(headers),
        "note": "Browser/header info is only visible when a client connects to this listener. IP-only lookups cannot reveal it.",
    }


def detect_browser(user_agent: str, headers: dict[str, str] | None = None) -> str:
    ua = user_agent.lower()
    sec_ch_ua = (headers or {}).get("sec-ch-ua", "").lower()
    if "edg/" in ua or "microsoft edge" in sec_ch_ua:
        return "Microsoft Edge"
    if "opr/" in ua or "opera" in ua:
        return "Opera"
    if "firefox/" in ua or "fxios/" in ua:
        return "Firefox"
    if "crios/" in ua or "chrome/" in ua or "chromium" in sec_ch_ua:
        return "Chrome/Chromium"
    if "safari/" in ua and "version/" in ua:
        return "Safari"
    if "curl/" in ua:
        return "curl"
    if "python-urllib" in ua:
        return "Python urllib"
    if not user_agent:
        return "unknown"
    return "unknown/other"


def detect_os(user_agent: str, headers: dict[str, str] | None = None) -> str:
    ua = user_agent.lower()
    platform = (headers or {}).get("sec-ch-ua-platform", "").strip('"').lower()
    if "android" in ua or platform == "android":
        return "Android"
    if "iphone" in ua or "ipad" in ua or "cpu iphone os" in ua:
        return "iOS/iPadOS"
    if "mac os x" in ua or platform == "macos":
        return "macOS"
    if "windows nt" in ua or platform == "windows":
        return "Windows"
    if "linux" in ua or platform == "linux":
        return "Linux"
    return "unknown"


def detect_device_class(user_agent: str) -> str:
    ua = user_agent.lower()
    if any(marker in ua for marker in ["bot", "crawler", "spider"]):
        return "bot/crawler"
    if "ipad" in ua or "tablet" in ua:
        return "tablet"
    if any(marker in ua for marker in ["mobile", "iphone", "android"]):
        return "mobile"
    if any(marker in ua for marker in ["curl/", "python-urllib", "wget/"]):
        return "cli/client"
    return "desktop/unknown"


def print_header_capture(result: dict[str, Any]) -> None:
    print("Header / Device Capture")
    print(f"  Client IP: {result.get('client_ip') or '-'}")
    print(f"  Path: {result.get('path') or '-'}")
    print(f"  Browser: {result.get('browser') or '-'}")
    print(f"  OS: {result.get('os') or '-'}")
    print(f"  Device class: {result.get('device_class') or '-'}")
    print(f"  User-Agent: {result.get('user_agent') or '-'}")
    print(f"  Accept-Language: {result.get('accept_language') or '-'}")
    client_hints = result.get("client_hints") or {}
    hints = [f"{key}={value}" for key, value in client_hints.items() if value]
    print(f"  Client hints: {', '.join(hints) or '-'}")
    forwarding = result.get("forwarding") or {}
    forwarded = [f"{key}={value}" for key, value in forwarding.items() if value]
    print(f"  Forwarding headers: {', '.join(forwarded) or '-'}")
    privacy = result.get("privacy_headers") or {}
    privacy_headers = [f"{key}={value}" for key, value in privacy.items() if value]
    print(f"  Privacy headers: {', '.join(privacy_headers) or '-'}")
    print(f"  Note: {result.get('note') or '-'}")


class HeaderCaptureServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, server_address, request_handler, captures: list[dict[str, Any]], stop_after_first: bool) -> None:
        super().__init__(server_address, request_handler)
        self.captures = captures
        self.stop_after_first = stop_after_first


class HeaderCaptureHandler(http.server.BaseHTTPRequestHandler):
    server: HeaderCaptureServer

    def do_GET(self) -> None:
        self.capture()

    def do_POST(self) -> None:
        self.capture()

    def capture(self) -> None:
        headers = {key: value for key, value in self.headers.items()}
        result = analyze_headers(self.client_address[0], headers, self.path)
        self.server.captures.append(result)
        self.respond()
        if self.server.stop_after_first:
            threading.Thread(target=self.server.shutdown, daemon=True).start()

    def respond(self) -> None:
        body = (
            "<!doctype html><html><head><meta charset='utf-8'>"
            "<title>IP Multitool Capture</title></head><body>"
            "<h1>Captured</h1><p>You can close this page.</p>"
            "</body></html>"
        ).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format: str, *args) -> None:
        return


def start_header_capture(host: str, port: int, timeout: float, once: bool, json_mode: bool) -> list[dict[str, Any]]:
    captures: list[dict[str, Any]] = []
    try:
        server = HeaderCaptureServer((host, port), HeaderCaptureHandler, captures, once)
    except OSError as exc:
        raise CliError(f"Could not start listener on {host}:{port}: {exc}") from exc

    actual_host, actual_port = server.server_address
    lan_ip = local_lan_ip()
    display_hosts = []
    if actual_host in {"0.0.0.0", ""}:
        display_hosts.extend([f"http://127.0.0.1:{actual_port}/", f"http://{lan_ip}:{actual_port}/"])
    else:
        display_hosts.append(f"http://{actual_host}:{actual_port}/")

    if not json_mode:
        print("Header / Device Capture Listener")
        print("  Open one of these URLs on the device you want to inspect:")
        for url in display_hosts:
            print(f"  {url}")
        print("  Waiting for request. Press Ctrl-C to stop.")
        print()

    try:
        if timeout > 0:
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            deadline = time.time() + timeout
            while thread.is_alive() and time.time() < deadline:
                time.sleep(0.1)
                if once and captures:
                    break
            server.shutdown()
            server.server_close()
            thread.join(timeout=2)
        else:
            server.serve_forever()
    except KeyboardInterrupt:
        server.shutdown()
        server.server_close()

    if not captures and not json_mode:
        print("No request captured.")
    return captures


def output(data: Any, json_mode: bool, printer) -> int:
    if json_mode:
        print(json.dumps(data, indent=2, sort_keys=True))
    else:
        printer(data)
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="ipmt",
        description="English CLI for IP intelligence, DNS, RDAP, and authorized service checks.",
    )
    parser.add_argument("--timeout", type=float, default=5.0, help="network timeout in seconds (default: 5)")
    sub = parser.add_subparsers(dest="command")

    tui = sub.add_parser("tui", help="open the interactive terminal menu")
    tui.add_argument("--timeout", type=float, default=argparse.SUPPRESS, help="network timeout in seconds")
    curses_cmd = sub.add_parser("curses", help="open the full-screen curses UI")
    curses_cmd.add_argument("--timeout", type=float, default=argparse.SUPPRESS, help="network timeout in seconds")

    lookup = sub.add_parser("lookup", help="lookup an IP address, domain, or your current public IP")
    lookup.add_argument("target", nargs="?", help="IP address or domain; omitted means your current public IP")
    lookup.add_argument("--timeout", type=float, default=argparse.SUPPRESS, help="network timeout in seconds")
    lookup.add_argument("--json", action="store_true", help="emit JSON")
    lookup.add_argument("--no-geo", action="store_true", help="skip IP-API geolocation")
    lookup.add_argument("--no-rdap", action="store_true", help="skip RDAP registry lookup")
    lookup.add_argument("--no-privacy", action="store_true", help="skip VPN/proxy/privacy detection")

    self_cmd = sub.add_parser("self", help="show your current public IP")
    self_cmd.add_argument("--timeout", type=float, default=argparse.SUPPRESS, help="network timeout in seconds")
    self_cmd.add_argument("--json", action="store_true", help="emit JSON")

    dns = sub.add_parser("dns", help="resolve domain DNS records")
    dns.add_argument("domain")
    dns.add_argument("--timeout", type=float, default=argparse.SUPPRESS, help="network timeout in seconds")
    dns.add_argument("--json", action="store_true", help="emit JSON")

    http_cmd = sub.add_parser("http", help="check HTTP status, redirects, DNS, and TLS certificate metadata")
    http_cmd.add_argument("url", help="URL or domain to check")
    http_cmd.add_argument("--timeout", type=float, default=argparse.SUPPRESS, help="network timeout in seconds")
    http_cmd.add_argument("--method", choices=["HEAD", "GET"], default="HEAD", help="HTTP method (default: HEAD)")
    http_cmd.add_argument("--json", action="store_true", help="emit JSON")

    subnet = sub.add_parser("subnet", help="calculate network, mask, range, and address scope for IP/CIDR input")
    subnet.add_argument("value", help="IP address or CIDR, e.g. 192.168.1.42/24")
    subnet.add_argument("--json", action="store_true", help="emit JSON")

    whois = sub.add_parser("whois", help="show RDAP/WHOIS registration data for an IP or domain")
    whois.add_argument("target", help="IP, domain, or website URL")
    whois.add_argument("--timeout", type=float, default=argparse.SUPPRESS, help="network timeout in seconds")
    whois.add_argument("--json", action="store_true", help="emit JSON")

    vpn = sub.add_parser("vpn", help="check VPN, proxy, Tor, hosting, and datacenter indicators")
    vpn.add_argument("target", nargs="?", help="IP, domain, or website URL; omitted means your current public IP")
    vpn.add_argument("--timeout", type=float, default=argparse.SUPPRESS, help="network timeout in seconds")
    vpn.add_argument("--json", action="store_true", help="emit JSON")

    privacy = sub.add_parser("privacy", help="alias for vpn")
    privacy.add_argument("target", nargs="?", help="IP, domain, or website URL; omitted means your current public IP")
    privacy.add_argument("--timeout", type=float, default=argparse.SUPPRESS, help="network timeout in seconds")
    privacy.add_argument("--json", action="store_true", help="emit JSON")

    phone = sub.add_parser("phone", help="parse and validate phone number metadata")
    phone.add_argument("number", help="phone number, e.g. +436641234567 or 06641234567")
    phone.add_argument("--region", default="AT", help="default region for national numbers (default: AT)")
    phone.add_argument("--json", action="store_true", help="emit JSON")

    headers = sub.add_parser("headers", help="capture browser/device HTTP headers from a visiting client")
    headers.add_argument("--host", default="0.0.0.0", help="listen address (default: 0.0.0.0)")
    headers.add_argument("--port", type=int, default=8088, help="listen port (default: 8088)")
    headers.add_argument("--timeout", type=float, default=120.0, help="seconds to wait; 0 means until Ctrl-C (default: 120)")
    headers.add_argument("--keep", action="store_true", help="keep listening after the first request")
    headers.add_argument("--json", action="store_true", help="emit JSON")

    lan = sub.add_parser("lan", help="discover devices on the local network")
    lan.add_argument("--network", help="CIDR network to scan; default is the active local subnet")
    lan.add_argument("--interface", help="network interface, e.g. en0; default is the default route interface")
    lan.add_argument("--max-hosts", type=int, default=1024, help="maximum hosts to scan in auto mode (default: 1024)")
    lan.add_argument("--timeout-ms", type=int, default=300, help="ping timeout in milliseconds (default: 300)")
    lan.add_argument("--workers", type=int, default=64, help="parallel ping workers (default: 64)")
    lan.add_argument("--ports", default="none", help="optional port profile/list to check per host: none, top, web, 22,80 (default: none)")
    lan.add_argument("--json", action="store_true", help="emit JSON")

    scan = sub.add_parser("scan", help="authorized TCP port and optional banner check")
    scan.add_argument("target")
    scan.add_argument("--ports", default="top", help="top, web, mail, comma list, or range (default: top)")
    scan.add_argument("--timeout", type=float, default=argparse.SUPPRESS, help="network timeout in seconds")
    scan.add_argument("--banner", action="store_true", help="try to read simple service banners")
    scan.add_argument("--json", action="store_true", help="emit JSON")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        if args.command is None or args.command == "tui":
            from .tui import run_tui

            return run_tui(args.timeout)
        if args.command == "curses":
            from .tui import run_curses_tui

            return run_curses_tui(args.timeout)
        if args.command == "lookup":
            data = build_lookup(args.target, args)
            return output(data, args.json, print_lookup)
        if args.command == "self":
            ip = get_public_ip(args.timeout)
            data = {"ip": ip}
            return output(data, args.json, lambda value: print(value["ip"]))
        if args.command == "dns":
            data = dns_lookup(clean_domain(args.domain), args.timeout)
            return output(data, args.json, print_dns)
        if args.command == "http":
            data = build_http_check(args.url, args.timeout, args.method)
            return output(data, args.json, print_http_check)
        if args.command == "subnet":
            data = build_subnet(args.value)
            return output(data, args.json, print_subnet)
        if args.command == "whois":
            data = build_whois(args.target, args.timeout)
            return output(data, args.json, print_whois)
        if args.command in {"vpn", "privacy"}:
            data = build_privacy(args.target, args.timeout)
            return output(data, args.json, print_privacy)
        if args.command == "phone":
            data = build_phone(args.number, args.region)
            return output(data, args.json, print_phone)
        if args.command == "headers":
            captures = start_header_capture(args.host, args.port, args.timeout, not args.keep, args.json)
            if args.json:
                print(json.dumps(captures, indent=2, sort_keys=True))
            else:
                for index, capture in enumerate(captures, start=1):
                    if len(captures) > 1:
                        print(f"\nCapture #{index}")
                    print_header_capture(capture)
            return 0
        if args.command == "lan":
            data = build_lan_scan(args.network, args.interface, args.max_hosts, args.timeout_ms, args.workers, args.ports, True)
            return output(data, args.json, print_lan_scan)
        if args.command == "scan":
            resolved = resolve_target(args.target, args.timeout)
            ports = parse_ports(args.ports)
            findings = scan_ports(resolved.ip, ports, args.timeout, args.banner)
            data = {"target": args.target, "resolved_ip": resolved.ip, "ports": findings}
            return output(data, args.json, lambda value: print_scan(value["resolved_ip"], value["ports"]))
    except (CliError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    parser.print_help()
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
