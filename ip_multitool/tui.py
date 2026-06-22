from __future__ import annotations

import argparse
import contextlib
import curses
import io
import json
import os
import sys
import textwrap
from collections.abc import Callable
from dataclasses import dataclass

from .cli import (
    CliError,
    build_http_check,
    build_lan_scan,
    build_lookup,
    build_phone,
    build_privacy,
    build_subnet,
    build_whois,
    dns_lookup,
    get_public_ip,
    parse_ports,
    print_dns,
    print_http_check,
    print_lan_scan,
    print_lookup,
    print_phone,
    print_privacy,
    print_scan,
    print_subnet,
    print_whois,
    resolve_target,
    scan_ports,
    start_header_capture,
)


@dataclass(frozen=True)
class MenuItem:
    title: str
    hint: str
    action: Callable[[TuiApp], None]


class TuiApp:
    def __init__(self, screen, timeout: float = 8.0) -> None:
        self.screen = screen
        self.selected = 0
        self.status = "Ready"
        self.result_lines = [
            "Select a tool and press Enter.",
            "",
            "IP Multitool can identify network owner, provider, ASN, DNS, RDAP, and exposed services.",
            "It cannot reliably identify a specific public end-user device.",
        ]
        self.scroll = 0
        self.timeout = timeout
        self.items = [
            MenuItem("IP / Domain Lookup", "Geo, ISP, ASN, reverse DNS, RDAP, device visibility", TuiApp.lookup),
            MenuItem("VPN / Proxy Check", "VPN, proxy, Tor, hosting, datacenter, abuse flags", TuiApp.privacy),
            MenuItem("HTTP Check", "Status, redirect, DNS resolution, server, TLS certificate", TuiApp.http),
            MenuItem("Subnet Calculator", "Network, mask, usable range, address scope", TuiApp.subnet),
            MenuItem("Phone Number Info", "Validate number, region, type, carrier, timezone", TuiApp.phone),
            MenuItem("LAN Auto Scan", "Auto-detect subnet and find all visible local devices", TuiApp.lan),
            MenuItem("Browser Header Capture", "Requires a device to open the shown URL", TuiApp.headers),
            MenuItem("WHOIS / RDAP", "Registry data for domains, websites, and IP networks", TuiApp.whois),
            MenuItem("DNS Records", "A, AAAA, MX, NS, TXT, CNAME", TuiApp.dns),
            MenuItem("My Public IP", "Show your current public IP address", TuiApp.self_ip),
            MenuItem("Port / Banner Check", "Authorized TCP check with optional banner grab", TuiApp.scan),
            MenuItem("Quit", "Exit the TUI", TuiApp.quit),
        ]
        self.running = True

    def run(self) -> None:
        safe_curs_set(0)
        self.screen.keypad(True)
        curses.use_default_colors()
        if curses.has_colors():
            curses.init_pair(1, curses.COLOR_BLACK, curses.COLOR_WHITE)
            curses.init_pair(2, curses.COLOR_CYAN, -1)
            curses.init_pair(3, curses.COLOR_YELLOW, -1)
            curses.init_pair(4, curses.COLOR_GREEN, -1)

        while self.running:
            self.draw()
            key = self.screen.getch()
            if key in (ord("q"), 27):
                self.running = False
            elif key in (curses.KEY_UP, ord("k")):
                self.selected = (self.selected - 1) % len(self.items)
            elif key in (curses.KEY_DOWN, ord("j")):
                self.selected = (self.selected + 1) % len(self.items)
            elif key in (curses.KEY_NPAGE,):
                self.scroll += 10
            elif key in (curses.KEY_PPAGE,):
                self.scroll = max(0, self.scroll - 10)
            elif key in (curses.KEY_ENTER, 10, 13):
                self.items[self.selected].action(self)

    def draw(self) -> None:
        self.screen.erase()
        height, width = self.screen.getmaxyx()
        if height < 20 or width < 80:
            self.screen.addstr(0, 0, "Terminal too small. Use at least 80x20.")
            self.screen.refresh()
            return

        self.add(0, 2, "IP Multitool", curses.A_BOLD)
        self.add(0, width - 22, f"timeout {self.timeout:g}s", curses.color_pair(2))
        self.add(1, 2, "Network diagnostics for IPs, domains, local devices, DNS, RDAP, HTTP, and authorized checks.", curses.color_pair(2))
        self.add(3, 2, "Tools", curses.A_BOLD)

        menu_width = min(40, width // 2 - 2)
        for index, item in enumerate(self.items):
            y = 5 + index * 2
            if y + 1 >= height - 3:
                break
            attr = curses.color_pair(1) | curses.A_BOLD if index == self.selected else curses.A_NORMAL
            marker = ">" if index == self.selected else " "
            self.add(y, 2, f"{marker} {item.title}".ljust(menu_width), attr)
            self.add(y + 1, 4, item.hint[: menu_width - 2], curses.color_pair(2))

        panel_x = menu_width + 6
        panel_width = width - panel_x - 2
        self.add(3, panel_x, "Result", curses.A_BOLD)
        self.draw_box(4, panel_x, height - 7, panel_width)
        visible_height = height - 9
        max_scroll = max(0, len(self.result_lines) - visible_height)
        self.scroll = min(self.scroll, max_scroll)
        visible = self.result_lines[self.scroll : self.scroll + visible_height]
        for index, line in enumerate(visible):
            self.add(5 + index, panel_x + 2, line[: panel_width - 4])

        footer = "Enter run  Up/Down/j/k select  PgUp/PgDn scroll  q/Esc quit"
        self.add(height - 2, 2, footer[: width - 4], curses.color_pair(2))
        self.add(height - 1, 2, f"Status: {self.status}"[: width - 4], curses.color_pair(3))
        self.screen.refresh()

    def draw_box(self, y: int, x: int, height: int, width: int) -> None:
        self.add(y, x, "+" + "-" * (width - 2) + "+")
        for row in range(y + 1, y + height - 1):
            self.add(row, x, "|")
            self.add(row, x + width - 1, "|")
        self.add(y + height - 1, x, "+" + "-" * (width - 2) + "+")

    def add(self, y: int, x: int, text: str, attr: int = 0) -> None:
        height, width = self.screen.getmaxyx()
        if y < 0 or y >= height or x < 0 or x >= width:
            return
        self.screen.addstr(y, x, text[: max(0, width - x - 1)], attr)

    def prompt(self, label: str, default: str = "") -> str | None:
        height, width = self.screen.getmaxyx()
        safe_curs_set(1)
        value = default
        while True:
            self.screen.move(height - 1, 0)
            self.screen.clrtoeol()
            prompt = f"{label}"
            if default:
                prompt += f" [{default}]"
            prompt += ": "
            self.add(height - 1, 2, prompt + value)
            self.screen.refresh()
            key = self.screen.get_wch()
            if key in ("\n", "\r"):
                safe_curs_set(0)
                return value.strip() or default
            if key == "\x1b":
                safe_curs_set(0)
                self.status = "Cancelled"
                return None
            if key in ("\b", "\x7f") or key == curses.KEY_BACKSPACE:
                value = value[:-1]
            elif isinstance(key, str) and key.isprintable() and len(prompt) + len(value) < width - 4:
                value += key

    def wait_message(self, message: str) -> None:
        self.status = message
        self.draw()

    def set_result_text(self, text: str) -> None:
        width = max(72, self.screen.getmaxyx()[1] - 42)
        lines: list[str] = []
        for line in text.splitlines():
            if not line:
                lines.append("")
                continue
            indent = len(line) - len(line.lstrip(" "))
            wrapped = textwrap.wrap(line, width=max(24, width - 4), subsequent_indent=" " * indent)
            lines.extend(wrapped or [""])
        self.result_lines = lines
        self.scroll = 0

    def run_action(self, label: str, action: Callable[[], str]) -> None:
        self.wait_message(f"Running {label}...")
        try:
            self.set_result_text(action())
            self.status = f"{label} complete"
        except (CliError, ValueError, OSError) as exc:
            self.set_result_text(f"Error\n  {exc}")
            self.status = f"{label} failed"

    def lookup(self) -> None:
        target = self.prompt("IP/domain, empty for your public IP")
        if target is None:
            return

        def action() -> str:
            args = argparse.Namespace(timeout=self.timeout, no_geo=False, no_rdap=False)
            data = build_lookup(target or None, args)
            return capture_print(print_lookup, data)

        self.run_action("lookup", action)

    def dns(self) -> None:
        domain = self.prompt("Domain")
        if not domain:
            return

        def action() -> str:
            data = dns_lookup(domain, self.timeout)
            return capture_print(print_dns, data)

        self.run_action("DNS lookup", action)

    def privacy(self) -> None:
        target = self.prompt("IP/domain/website URL, empty for your public IP")
        if target is None:
            return

        def action() -> str:
            data = build_privacy(target or None, self.timeout)
            return capture_print(print_privacy, data)

        self.run_action("VPN/proxy check", action)

    def http(self) -> None:
        url = self.prompt("URL or domain")
        if not url:
            return

        def action() -> str:
            data = build_http_check(url, self.timeout)
            return capture_print(print_http_check, data)

        self.run_action("HTTP check", action)

    def subnet(self) -> None:
        value = self.prompt("IP or CIDR, e.g. 192.168.1.42/24")
        if not value:
            return

        def action() -> str:
            data = build_subnet(value)
            return capture_print(print_subnet, data)

        self.run_action("subnet calculation", action)

    def phone(self) -> None:
        number = self.prompt("Phone number")
        if not number:
            return
        region = self.prompt("Default region for national numbers", "AT")
        if region is None:
            return

        def action() -> str:
            data = build_phone(number, region)
            return capture_print(print_phone, data)

        self.run_action("phone lookup", action)

    def whois(self) -> None:
        target = self.prompt("IP/domain/website URL")
        if not target:
            return

        def action() -> str:
            data = build_whois(target, self.timeout)
            return capture_print(print_whois, data)

        self.run_action("WHOIS/RDAP", action)

    def headers(self) -> None:
        port_raw = self.prompt("Listen port", "8088")
        if port_raw is None:
            return
        timeout_raw = self.prompt("Wait seconds", "120")
        if timeout_raw is None:
            return

        def action() -> str:
            buffer = io.StringIO()
            with contextlib.redirect_stdout(buffer):
                captures = start_header_capture("0.0.0.0", int(port_raw), float(timeout_raw), True, False)
                for capture in captures:
                    from .cli import print_header_capture

                    print_header_capture(capture)
            return buffer.getvalue().rstrip()

        self.run_action("header capture", action)

    def lan(self) -> None:
        network = self.prompt("CIDR network, empty = auto local subnet")
        if network is None:
            return
        ports = self.prompt("Optional ports: none, web, top, 22,80", "none")
        if ports is None:
            return

        def action() -> str:
            data = build_lan_scan(network or None, None, 1024, 300, 96, ports, True)
            return capture_print(print_lan_scan, data)

        self.run_action("LAN scan", action)

    def self_ip(self) -> None:
        def action() -> str:
            return json.dumps({"public_ip": get_public_ip(self.timeout)}, indent=2)

        self.run_action("self IP", action)

    def scan(self) -> None:
        target = self.prompt("Host/IP to scan")
        if not target:
            return
        ports_spec = self.prompt("Ports: top, web, mail, 80,443, or 1-1024", "top")
        if ports_spec is None:
            return
        banner_answer = self.prompt("Grab banners? y/N", "n")
        if banner_answer is None:
            return
        banner = banner_answer.lower().startswith("y")

        def action() -> str:
            resolved = resolve_target(target, self.timeout)
            ports = parse_ports(ports_spec)
            findings = scan_ports(resolved.ip, ports, self.timeout, banner)
            return capture_print(print_scan, resolved.ip, findings)

        self.run_action("port check", action)

    def quit(self) -> None:
        self.running = False


def capture_print(func, *args) -> str:
    buffer = io.StringIO()
    with contextlib.redirect_stdout(buffer):
        func(*args)
    return buffer.getvalue().rstrip()


def safe_curs_set(visibility: int) -> None:
    with contextlib.suppress(curses.error):
        curses.curs_set(visibility)


def run_line_tui(timeout: float = 8.0) -> int:
    menu = [
        ("IP / Domain Lookup", "Geo, ISP, ASN, DNS, IP RDAP, Domain WHOIS/RDAP, VPN flags", line_lookup),
        ("VPN / Proxy Check", "VPN, proxy, Tor, hosting, datacenter, abuse indicators", line_privacy),
        ("HTTP Check", "Status, redirect, DNS resolution, server, TLS certificate", line_http),
        ("Subnet Calculator", "Network, mask, usable range, address scope", line_subnet),
        ("Phone Number Info", "Validate number, region, type, carrier, timezone", line_phone),
        ("LAN Auto Scan", "Auto-detect subnet and find all visible local devices", line_lan),
        ("Browser Header Capture", "Requires a device to open the shown URL", line_headers),
        ("WHOIS / RDAP", "Registration data for an IP, domain, or website URL", line_whois),
        ("DNS Records", "A, AAAA, MX, NS, TXT, CNAME", line_dns),
        ("My Public IP", "Show your current public IP", line_self_ip),
        ("Port / Banner Check", "Authorized TCP check with optional banner grab", line_scan),
        ("Quit", "Exit", None),
    ]
    while True:
        draw_line_header()
        title_width = max(len(title) for title, _, _ in menu) + 2
        for index, (title, hint, _) in enumerate(menu, start=1):
            print(f"  {ansi(str(index) + '.', 'cyan')} {title:<{title_width}} {ansi(hint, 'dim')}")
        print()
        print(ansi("  Tip:", "yellow") + " targets can be IPs, domains, or full website URLs.")
        choice = input("\nSelect tool: ").strip().lower()
        if choice in {"q", "quit", "exit", str(len(menu))}:
            return 0
        if not choice.isdigit() or not 1 <= int(choice) <= len(menu):
            print(ansi("Invalid selection.", "red"))
            pause()
            continue
        action = menu[int(choice) - 1][2]
        if action is None:
            return 0
        try:
            print()
            action(timeout)
        except (CliError, ValueError, OSError) as exc:
            print(ansi(f"Error: {exc}", "red"))
        pause()


def draw_line_header() -> None:
    if sys.stdout.isatty():
        os.system("clear")
    print(ansi("IP Multitool", "bold"))
    print(ansi("Network intelligence TUI", "dim"))
    print("-" * 68)


def line_lookup(timeout: float) -> None:
    target = input("IP/domain/website URL (empty = your public IP): ").strip()
    args = argparse.Namespace(timeout=timeout, no_geo=False, no_rdap=False)
    print()
    print_lookup(build_lookup(target or None, args))


def line_whois(timeout: float) -> None:
    target = input("IP/domain/website URL: ").strip()
    if not target:
        raise CliError("Target is required")
    print()
    print_whois(build_whois(target, timeout))


def line_privacy(timeout: float) -> None:
    target = input("IP/domain/website URL (empty = your public IP): ").strip()
    print()
    print_privacy(build_privacy(target or None, timeout))


def line_http(timeout: float) -> None:
    url = input("URL or domain: ").strip()
    if not url:
        raise CliError("URL or domain is required")
    print()
    print_http_check(build_http_check(url, timeout))


def line_subnet(timeout: float) -> None:
    value = input("IP or CIDR (example: 192.168.1.42/24): ").strip()
    if not value:
        raise CliError("IP or CIDR is required")
    print()
    print_subnet(build_subnet(value))


def line_phone(timeout: float) -> None:
    number = input("Phone number: ").strip()
    if not number:
        raise CliError("Phone number is required")
    region = input("Default region for national numbers [AT]: ").strip() or "AT"
    print()
    print_phone(build_phone(number, region))


def line_headers(timeout: float) -> None:
    port = int(input("Listen port [8088]: ").strip() or "8088")
    wait = float(input("Wait seconds [120]: ").strip() or "120")
    print()
    from .cli import print_header_capture

    captures = start_header_capture("0.0.0.0", port, wait, True, False)
    for capture in captures:
        print_header_capture(capture)


def line_lan(timeout: float) -> None:
    network = input("CIDR network (empty = auto local subnet): ").strip() or None
    ports = input("Optional ports (none, web, top, 22,80) [none]: ").strip() or "none"
    print()
    print_lan_scan(build_lan_scan(network, None, 1024, 300, 96, ports, True))


def line_dns(timeout: float) -> None:
    domain = input("Domain or website URL: ").strip()
    if not domain:
        raise CliError("Domain is required")
    print()
    from .cli import clean_domain

    print_dns(dns_lookup(clean_domain(domain), timeout))


def line_self_ip(timeout: float) -> None:
    print(f"Public IP: {get_public_ip(timeout)}")


def line_scan(timeout: float) -> None:
    target = input("Host/IP to scan: ").strip()
    if not target:
        raise CliError("Target is required")
    ports_spec = input("Ports (top, web, mail, 80,443, 1-1024) [top]: ").strip() or "top"
    banner = (input("Grab banners? y/N: ").strip().lower() or "n").startswith("y")
    resolved = resolve_target(target, timeout)
    print()
    print_scan(resolved.ip, scan_ports(resolved.ip, parse_ports(ports_spec), timeout, banner))


def pause() -> None:
    input("\nPress Enter to return to the menu...")


def ansi(text: str, style: str) -> str:
    if not sys.stdout.isatty():
        return text
    codes = {
        "bold": "1",
        "dim": "2",
        "red": "31",
        "green": "32",
        "yellow": "33",
        "cyan": "36",
    }
    code = codes.get(style)
    if not code:
        return text
    return f"\033[{code}m{text}\033[0m"


def run_tui(timeout: float = 8.0) -> int:
    if sys.stdin.isatty() and sys.stdout.isatty() and os.environ.get("TERM"):
        try:
            return run_curses_tui(timeout)
        except curses.error:
            pass
    return run_line_tui(timeout)


def run_curses_tui(timeout: float = 8.0) -> int:
    curses.wrapper(lambda screen: TuiApp(screen, timeout).run())
    return 0
