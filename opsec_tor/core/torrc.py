"""Hardening config generators: torrc snippet, proxychains, kill-switch rules.

Everything here is plain text generated offline; nothing is applied automatically.
"""
from __future__ import annotations

from dataclasses import dataclass, field

PORT_MIN = 1024
PORT_MAX = 65535
FIREWALL_PLATFORMS = ("nftables", "ufw", "windows", "pf")


class TorrcError(Exception):
    """Invalid hardening option."""


def _port(name: str, value: int) -> int:
    if not isinstance(value, int) or isinstance(value, bool) or not (PORT_MIN <= value <= PORT_MAX):
        raise TorrcError(f"{name} must be an integer between {PORT_MIN} and {PORT_MAX}")
    return value


@dataclass
class TorrcOptions:
    socks_port: int = 9050
    control_port: int = 9051
    strict_exit: bool = True
    exclude_exit_nodes: str = ""
    strict_nodes: str = ""
    use_bridges: bool = False
    bridges: list[str] = field(default_factory=list)
    disable_ipv6: bool = True
    client_only: bool = True
    isolate_streams: bool = True
    log_level: str = "notice"
    circuit_build_timeout: int = 0
    new_circuit_period: int = 0


def build_torrc(opts: TorrcOptions | None = None, comment: bool = True) -> str:
    """Render a torrc fragment with comments. Raises TorrcError on bad input."""
    opts = opts or TorrcOptions()
    socks = _port("socks_port", opts.socks_port)
    control = _port("control_port", opts.control_port)
    if control == socks:
        raise TorrcError("control_port must differ from socks_port")
    level = opts.log_level.lower().strip()
    if level not in {"debug", "info", "notice", "warn", "err"}:
        raise TorrcError("log_level must be one of debug, info, notice, warn, err")
    if opts.circuit_build_timeout < 0 or opts.new_circuit_period < 0:
        raise TorrcError("timeout and period values must be non-negative")

    def head(text: str) -> list[str]:
        return [f"# {text}"] if comment else []

    lines: list[str] = []
    lines += head("OPSEC-TOR hardening snippet. Merge under [torrc] of Tor Browser or append to torrc.")
    lines.append(f"SocksPort 127.0.0.1:{socks}")
    lines.append(f"ControlPort 127.0.0.1:{control}")
    lines.append("CookieAuthentication 1")
    lines.append("")
    lines += head("Never listen on a public interface")
    lines.append("ClientOnly 1" if opts.client_only else "ClientOnly 0")
    lines.append("")
    if opts.disable_ipv6:
        lines += head("Keep leaks off IPv6")
        lines.append("ClientUseIPv6 0")
        lines.append("")
    lines += head("Exit policy hardening: reject known bad relays and bad exits")
    excludes = ["{cn}", "{hk}", "{mo}", "{ru}", "{ir}", "{kp}", "{sy}", "{pk}", "{by}", "{cu}", "{eg}", "{mm}", "{vn}"]
    extra = [x.strip() for x in opts.strict_nodes.split(",") if x.strip()]
    excludes.extend(x for x in extra if x not in excludes)
    lines.append("ExcludeNodes " + ",".join(excludes))
    lines.append("StrictNodes 1")
    if opts.strict_exit:
        lines += head("Exit nodes limited to the listed countries; add or remove as your threat model needs")
        lines.append("ExitNodes {us},{de},{nl},{se},{ch},{ro},{is}")
    if opts.exclude_exit_nodes.strip():
        lines.append(f"ExcludeExitNodes {opts.exclude_exit_nodes.strip()}")
    lines.append("")
    if opts.isolate_streams:
        lines += head("One exit per stream - limits cross-site correlation")
        lines.append("IsolateDestAddr 1")
        lines.append("IsolateDestPort 1")
        lines.append("")
    if opts.use_bridges or opts.bridges:
        lines += head("Bridges (obfs4 / snowflake). Fill them from https://bridges.torproject.org")
        lines.append("UseBridges 1")
        for bridge in opts.bridges:
            b = bridge.strip()
            if b:
                lines.append(f"Bridge {b}")
        if not any(b.strip() for b in opts.bridges):
            lines.append("Bridge obfs4 <ip>:<port> <fingerprint> cert=<cert> iat-mode=0")
        lines.append("ClientTransportPlugin obfs4 exec <path-to-obfs4proxy>")
        lines.append("")
    if opts.circuit_build_timeout:
        lines.append(f"CircuitBuildTimeout {opts.circuit_build_timeout}")
    if opts.new_circuit_period:
        lines.append(f"NewCircuitPeriod {opts.new_circuit_period}")
    lines.append(f"Log {level} file <path-to-tor.log>")
    lines.append("")
    return "\n".join(lines)


def build_proxychains(chain_type: str = "strict", socks_port: int = 9050,
                      socks_host: str = "127.0.0.1", dns_remote: bool = True,
                      timeout_ms: int = 8000) -> str:
    """Render a proxychains.conf (v4) routed through Tor's SOCKS5 listener."""
    chain = chain_type.lower().strip()
    if chain not in {"strict", "dynamic", "random"}:
        raise TorrcError("chain_type must be strict, dynamic or random")
    port = _port("socks_port", socks_port)
    host = socks_host.strip() or "127.0.0.1"
    if any(c.isspace() for c in host):
        raise TorrcError("socks_host must not contain whitespace")
    if timeout_ms <= 0:
        raise TorrcError("timeout_ms must be positive")
    lines = [
        "# OPSEC-TOR proxychains.conf - all TCP goes through Tor",
        f"{chain}_chain",
        "proxy_dns" if dns_remote else "# proxy_dns disabled: DNS will leak",
        "tcp_read_time_out 15000",
        f"tcp_connect_time_out {timeout_ms}",
        "[ProxyList]",
        f"socks5 {host} {port}",
        "",
    ]
    return "\n".join(lines)


def build_firewall_rules(platform: str, socks_port: int = 9050) -> str:
    """Return kill-switch rules that only let Tor and loopback traffic out."""
    plat = platform.lower().strip()
    if plat not in FIREWALL_PLATFORMS:
        raise TorrcError(f"platform must be one of {', '.join(FIREWALL_PLATFORMS)}")
    port = _port("socks_port", socks_port)
    if plat == "nftables":
        return (
            "#!/usr/sbin/nft -f\n"
            "# Kill-switch: allow loopback, established flows and tor user; drop the rest.\n"
            "flush ruleset\n"
            "table inet opsec {\n"
            "    chain output {\n"
            "        type filter hook output priority 0; policy drop;\n"
            "        oifname \"lo\" accept\n"
            "        ct state established,related accept\n"
            "        meta skuid debian-tor accept\n"
            "        meta skuid tor accept\n"
            "        udp dport 53 drop\n"
            "        tcp dport 53 drop\n"
            "    }\n"
            "    chain input {\n"
            "        type filter hook input priority 0; policy drop;\n"
            "        iifname \"lo\" accept\n"
            "        ct state established,related accept\n"
            "    }\n"
            "}\n"
            f"# Tor's socks port {port} is only reachable via loopback by the tor user.\n"
        )
    if plat == "ufw":
        return (
            "# Kill-switch via ufw. Run as root.\n"
            "# Outbound deny-by-default: only loopback and Tor relay ports get out.\n"
            "ufw --force reset\n"
            "ufw default deny incoming\n"
            "ufw default deny outgoing\n"
            "ufw allow in on lo\n"
            "ufw allow out on lo\n"
            "ufw allow out to 127.0.0.1\n"
            f"ufw allow out to 127.0.0.1 port {port} proto tcp\n"
            "# Tor needs to reach relays on 443/9001/9030 and bridges on their own ports.\n"
            "ufw allow out proto tcp to any port 443,9001,9030\n"
            "# Allow DNS only through Tor's DNSPort on loopback (set DNSPort 127.0.0.1:5353 in torrc).\n"
            "ufw allow out to 127.0.0.1 port 5353 proto udp\n"
            "ufw enable\n"
            "# Undo: ufw --force reset\n"
        )
    if plat == "windows":
        return (
            "# Windows kill-switch. Run in an elevated PowerShell.\n"
            "New-NetFirewallRule -DisplayName 'OPSEC-TOR block outbound' -Direction Outbound -Action Block -Profile Any\n"
            "New-NetFirewallRule -DisplayName 'OPSEC-TOR allow loopback' -Direction Outbound -Action Allow -RemoteAddress 127.0.0.1\n"
            "New-NetFirewallRule -DisplayName 'OPSEC-TOR allow Tor' -Direction Outbound -Action Allow -Program \"C:\\Program Files\\Tor Browser\\Browser\\TorBrowser\\Tor\\tor.exe\"\n"
            "New-NetFirewallRule -DisplayName 'OPSEC-TOR allow Tor relay ports' -Direction Outbound -Action Allow -Protocol TCP -RemotePort 443,9001,9030\n"
            "# To remove the kill-switch: Get-NetFirewallRule -DisplayName 'OPSEC-TOR *' | Remove-NetFirewallRule\n"
        )
    return (
        "# macOS pf kill-switch - /etc/pf.conf anchor 'opsec'\n"
        "anchor \"opsec\"\n"
        "load anchor \"opsec\" from \"/etc/pf.opsec.conf\"\n"
        "# /etc/pf.opsec.conf:\n"
        "block drop out all\n"
        "pass out on lo0 all\n"
        "pass out proto tcp to any port { 443, 9001, 9030 } keep state\n"
        "# Reload with: sudo pfctl -f /etc/pf.conf && sudo pfctl -e\n"
    )


def format_eta(seconds: float) -> str:
    """Format an ETA like 0:45, 12:03 or 3h 05m."""
    if seconds is None or seconds != seconds or seconds < 0:
        return "unknown"
    seconds = int(seconds)
    if seconds < 60:
        return f"{seconds}s"
    if seconds < 3600:
        return f"{seconds // 60}m {seconds % 60:02d}s"
    return f"{seconds // 3600}h {(seconds % 3600) // 60:02d}m"
