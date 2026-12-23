"""Network leak / Tor status checks: public IP, Tor exit, DNS, STUN, local interfaces."""
from __future__ import annotations

import json
import os
import platform
import re
import secrets
import socket
import struct
import subprocess
from typing import Any

import requests

TIMEOUT = 12
UA = "OPSEC-TOR/1.0"
TOR_CHECK_URL = "https://check.torproject.org/api/ip"
IPIFY_URL = "https://api.ipify.org?format=json"
BASHWS_ID_URL = "https://bash.ws/id"
BASHWS_TEST_URL = "https://bash.ws/dnsleak/test/{id_}"
STUN_SERVERS = [
    ("stun.l.google.com", 19302),
    ("stun1.l.google.com", 19302),
    ("stun.cloudflare.com", 3478),
    ("stun.nextcloud.com", 443),
]


class LeakError(Exception):
    pass


def _proxies(proxy: str | None = None) -> dict[str, str] | None:
    proxy = proxy or os.environ.get("OPSEC_SOCKS_PROXY") or None
    if not proxy:
        return None
    return {"http": proxy, "https": proxy}


def _get_json(url: str, proxy: str | None = None, timeout: float = TIMEOUT) -> Any:
    try:
        r = requests.get(url, timeout=timeout, headers={"User-Agent": UA}, proxies=_proxies(proxy))
        r.raise_for_status()
        return r.json()
    except Exception as exc:
        raise LeakError(f"request failed: {exc}") from exc


def check_tor(proxy: str | None = None, timeout: float = TIMEOUT) -> dict[str, Any]:
    """Query check.torproject.org. Returns {'is_tor': bool, 'ip': str}."""
    data = _get_json(TOR_CHECK_URL, proxy, timeout)
    return {"is_tor": bool(data.get("IsTor", False)), "ip": data.get("IP", "")}


def public_ip(proxy: str | None = None, timeout: float = TIMEOUT) -> str:
    return str(_get_json(IPIFY_URL, proxy, timeout).get("ip", ""))


def proxy_env() -> dict[str, str]:
    keys = ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY", "http_proxy", "https_proxy", "all_proxy")
    return {k: os.environ[k] for k in keys if os.environ.get(k)}


def local_ip() -> str:
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("10.255.255.255", 1))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except OSError:
        return "unknown"


def local_hostname() -> dict[str, str]:
    return {"hostname": socket.gethostname(), "fqdn": socket.getfqdn()}


def system_dns_servers() -> list[str]:
    servers: list[str] = []
    try:
        if platform.system() == "Windows":
            out = subprocess.run(["ipconfig", "/all"], capture_output=True, text=True, timeout=10).stdout
            for line in out.splitlines():
                if "DNS Servers" in line or "DNS-серверы" in line or re.search(r"DNS.+\d+\.\d+\.\d+\.\d+", line):
                    found = re.findall(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", line)
                    for f in found:
                        if f not in servers:
                            servers.append(f)
        else:
            for path in ("/etc/resolv.conf",):
                try:
                    with open(path, "r", encoding="utf-8", errors="ignore") as fh:
                        for line in fh:
                            m = re.search(r"nameserver\s+(\S+)", line)
                            if m and m.group(1) not in servers:
                                servers.append(m.group(1))
                except OSError:
                    pass
    except Exception:
        pass
    return servers


def dns_leak_test(proxy: str | None = None, timeout: float = TIMEOUT) -> dict[str, Any]:
    """Resolve random bash.ws probes via the system resolver, then list resolvers seen."""
    try:
        ident = str(_get_json(BASHWS_ID_URL, proxy, timeout)).strip()
        if not ident.isdigit():
            raise LeakError("unexpected id from bash.ws")
    except LeakError:
        raise
    except Exception as exc:
        raise LeakError(f"bash.ws id failed: {exc}") from exc
    probes = []
    for _ in range(6):
        label = secrets.token_hex(4)
        name = f"{label}.{ident}.bash.ws"
        try:
            ip = socket.gethostbyname(name)
            probes.append({"name": name, "ip": ip})
        except OSError as exc:
            probes.append({"name": name, "error": str(exc)})
    data = _get_json(BASHWS_TEST_URL.format(id_=ident), proxy, timeout)
    rows = []
    for item in data if isinstance(data, list) else []:
        if not isinstance(item, dict):
            continue
        rows.append({
            "ip": item.get("ip", ""),
            "country": item.get("country_name", item.get("country", "")),
            "asn": item.get("asn", ""),
            "type": item.get("type", ""),
        })
    dns_servers = [r for r in rows if r.get("type") == "dns"]
    return {"probes": probes, "dns_servers": dns_servers, "raw": rows}


def _stun_once(host: str, port: int, timeout: float = 3.0) -> str | None:
    tid = os.urandom(12)
    req = struct.pack(">HHI", 0x0001, 0, 0x2112A442) + tid
    try:
        infos = socket.getaddrinfo(host, port, socket.AF_INET, socket.SOCK_DGRAM)
    except OSError:
        return None
    family, stype, proto, _, addr = infos[0]
    sock = socket.socket(family, stype, proto)
    sock.settimeout(timeout)
    try:
        sock.sendto(req, addr)
        data, _ = sock.recvfrom(1024)
    except OSError:
        return None
    finally:
        sock.close()
    if len(data) < 20:
        return None
    msg_type, msg_len, cookie = struct.unpack(">HHI", data[:8])
    if cookie != 0x2112A442 or msg_type != 0x0101:
        return None
    pos = 20
    end = 20 + msg_len
    while pos + 4 <= min(end, len(data)):
        attr_type, attr_len = struct.unpack(">HH", data[pos:pos + 4])
        val = data[pos + 4:pos + 4 + attr_len]
        pos += 4 + attr_len + ((4 - attr_len % 4) % 4)
        if attr_type == 0x0020 and len(val) >= 8:
            family = val[1]
            if family == 0x01:
                xport, xip = struct.unpack(">H", val[2:4])[0], val[4:8]
                ip_int = struct.unpack(">I", xip)[0] ^ 0x2112A442
                return socket.inet_ntoa(struct.pack(">I", ip_int))
    return None


def stun_public_ip(timeout: float = 3.0) -> dict[str, Any]:
    """Ask public STUN servers what IP your UDP traffic appears from (VPN/Tor leak hint)."""
    seen: list[str] = []
    for host, port in STUN_SERVERS:
        ip = _stun_once(host, port, timeout)
        if ip and ip not in seen:
            seen.append(ip)
    return {"ips": seen, "leaked_udp": seen[0] if seen else None}


def full_report(proxy: str | None = None) -> dict[str, Any]:
    report: dict[str, Any] = {"tor": None, "public_ip": None, "dns": None,
                              "stun": None, "env_proxy": proxy_env(),
                              "system_dns": system_dns_servers(),
                              "local": local_ip(), "host": local_hostname(),
                              "errors": {}}
    try:
        report["tor"] = check_tor(proxy)
        report["public_ip"] = report["tor"].get("ip") or public_ip(proxy)
    except Exception as exc:
        report["errors"]["tor"] = str(exc)
        try:
            report["public_ip"] = public_ip(proxy)
        except Exception as exc2:
            report["errors"]["public_ip"] = str(exc2)
    try:
        report["dns"] = dns_leak_test(proxy)
    except Exception as exc:
        report["errors"]["dns"] = str(exc)
    try:
        report["stun"] = stun_public_ip()
    except Exception as exc:
        report["errors"]["stun"] = str(exc)
    return report
