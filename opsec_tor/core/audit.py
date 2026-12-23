"""Offline OPSEC audit: Tor Browser profile prefs and local host hygiene."""
from __future__ import annotations

import os
import re
from dataclasses import asdict, dataclass
from pathlib import Path

from . import leaks

SEVERITY_WEIGHT = {"ok": 1.0, "info": None, "warn": 0.5, "fail": 0.0}

_PREF_RE = re.compile(r'^\s*user_pref\(\s*"([^"]+)"\s*,\s*(.+?)\s*\)\s*;\s*$')


class AuditError(Exception):
    pass


@dataclass
class Finding:
    check: str
    title: str
    severity: str
    detail: str
    value: str = ""
    expected: str = ""

    def to_dict(self) -> dict:
        return asdict(self)


def parse_prefs(text: str) -> dict:
    """Parse user_pref lines from a Tor Browser / Firefox prefs.js."""
    prefs: dict = {}
    for line in (text or "").splitlines():
        match = _PREF_RE.match(line)
        if not match:
            continue
        key, raw = match.group(1), match.group(2).strip()
        if raw in ("true", "false"):
            prefs[key] = raw == "true"
        elif raw.startswith('"') and raw.endswith('"'):
            prefs[key] = raw[1:-1].replace('\\"', '"').replace("\\\\", "\\")
        else:
            try:
                prefs[key] = int(raw)
            except ValueError:
                try:
                    prefs[key] = float(raw)
                except ValueError:
                    prefs[key] = raw
    return prefs


def _bool(prefs: dict, key: str, want: bool, title: str, bad_severity: str = "warn",
          detail_ok: str = "", detail_bad: str = "") -> Finding:
    if key not in prefs:
        return Finding(key, title, "info", "pref not set in this profile (browser default applies)", value="unset",
                       expected=str(want).lower())
    value = bool(prefs[key])
    return Finding(key, title, "ok" if value == want else bad_severity,
                   detail_ok if value == want else detail_bad or f"expected {want}", value=str(value).lower(),
                   expected=str(want).lower())


def audit_prefs(prefs: dict) -> list[Finding]:
    findings: list[Finding] = []
    findings.append(_bool(prefs, "javascript.enabled", False, "JavaScript disabled",
                          bad_severity="fail", detail_ok="JS off by default",
                          detail_bad="JS is globally enabled; rely on NoScript / RFP or disable it"))
    findings.append(_bool(prefs, "webgl.disabled", True, "WebGL disabled", bad_severity="warn",
                          detail_ok="WebGL is off", detail_bad="WebGL can expose GPU/driver fingerprints"))
    findings.append(_bool(prefs, "media.peerconnection.enabled", False, "WebRTC disabled",
                          bad_severity="fail", detail_ok="WebRTC off",
                          detail_bad="WebRTC can leak the real local/public IP"))
    findings.append(_bool(prefs, "network.proxy.socks_remote_dns", True, "Remote DNS resolution",
                          bad_severity="fail", detail_ok="DNS goes through the proxy",
                          detail_bad="local DNS resolution can leak queries"))
    findings.append(_bool(prefs, "network.dns.disablePrefetch", True, "DNS prefetch disabled",
                          detail_ok="no speculative DNS", detail_bad="DNS prefetch can fire before proxy use"))
    findings.append(_bool(prefs, "media.navigator.enabled", False, "Media device API disabled",
                          detail_ok="navigator media API off", detail_bad="sites may enumerate/ask for devices"))
    findings.append(_bool(prefs, "privacy.resistFingerprinting", True, "Resist Fingerprinting enabled",
                          detail_ok="RFP on", detail_bad="fingerprint surface is wider"))
    findings.append(_bool(prefs, "browser.privatebrowsing.autostart", True, "Always private mode",
                          detail_ok="history is not persisted", detail_bad="browsing history is saved to disk"))
    findings.append(_bool(prefs, "browser.sessionstore.privacy_level", 2, "Session restore privacy",
                          detail_ok="form data not restored", detail_bad="not at level 2", bad_severity="warn"))

    referer = prefs.get("network.http.sendRefererHeader")
    if referer is None:
        findings.append(Finding("network.http.sendRefererHeader", "Referrer trimming", "info",
                                "pref not set", value="unset", expected="2 or 0"))
    else:
        ok = referer in (0, 2)
        findings.append(Finding("network.http.sendRefererHeader", "Referrer trimming", "ok" if ok else "warn",
                                "referrers limited to origin/same-site" if ok else "full referrer sent cross-site",
                                value=str(referer), expected="2 or 0"))

    sandbox = prefs.get("security.sandbox.content.level")
    if isinstance(sandbox, int) and sandbox >= 4:
        findings.append(Finding("security.sandbox.content.level", "Content sandbox", "ok",
                                f"level {sandbox}", value=str(sandbox), expected=">=4"))
    elif sandbox is not None:
        findings.append(Finding("security.sandbox.content.level", "Content sandbox", "warn",
                                f"weak sandbox level {sandbox}", value=str(sandbox), expected=">=4"))

    addons = prefs.get("extensions.enabledAddons") or ""
    names = [a.split(":")[0] for a in str(addons).split(";") if a]
    if names:
        findings.append(Finding("extensions.enabledAddons", "Enabled extensions", "info",
                                ", ".join(names), value=str(len(names))))
    else:
        findings.append(Finding("extensions.enabledAddons", "Enabled extensions", "ok",
                                "no custom extensions reported", value="0"))

    home = prefs.get("browser.startup.homepage")
    if isinstance(home, str) and home and home not in ("about:blank", "about:home", "about:newtab"):
        findings.append(Finding("browser.startup.homepage", "Startup homepage", "warn",
                                "custom homepage is loaded on every launch", value=home))
    else:
        findings.append(Finding("browser.startup.homepage", "Startup homepage", "ok",
                                "default/blank homepage", value=str(home or "default")))

    dl_dir = prefs.get("browser.download.dir")
    if isinstance(dl_dir, str) and dl_dir:
        findings.append(Finding("browser.download.dir", "Download directory", "info",
                                "downloads may land outside a cleaned container", value=dl_dir))
    for key in ("browser.download.useDownloadDir",):
        if prefs.get(key) is True:
            findings.append(Finding(key, "Auto-save downloads", "warn",
                                    "forced download dir is set; files persist on disk", value="true"))
    return findings


def score_findings(findings: list[Finding]) -> int:
    total = 0.0
    earned = 0.0
    for finding in findings:
        weight = SEVERITY_WEIGHT.get(finding.severity)
        if weight is None:
            continue
        total += 1.0
        earned += weight
    if total == 0:
        return 100
    return int(round(100 * earned / total))


def _candidate_roots() -> list[Path]:
    home = Path.home()
    roots = [home, home / "Desktop", home / "Downloads", home / "Documents"]
    if os.name == "nt":
        local = Path(os.environ.get("LOCALAPPDATA", home / "AppData" / "Local"))
        roots += [local, local / "Programs", home / "AppData" / "Roaming"]
    else:
        roots += [home / "opt", Path("/opt"), Path("/usr/local")]
    return [r for r in roots if r.exists()]


def find_profiles(root: str | Path | None = None, max_depth: int = 6) -> list[Path]:
    """Find Tor Browser profile directories (containing prefs.js) under common roots."""
    found: list[Path] = []
    seen: set[str] = set()
    if root:
        given = Path(root)
        if given.is_file():
            return [given] if given.name.lower() == "prefs.js" else []
        starts = [(given, 0)]
    else:
        starts = [(r, 0) for r in _candidate_roots()]
    while starts:
        current, depth = starts.pop()
        if depth > max_depth:
            continue
        key = str(current).lower()
        if key in seen:
            continue
        seen.add(key)
        try:
            entries = list(current.iterdir())
        except OSError:
            continue
        if (current / "prefs.js").is_file() and (
            "browser" in current.name.lower() or "profile" in current.name.lower()
            or (current / "times.json").is_file() or (current / "places.sqlite").is_file()
        ):
            found.append(current)
            continue
        for entry in entries:
            try:
                if not entry.is_dir() or entry.is_symlink():
                    continue
                name = entry.name.lower()
                if entry.name.startswith(".") or name in ("node_modules", "__pycache__", "cache", "cache2", "startupcache"):
                    continue
                starts.append((entry, depth + 1))
            except OSError:
                continue
    return sorted(set(found), key=lambda p: str(p).lower())


def audit_profile(profile: str | Path) -> dict:
    path = Path(profile)
    prefs_path = path / "prefs.js" if path.is_dir() else path
    if not prefs_path.is_file():
        raise AuditError(f"prefs.js not found at {prefs_path}")
    try:
        text = prefs_path.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        raise AuditError(f"cannot read {prefs_path}: {exc}") from exc
    prefs = parse_prefs(text)
    findings = audit_prefs(prefs)
    return {
        "profile": str(path),
        "prefs_count": len(prefs),
        "findings": [f.to_dict() for f in findings],
        "score": score_findings(findings),
    }


def system_findings() -> list[Finding]:
    findings: list[Finding] = []
    host = leaks.local_hostname()
    if host.get("hostname"):
        sev = "warn" if any(ch.isdigit() for ch in host.get("hostname", "")) or "-" in host.get("hostname", "") else "info"
        findings.append(Finding("system.hostname", "Hostname", sev,
                                "hostname may identify the machine or owner" if sev == "warn" else "hostname visible to local apps",
                                value=host.get("hostname", "")))
    try:
        dns = leaks.system_dns_servers()
    except Exception:
        dns = []
    if dns:
        findings.append(Finding("system.dns", "System DNS servers", "info", ", ".join(dns), value=", ".join(dns)))
    env_proxy = leaks.proxy_env()
    if env_proxy:
        findings.append(Finding("system.proxy_env", "Proxy environment", "info",
                                ", ".join(f"{k}={v}" for k, v in env_proxy.items()), value=str(len(env_proxy))))
    else:
        findings.append(Finding("system.proxy_env", "Proxy environment", "info",
                                "no proxy env vars; apps without their own proxy config use the clearnet",
                                value="none"))
    findings.append(Finding("system.local_ip", "Local interface address", "info",
                            "RFC1918/link-local address visible to LAN peers and WebRTC unless blocked",
                            value=leaks.local_ip()))
    return findings


def run_audit(profile: str | Path | None = None, browser_root: str | Path | None = None) -> dict:
    profiles = []
    if profile:
        profiles = [Path(profile)]
    else:
        profiles = find_profiles(browser_root) if browser_root else find_profiles()
    result = {"profiles": [str(p) for p in profiles], "profile": None, "score": None, "findings": [],
              "system": [f.to_dict() for f in system_findings()], "errors": []}
    if profiles:
        chosen = profiles[0]
        try:
            info = audit_profile(chosen)
            result["profile"] = info["profile"]
            result["prefs_count"] = info["prefs_count"]
            result["score"] = info["score"]
            result["findings"] = info["findings"]
        except AuditError as exc:
            result["errors"].append(str(exc))
    else:
        result["errors"].append("no Tor Browser profile found; pass a path to prefs.js")
    return result
