import socket

import pytest

from opsec_tor.core import leaks


def test_local_ip_returns_string():
    ip = leaks.local_ip()
    assert isinstance(ip, str) and ip


def test_local_hostname():
    info = leaks.local_hostname()
    assert isinstance(info, dict) and info.get("hostname")


def test_system_dns_list():
    servers = leaks.system_dns_servers()
    assert isinstance(servers, list)


def test_proxy_env():
    env = leaks.proxy_env()
    assert isinstance(env, dict)


def test_network_optional():
    try:
        ip = leaks.public_ip()
    except Exception as exc:
        pytest.skip(f"no network: {exc}")
    assert ip and "." in ip or ":" in ip
