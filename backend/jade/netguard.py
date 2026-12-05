"""Offline guard.

Jade promises that no code or data leaves the machine. This module enforces
it inside the process: every outbound socket connection is checked, and
anything other than loopback or the configured model endpoint is refused
and recorded. The Settings screen shows the counters.
"""
from __future__ import annotations

import ipaddress
import socket
import threading
import time
from urllib.parse import urlparse

_lock = threading.Lock()
_allowed_ips: set[str] = set()
_allowed_host: str | None = None
_state = {"enabled": False, "blocked": 0, "allowed_model_calls": 0, "model_requests": 0, "recent_blocked": [], "site_connections": 0}
_site_targets: dict[tuple[str, int], int] = {}  # (ip, port) -> active website scans allowed to reach it
_orig_getaddrinfo = socket.getaddrinfo
_orig_connect = socket.socket.connect
_orig_connect_ex = socket.socket.connect_ex


def raw_getaddrinfo(*args, **kwargs):
    """DNS lookup that bypasses the model-host bookkeeping (used by the website scan's own guard)."""
    return _orig_getaddrinfo(*args, **kwargs)


class allow_target:
    """Allow outbound connections to one validated public (ip, port) for the duration of a website scan.

    Everything else stays blocked: the model host remains the only other permitted destination.
    """

    def __init__(self, ip: str, port: int = 443):
        self.key = (str(ip), int(port))

    def __enter__(self):
        with _lock:
            _site_targets[self.key] = _site_targets.get(self.key, 0) + 1
        return self

    def __exit__(self, *exc):
        with _lock:
            n = _site_targets.get(self.key, 0) - 1
            if n <= 0:
                _site_targets.pop(self.key, None)
            else:
                _site_targets[self.key] = n
        return False


def set_model_endpoint(url: str) -> None:
    global _allowed_host
    host = urlparse(url).hostname
    ips: set[str] = set()
    if host:
        try:
            for h in {host, *_proxy_hosts()}:
                for info in _orig_getaddrinfo(h, None):
                    ips.add(info[4][0])
        except OSError:
            pass
    with _lock:
        _allowed_host = host
        _allowed_ips.clear()
        _allowed_ips.update(ips)


def _proxy_hosts() -> set[str]:
    """An outbound proxy configured for the process (HTTPS_PROXY and friends) is part of the path to the model host."""
    import os
    hosts = set()
    for k in ("HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy"):
        v = os.environ.get(k)
        if v:
            h = urlparse(v if "://" in v else f"http://{v}").hostname
            if h:
                hosts.add(h.lower())
    return hosts


def _getaddrinfo(host, *args, **kwargs):
    """Record the addresses the model host (or the configured proxy) resolves to, so a DNS rotation never trips the guard."""
    res = _orig_getaddrinfo(host, *args, **kwargs)
    h = host.decode() if isinstance(host, bytes) else host
    if h and (h.lower() == (_allowed_host or "").lower() or h.lower() in _proxy_hosts()):
        with _lock:
            for info in res:
                _allowed_ips.add(info[4][0])
    return res


def note_model_request() -> None:
    with _lock:
        _state["model_requests"] += 1


def _check(address) -> None:
    if not isinstance(address, tuple) or not address:
        return  # unix sockets
    host = str(address[0])
    try:
        ip = ipaddress.ip_address(host.split("%")[0])
        if ip.is_loopback and __import__("os").environ.get("JADE_ALLOW_LOOPBACK") == "1":
            return
    except ValueError:
        pass
    port = address[1] if len(address) > 1 else None
    with _lock:
        if (host, port) in _site_targets:
            _state["site_connections"] += 1
            return
        if host in _allowed_ips:
            _state["allowed_model_calls"] += 1
            return
        _state["blocked"] += 1
        _state["recent_blocked"] = ([{"address": f"{host}:{address[1] if len(address) > 1 else ''}", "at": time.time()}]
                                    + _state["recent_blocked"])[:10]
    raise PermissionError(f"Jade offline mode: outbound connection to {host} blocked")


def _connect(self, address):
    if self.family in (socket.AF_INET, socket.AF_INET6):
        _check(address)
    return _orig_connect(self, address)


def _connect_ex(self, address):
    if self.family in (socket.AF_INET, socket.AF_INET6):
        _check(address)
    return _orig_connect_ex(self, address)


def install() -> None:
    if _state["enabled"]:
        return
    socket.getaddrinfo = _getaddrinfo          # type: ignore[assignment]
    socket.socket.connect = _connect          # type: ignore[method-assign]
    socket.socket.connect_ex = _connect_ex    # type: ignore[method-assign]
    _state["enabled"] = True


def status() -> dict:
    with _lock:
        return {
            "offline_mode": _state["enabled"],
            "allowed_host": _allowed_host,
            "allowed_ips": sorted(_allowed_ips),
            "blocked_attempts": _state["blocked"],
            "model_connections": _state["allowed_model_calls"],
            "model_requests": _state["model_requests"],
            "site_connections": _state["site_connections"],
            "recent_blocked": list(_state["recent_blocked"]),
        }
