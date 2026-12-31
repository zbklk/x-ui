"""Management access policy shared by Gunicorn, Flask and the root CLI."""
from __future__ import annotations

from dataclasses import dataclass
import ipaddress
import os
import re
from urllib.parse import urlsplit

DEFAULT_HOSTS = ("localhost", "127.0.0.1", "[::1]")
RESERVED_PREFIXES = ("/api", "/static", "/healthz", "/sub")


def validate_base_path(value):
    if not value or value == "/":
        return ""
    if not isinstance(value, str):
        raise ValueError("PANEL_BASE_PATH must be a string")
    cleaned = "/" + value.strip().strip("/")
    if not re.fullmatch(r"/[A-Za-z0-9_-]{4,64}", cleaned) or cleaned in RESERVED_PREFIXES:
        raise ValueError("PANEL_BASE_PATH must be 4–64 letters, digits, _ or - (not a reserved route)")
    return cleaned


def rate_limit_key(raw_address):
    """Aggregate public IPv6 clients by /64 to prevent address rotation bypass."""
    if not raw_address:
        return "unknown"
    try:
        address = ipaddress.ip_address(raw_address)
        if isinstance(address, ipaddress.IPv6Address):
            if address.ipv4_mapped:
                return str(address.ipv4_mapped)
            if address.is_loopback:
                return "::1"
            return str(ipaddress.IPv6Network((address, 64), strict=False))
        return str(address)
    except ValueError:
        return str(raw_address)[:64]


@dataclass(frozen=True)
class AccessPolicy:
    mode: str
    bind: str
    address: object
    port: int
    tls: bool
    hosts: tuple
    networks: tuple
    base_path: str = ""
    strict_host: bool = False

    @classmethod
    def from_env(cls, env=None):
        env = os.environ if env is None else env
        mode = env.get("PANEL_ACCESS", "private")
        if mode not in ("public", "private"):
            raise ValueError("PANEL_ACCESS must be public or private")
        bind = env.get("PANEL_BIND", "127.0.0.1:54322")
        try:
            parsed = urlsplit("//" + bind)
            address, port = ipaddress.ip_address(parsed.hostname), parsed.port
            if parsed.username or parsed.password or parsed.path or not port or not 1024 <= port <= 65535:
                raise ValueError()
        except (ValueError, TypeError):
            raise ValueError("PANEL_BIND requires an IP address and port 1024–65535") from None
        if mode == "private" and not address.is_loopback:
            raise ValueError("Use panelctl access public to enable a public listener")
        tls = env.get("PANEL_TLS", "off")
        if tls not in ("on", "off"):
            raise ValueError("PANEL_TLS must be on or off")
        if mode == "public" and tls != "on":
            raise ValueError("Public management access requires HTTPS; use private mode until a certificate is configured")
        clients = env.get("PANEL_ALLOWED_CLIENTS", "0.0.0.0/0,::/0" if mode == "public" else "127.0.0.0/8,::1/128")
        networks = tuple(ipaddress.ip_network(n.strip()) for n in clients.split(",") if n.strip())
        if not networks:
            raise ValueError("PANEL_ALLOWED_CLIENTS cannot be empty")
        hosts = tuple(h.strip().lower().strip("[]") for h in env.get("PANEL_ALLOWED_HOSTS", ",".join(DEFAULT_HOSTS)).split(",") if h.strip())
        base_path = validate_base_path(env.get("PANEL_BASE_PATH", ""))
        strict_raw = env.get("PANEL_STRICT_HOST", "off")
        if strict_raw not in ("on", "off"):
            raise ValueError("PANEL_STRICT_HOST must be on or off")
        return cls(mode, bind, address, port, tls == "on", hosts, networks, base_path, strict_raw == "on")

    def accepts_host(self, raw_host):
        try:
            parsed = urlsplit("//" + raw_host)
            hostname = parsed.hostname
            # Reject userinfo, unbracketed IPv6, invalid ports and authority tricks.
            if not hostname or parsed.username or parsed.password or parsed.path or parsed.query or parsed.fragment:
                return False
            _ = parsed.port
            hostname = hostname.lower()
            if hostname in self.hosts:
                return True
            if self.mode == "public" and not self.strict_host:
                # Literal IP access works without discovering the machine's public
                # address unless strict domain-only host checking is enabled.
                ipaddress.ip_address(hostname)
                return True
        except (TypeError, ValueError):
            pass
        return False

    def accepts_client(self, raw_address):
        try:
            address = ipaddress.ip_address(raw_address)
            if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped:
                address = address.ipv4_mapped
            return any(address in network for network in self.networks)
        except (ValueError, TypeError):
            return False


def make_bind(address, port):
    address = ipaddress.ip_address(address)
    return f"[{address}]:{port}" if address.version == 6 else f"{address}:{port}"


def access_url(policy, public_address=""):
    address = public_address if policy.mode == "public" else str(policy.address)
    address = address or "VPS_IP"
    if ":" in address and not address.startswith("["):
        address = "[" + address + "]"
    suffix = f"{policy.base_path}/" if policy.base_path else "/"
    return f"{'https' if policy.tls else 'http'}://{address}:{policy.port}{suffix}"
