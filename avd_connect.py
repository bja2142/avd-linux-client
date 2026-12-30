#!/usr/bin/env python3
"""
avd_connect.py — Minimal, zero-dependency Linux launcher for Azure Virtual Desktop (AVD)
with hardware smartcard (PIV/CAC) passthrough via FreeRDP 3.

Supports both Azure Commercial (*.wvd.microsoft.com) and Azure US Government
(*.wvd.azure.us), auto-detecting the target cloud from your .rdpw/.rdp profile.

Security & Provenance Design:
  - Pure Python 3 standard library only (zero third-party packages).
  - Delegates RDP and MS-RDPESC smartcard redirection exclusively to official FreeRDP 3.
  - Strict host allowlist: only contacts publicly documented Microsoft Entra ID and
    Azure Virtual Desktop endpoints for the selected cloud.
  - Strict TLS verification against the OS trust store; never uses /cert:ignore.
  - OAuth access tokens stay strictly in memory and are never written to disk.
  - Smartcard private keys never leave hardware; PINs are never read by this script.
"""

from __future__ import annotations

import argparse
import base64
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import shlex
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
from typing import Iterable
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET

# ---------------------------------------------------------------------------
# Publicly Documented Microsoft Azure / Entra ID Cloud Endpoints
#
# All constants below are standard, public Microsoft cloud endpoints — no
# tenant-, agency-, or organization-specific infrastructure is embedded here.
#
# Public references:
#   - Entra ID national cloud authorities:
#       https://learn.microsoft.com/en-us/entra/identity-platform/authentication-national-cloud
#   - Azure Virtual Desktop workspace / ARM feed discovery URLs:
#       https://learn.microsoft.com/en-us/azure/virtual-desktop/users/connect-windows
#   - Microsoft first-party AVD Client Application ID (a85cf173-...):
#       https://learn.microsoft.com/en-us/azure/virtual-desktop/set-up-mfa
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class CloudProfile:
    name: str
    auth_host: str
    feed_host: str
    webclient_url: str
    feed_url: str
    avd_scope: str
    gateway_suffix: str
    auth_suffix: str
    exact_hosts: frozenset[str]
    needs_com_native_redirect: bool


CLOUDS: dict[str, CloudProfile] = {
    "commercial": CloudProfile(
        name="commercial",
        auth_host="login.microsoftonline.com",
        feed_host="rdweb.wvd.microsoft.com",
        webclient_url="https://client.wvd.microsoft.com/arm/webclient/index.html",
        feed_url="https://rdweb.wvd.microsoft.com/api/arm/feeddiscovery",
        avd_scope="https://www.wvd.microsoft.com/.default",
        gateway_suffix=".wvd.microsoft.com",
        auth_suffix=".microsoftonline.com",
        exact_hosts=frozenset(
            {
                "login.microsoftonline.com",
                "rdweb.wvd.microsoft.com",
                "client.wvd.microsoft.com",
                "www.wvd.microsoft.com",
            }
        ),
        needs_com_native_redirect=False,
    ),
    "usgov": CloudProfile(
        name="usgov",
        auth_host="login.microsoftonline.us",
        feed_host="rdweb.wvd.azure.us",
        webclient_url="https://client.wvd.azure.us/arm/webclient/index.html",
        feed_url="https://rdweb.wvd.azure.us/api/arm/feeddiscovery",
        avd_scope="https://www.wvd.azure.us/.default",
        gateway_suffix=".wvd.azure.us",
        auth_suffix=".microsoftonline.us",
        exact_hosts=frozenset(
            {
                "login.microsoftonline.us",
                "rdweb.wvd.azure.us",
                "client.wvd.azure.us",
                "www.wvd.azure.us",
            }
        ),
        needs_com_native_redirect=True,
    ),
}

# Official Microsoft first-party Azure Virtual Desktop public client ID
# Source: https://learn.microsoft.com/en-us/azure/virtual-desktop/set-up-mfa
AVD_CLIENT_ID = "a85cf173-4192-42f8-81fa-777a763e6e2c"

# Standard Microsoft OAuth2 public native-client redirect URIs
AVD_NATIVE_REDIRECT_COM = "https://login.microsoftonline.com/common/oauth2/nativeclient"
AVD_NATIVE_REDIRECT_US = "https://login.microsoftonline.us/common/oauth2/nativeclient"
ALLOWED_REDIRECT_URIS = frozenset({AVD_NATIVE_REDIRECT_COM, AVD_NATIVE_REDIRECT_US})

# FreeRDP < 3.34 passes `avd-access:` through winpr_asprintf(), so `%` must be doubled (`%%`).
# Microsoft registers the AVD public client (a85cf173-...) with the `.com` nativeclient
# redirect_uri even on Azure USGov (login.microsoftonline.us); omitting this causes AADSTS50011.
# Reference: https://github.com/FreeRDP/FreeRDP/issues/10656
FREERDP_COM_NATIVE_REDIRECT_FORMAT = (
    "https%%3A%%2F%%2Flogin.microsoftonline.com%%2Fcommon%%2Foauth2%%2Fnativeclient"
)

DEFAULT_CONFIG_DIR = Path(
    os.environ.get("XDG_CONFIG_HOME", Path.home() / ".config")
) / "avd-smartcard"
DEFAULT_PROFILES_DIR = DEFAULT_CONFIG_DIR / "profiles"
SCRIPT_DIR = Path(__file__).resolve().parent

HTTP_TIMEOUT_SECONDS = 20
MAX_HTTP_BYTES = 5 * 1024 * 1024  # 5 MiB safety cap


# ---------------------------------------------------------------------------
# Strict URL, Hostname & Cloud Detection
# ---------------------------------------------------------------------------


def _matches_suffix(host: str, suffix: str) -> bool:
    """Strict subdomain check (suffix must start with '.')."""
    return host.endswith(suffix) and len(host) > len(suffix)


def is_allowed_host(host: str, cloud: CloudProfile) -> bool:
    """Return True iff host is an allowlisted Microsoft AVD/Entra host for `cloud`."""
    if not host:
        return False
    normalized = host.strip().lower().rstrip(".")
    if not normalized or any(c.isspace() for c in normalized):
        return False
    if normalized in cloud.exact_hosts:
        return True
    return _matches_suffix(normalized, cloud.gateway_suffix) or _matches_suffix(
        normalized, cloud.auth_suffix
    )


def is_allowed_gateway_host(host: str, cloud: CloudProfile) -> bool:
    """Return True iff host is a Microsoft AVD gateway host for `cloud`."""
    if not host:
        return False
    normalized = host.strip().lower().rstrip(".")
    bare = cloud.gateway_suffix.lstrip(".")
    return normalized == bare or _matches_suffix(normalized, cloud.gateway_suffix)


def detect_cloud_from_host(host: str) -> CloudProfile | None:
    """Infer Azure cloud (commercial vs usgov) from a gateway hostname."""
    if not host:
        return None
    normalized = host.strip().lower().rstrip(".")
    for profile in CLOUDS.values():
        if is_allowed_gateway_host(normalized, profile):
            return profile
    return None


def detect_cloud_from_rdp(props: dict[str, tuple[str, str]]) -> CloudProfile | None:
    """Infer the target Azure cloud from properties inside an .rdp/.rdpw file."""
    for key in ("gatewayhostname", "full address", "alternate full address"):
        entry = props.get(key)
        if entry:
            host = entry[1].split(":", 1)[0]
            detected = detect_cloud_from_host(host)
            if detected is not None:
                return detected
    hub = props.get("hubdiscoverygeourl")
    if hub:
        parsed = urllib.parse.urlparse(hub[1])
        if parsed.hostname:
            detected = detect_cloud_from_host(parsed.hostname)
            if detected is not None:
                return detected
    return None


def validate_allowed_url(url: str, cloud: CloudProfile) -> urllib.parse.ParseResult:
    """Validate that a URL is HTTPS on port 443 to an allowlisted host for `cloud`."""
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme != "https":
        raise ValueError(f"Blocked non-HTTPS URL: {url!r}")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError(f"Blocked URL containing embedded credentials: {url!r}")
    host = parsed.hostname or ""
    if not is_allowed_host(host, cloud):
        raise ValueError(f"Blocked URL outside {cloud.name} allowlist: {host!r}")
    if parsed.port not in (None, 443):
        raise ValueError(f"Blocked URL with non-443 port {parsed.port}: {url!r}")
    return parsed


class _AllowlistedRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Enforce host allowlist on every HTTP redirect and protect Bearer tokens."""

    def __init__(self, cloud: CloudProfile) -> None:
        super().__init__()
        self._cloud = cloud

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        old_parsed = urllib.parse.urlparse(req.full_url)
        resolved = urllib.parse.urljoin(req.full_url, newurl)
        new_parsed = validate_allowed_url(resolved, self._cloud)
        redirected = super().redirect_request(req, fp, code, msg, headers, resolved)
        if redirected is None:
            return None
        old_host = (old_parsed.hostname or "").lower()
        new_host = (new_parsed.hostname or "").lower()
        if old_host != new_host and not is_allowed_gateway_host(new_host, self._cloud):
            redirected.remove_header("Authorization")
        return redirected


def _build_https_opener(cloud: CloudProfile) -> urllib.request.OpenerDirector:
    ctx = ssl.create_default_context()
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    return urllib.request.build_opener(
        urllib.request.HTTPSHandler(context=ctx),
        _AllowlistedRedirectHandler(cloud),
    )


def https_request(
    url: str,
    cloud: CloudProfile,
    *,
    method: str = "GET",
    headers: dict[str, str] | None = None,
    data: bytes | None = None,
) -> tuple[int, dict[str, str], bytes]:
    """Perform a strictly allowlisted, TLS-verified HTTPS request."""
    validate_allowed_url(url, cloud)
    req = urllib.request.Request(url, data=data, headers=headers or {}, method=method)
    opener = _build_https_opener(cloud)
    try:
        with opener.open(req, timeout=HTTP_TIMEOUT_SECONDS) as resp:
            body = resp.read(MAX_HTTP_BYTES + 1)
            if len(body) > MAX_HTTP_BYTES:
                raise ValueError(f"Response from {url} exceeded {MAX_HTTP_BYTES} byte limit")
            resp_headers = {k.lower(): v for k, v in resp.headers.items()}
            return resp.status, resp_headers, body
    except urllib.error.HTTPError as exc:
        err_body = exc.read(64 * 1024)
        detail = err_body.decode("utf-8", errors="replace").strip()
        raise RuntimeError(f"HTTP {exc.code} from {url}: {detail[:500]}") from exc


def fetch_verified_tls_fingerprint(
    host: str, cloud: CloudProfile, port: int = 443
) -> tuple[str, str]:
    """
    Connect to host:port using full OS CA + hostname TLS verification, and return
    (subject_cn, sha256_hex_fingerprint) of the verified leaf certificate.
    """
    if not is_allowed_host(host, cloud):
        raise ValueError(f"Refusing TLS probe to non-allowlisted host: {host!r}")
    ctx = ssl.create_default_context()
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    with socket.create_connection((host, port), timeout=HTTP_TIMEOUT_SECONDS) as sock:
        with ctx.wrap_socket(sock, server_hostname=host) as tls_sock:
            der = tls_sock.getpeercert(binary_form=True)
            cert_info = tls_sock.getpeercert() or {}
    if not der:
        raise RuntimeError(f"No peer certificate received from {host}:{port}")
    sha256_hex = hashlib.sha256(der).hexdigest()
    subject_cn = ""
    for rdn in cert_info.get("subject", ()):
        for key, val in rdn:
            if key == "commonName":
                subject_cn = val
    return subject_cn, sha256_hex


# ---------------------------------------------------------------------------
# PKCE & OAuth2 Helpers (Native Browser Flow for Smartcard / CBA)
# ---------------------------------------------------------------------------


def generate_pkce_pair() -> tuple[str, str]:
    """Generate (code_verifier, code_challenge_S256) per RFC 7636."""
    verifier = secrets.token_urlsafe(64)
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    challenge = base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")
    return verifier, challenge


def build_authorize_url(
    *,
    cloud: CloudProfile,
    tenant: str,
    code_challenge: str,
    state: str,
    redirect_uri: str = AVD_NATIVE_REDIRECT_COM,
    scope: str | None = None,
    login_hint: str | None = None,
) -> str:
    """Build the Entra ID OAuth2 authorization URL for `cloud`."""
    if not re.fullmatch(r"[A-Za-z0-9._-]+", tenant):
        raise ValueError(f"Invalid tenant identifier: {tenant!r}")
    if redirect_uri not in ALLOWED_REDIRECT_URIS:
        raise ValueError(f"Unexpected redirect_uri: {redirect_uri!r}")
    effective_scope = scope or f"{cloud.avd_scope} openid profile"
    params = {
        "client_id": AVD_CLIENT_ID,
        "response_type": "code",
        "redirect_uri": redirect_uri,
        "response_mode": "query",
        "scope": effective_scope,
        "state": state,
        "code_challenge": code_challenge,
        "code_challenge_method": "S256",
    }
    if login_hint:
        params["login_hint"] = login_hint
    url = (
        f"https://{cloud.auth_host}/{tenant}/oauth2/v2.0/authorize?"
        + urllib.parse.urlencode(params)
    )
    validate_allowed_url(url, cloud)
    return url


def extract_oauth_code(redirect_url: str, expected_state: str) -> str:
    """Extract and validate authorization code + state from the pasted redirect URL."""
    raw = redirect_url.strip()
    if not raw:
        raise ValueError("Empty redirect URL")
    parsed = urllib.parse.urlparse(raw)
    query = urllib.parse.parse_qs(parsed.query)
    if "error" in query:
        err = query["error"][0]
        desc = query.get("error_description", [""])[0]
        raise RuntimeError(f"Entra ID returned OAuth error '{err}': {desc}")
    states = query.get("state", [])
    if not states or not secrets.compare_digest(states[0], expected_state):
        raise ValueError("OAuth state mismatch (possible copy/paste error or CSRF)")
    codes = query.get("code", [])
    if not codes or not codes[0]:
        raise ValueError("Redirect URL does not contain an authorization 'code' parameter")
    return codes[0]


def exchange_code_for_token(
    *,
    cloud: CloudProfile,
    tenant: str,
    code: str,
    code_verifier: str,
    redirect_uri: str = AVD_NATIVE_REDIRECT_COM,
    scope: str | None = None,
) -> str:
    """Exchange OAuth2 authorization code + PKCE verifier for an in-memory Bearer token."""
    if not re.fullmatch(r"[A-Za-z0-9._-]+", tenant):
        raise ValueError(f"Invalid tenant identifier: {tenant!r}")
    token_url = f"https://{cloud.auth_host}/{tenant}/oauth2/v2.0/token"
    effective_scope = scope or f"{cloud.avd_scope} openid profile"
    form = urllib.parse.urlencode(
        {
            "client_id": AVD_CLIENT_ID,
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": redirect_uri,
            "code_verifier": code_verifier,
            "scope": effective_scope,
        }
    ).encode("utf-8")
    _, _, body = https_request(
        token_url,
        cloud,
        method="POST",
        headers={
            "Content-Type": "application/x-www-form-urlencoded",
            "Accept": "application/json",
        },
        data=form,
    )
    payload = json.loads(body.decode("utf-8"))
    token = payload.get("access_token")
    if not token or not isinstance(token, str):
        raise RuntimeError(f"Token response missing access_token: {list(payload.keys())}")
    return token


# ---------------------------------------------------------------------------
# AVD ARM Feed Discovery Parser (MS-TSWP XML & JSON)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class FeedResource:
    title: str
    alias: str
    resource_type: str
    publisher: str
    rdp_url: str


def _safe_parse_xml(raw_bytes: bytes) -> ET.Element:
    """Parse XML while explicitly rejecting DTD/ENTITY declarations."""
    text = raw_bytes.decode("utf-8-sig", errors="strict")
    upper = text.upper()
    if "<!DOCTYPE" in upper or "<!ENTITY" in upper:
        raise ValueError("Refusing XML payload containing DOCTYPE or ENTITY declaration")
    return ET.fromstring(text)


def _strip_ns(tag: str) -> str:
    return tag.rsplit("}", 1)[-1] if "}" in tag else tag


def parse_feed_payload(
    raw_bytes: bytes, base_url: str, cloud: CloudProfile
) -> tuple[list[str], list[FeedResource]]:
    """Parse an AVD feed discovery or resource collection payload (XML or JSON)."""
    trimmed = raw_bytes.lstrip()
    if trimmed.startswith(b"{") or trimmed.startswith(b"["):
        return _parse_json_feed(raw_bytes, base_url, cloud)
    return _parse_xml_feed(raw_bytes, base_url, cloud)


def _parse_xml_feed(
    raw_bytes: bytes, base_url: str, cloud: CloudProfile
) -> tuple[list[str], list[FeedResource]]:
    root = _safe_parse_xml(raw_bytes)
    nested_feeds: list[str] = []
    resources: list[FeedResource] = []

    for elem in root.iter():
        tag = _strip_ns(elem.tag)
        if tag in ("Feed", "Workspace", "ResourceCollectionRef"):
            for attr in ("URL", "Url", "url", "href"):
                val = elem.attrib.get(attr)
                if val:
                    resolved = urllib.parse.urljoin(base_url, val.strip())
                    validate_allowed_url(resolved, cloud)
                    if resolved not in nested_feeds:
                        nested_feeds.append(resolved)

    for publisher_elem in root.iter():
        if _strip_ns(publisher_elem.tag) != "Publisher":
            continue
        pub_name = publisher_elem.attrib.get("Name", "AVD Workspace")
        for res_elem in publisher_elem.iter():
            if _strip_ns(res_elem.tag) != "Resource":
                continue
            title = res_elem.attrib.get("Title") or res_elem.attrib.get("Alias") or "Desktop"
            alias = res_elem.attrib.get("Alias") or res_elem.attrib.get("ID") or title
            res_type = res_elem.attrib.get("Type") or "Desktop"
            for child in res_elem.iter():
                if _strip_ns(child.tag) == "ResourceFile":
                    url = child.attrib.get("URL") or child.attrib.get("Url") or ""
                    if url:
                        resolved = urllib.parse.urljoin(base_url, url.strip())
                        validate_allowed_url(resolved, cloud)
                        resources.append(
                            FeedResource(
                                title=title,
                                alias=alias,
                                resource_type=res_type,
                                publisher=pub_name,
                                rdp_url=resolved,
                            )
                        )
    return nested_feeds, resources


def _parse_json_feed(
    raw_bytes: bytes, base_url: str, cloud: CloudProfile
) -> tuple[list[str], list[FeedResource]]:
    data = json.loads(raw_bytes.decode("utf-8-sig"))
    nested_feeds: list[str] = []
    resources: list[FeedResource] = []

    def walk(node, current_pub: str = "AVD Workspace") -> None:
        if isinstance(node, list):
            for item in node:
                walk(item, current_pub)
        elif isinstance(node, dict):
            pub = str(node.get("publisherName") or node.get("workspaceName") or current_pub)
            for key in ("feedUrl", "FeedUrl", "resourceCollectionUrl"):
                val = node.get(key)
                if isinstance(val, str) and val.strip():
                    resolved = urllib.parse.urljoin(base_url, val.strip())
                    validate_allowed_url(resolved, cloud)
                    if resolved not in nested_feeds:
                        nested_feeds.append(resolved)
            rdp_url = node.get("rdpUrl") or node.get("url") or node.get("URL")
            if isinstance(rdp_url, str) and (
                ".rdp" in rdp_url.lower() or "/rdp" in rdp_url.lower()
            ):
                resolved = urllib.parse.urljoin(base_url, rdp_url.strip())
                validate_allowed_url(resolved, cloud)
                title = str(node.get("title") or node.get("name") or node.get("alias") or "Desktop")
                alias = str(node.get("alias") or node.get("id") or title)
                res_type = str(node.get("type") or "Desktop")
                resources.append(
                    FeedResource(
                        title=title,
                        alias=alias,
                        resource_type=res_type,
                        publisher=pub,
                        rdp_url=resolved,
                    )
                )
            for val in node.values():
                if isinstance(val, (dict, list)):
                    walk(val, pub)

    walk(data)
    return nested_feeds, resources


def discover_avd_resources(
    bearer_token: str,
    cloud: CloudProfile,
    *,
    debug_feed: bool = False,
) -> list[FeedResource]:
    """Query the AVD ARM feed discovery endpoint for `cloud` and collect resources."""
    headers = {
        "Authorization": f"Bearer {bearer_token}",
        "X-MS-User-Agent": "MSRDCWindows",
        "Accept": "application/x-msts-radc-discovery+xml, application/xml, text/xml, application/json",
    }
    visited: set[str] = set()
    queue: list[str] = [cloud.feed_url]
    found: list[FeedResource] = []

    while queue:
        current = queue.pop(0)
        if current in visited:
            continue
        visited.add(current)
        status, resp_headers, body = https_request(current, cloud, headers=headers)
        if debug_feed:
            ctype = resp_headers.get("content-type", "<unknown>")
            print(f"[DEBUG] GET {current} -> HTTP {status} ({ctype}, {len(body)} bytes)")
            print(body[:2000].decode("utf-8", errors="replace"))
        nested, resources = parse_feed_payload(body, current, cloud)
        found.extend(resources)
        for nxt in nested:
            if nxt not in visited:
                queue.append(nxt)
    return found


# ---------------------------------------------------------------------------
# .rdp / .rdpw Parsing, Validation, and Sanitization
# ---------------------------------------------------------------------------


def decode_rdp_bytes(raw: bytes) -> str:
    """Decode .rdp/.rdpw bytes (handles UTF-16 LE/BE BOM, UTF-8 BOM, and plain UTF-8)."""
    if raw.startswith(b"\xff\xfe") or raw.startswith(b"\xfe\xff"):
        return raw.decode("utf-16")
    if raw.startswith(b"\xef\xbb\xbf"):
        return raw.decode("utf-8-sig")
    if b"\x00" in raw[:64]:
        return raw.decode("utf-16-le")
    return raw.decode("utf-8")


def parse_rdp_properties(text: str) -> dict[str, tuple[str, str]]:
    """Parse RDP file lines (`key:type:value`) into lowercased key -> (type, value)."""
    props: dict[str, tuple[str, str]] = {}
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or stripped.startswith(";"):
            continue
        parts = stripped.split(":", 2)
        if len(parts) != 3:
            continue
        key, typ, val = parts[0].strip().lower(), parts[1].strip().lower(), parts[2].strip()
        if key and typ in ("i", "s", "b"):
            props[key] = (typ, val)
    return props


def sanitize_and_validate_rdp(
    text: str,
    *,
    expected_cloud: CloudProfile | None = None,
    allow_missing_gateway: bool = False,
) -> tuple[str, dict[str, tuple[str, str]], CloudProfile]:
    """
    Validate an AVD .rdp/.rdpw file, detect its Azure cloud from gatewayhostname,
    and ensure smartcard redirection is enabled.
    """
    props = parse_rdp_properties(text)
    if not props:
        raise ValueError("File does not contain valid RDP properties (expected key:type:value lines)")

    detected_cloud = detect_cloud_from_rdp(props)
    gw_entry = props.get("gatewayhostname")

    if gw_entry:
        gw_host = gw_entry[1].split(":", 1)[0]
        if expected_cloud is not None:
            if not is_allowed_gateway_host(gw_host, expected_cloud):
                raise ValueError(
                    f"Blocked RDP profile: gatewayhostname {gw_host!r} is not a "
                    f"*{expected_cloud.gateway_suffix} host"
                )
            cloud = expected_cloud
        elif detected_cloud is not None:
            cloud = detected_cloud
        else:
            raise ValueError(
                f"Blocked RDP profile: gatewayhostname {gw_host!r} is not a recognized "
                "Microsoft AVD gateway (*.wvd.microsoft.com or *.wvd.azure.us)"
            )
    else:
        if not allow_missing_gateway:
            raise ValueError(
                "RDP profile is missing 'gatewayhostname'. Expected a Microsoft AVD "
                "(*.wvd.microsoft.com or *.wvd.azure.us) profile."
            )
        cloud = expected_cloud or detected_cloud or CLOUDS["commercial"]

    out_lines: list[str] = []
    saw_smartcard = False
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        parts = stripped.split(":", 2)
        if len(parts) == 3 and parts[0].strip().lower() == "redirectsmartcards":
            out_lines.append("redirectsmartcards:i:1")
            saw_smartcard = True
        else:
            out_lines.append(stripped)

    if not saw_smartcard:
        out_lines.append("redirectsmartcards:i:1")

    normalized = "\n".join(out_lines) + "\n"
    return normalized, parse_rdp_properties(normalized), cloud


def find_risky_rdp_redirections(props: dict[str, tuple[str, str]]) -> list[str]:
    """
    Detect local-resource redirections enabled inside an .rdp/.rdpw file (such as
    local drive/device/printer sharing) that could expose local files if an untrusted
    .rdpw file is opened.
    """
    warnings: list[str] = []
    for key in ("drivestoredirect", "devicestoredirect", "usbdevicestoredirect"):
        entry = props.get(key)
        if entry and entry[1].strip():
            warnings.append(f"{key}={entry[1]!r}")
    for key in ("redirectprinters", "redirectcomports"):
        entry = props.get(key)
        if entry and entry[1].strip() == "1":
            warnings.append(f"{key}=1")
    return warnings


def _warn_risky_redirections(props: dict[str, tuple[str, str]]) -> None:
    risky = find_risky_rdp_redirections(props)
    if risky:
        print(
            f"[WARN] Profile enables local resource redirection ({', '.join(risky)}). "
            "Only connect to .rdpw profiles from trusted organizations.",
            file=sys.stderr,
        )


def extract_avd_hosts_from_rdp(
    props: dict[str, tuple[str, str]], cloud: CloudProfile
) -> list[str]:
    """Return unique allowlisted AVD hostnames referenced by an .rdp/.rdpw file."""
    hosts: list[str] = []

    def add_host(raw_host: str) -> None:
        host = raw_host.strip().lower().rstrip(".")
        if host and is_allowed_gateway_host(host, cloud) and host not in hosts:
            hosts.append(host)

    for key in ("gatewayhostname", "full address", "alternate full address"):
        entry = props.get(key)
        if entry:
            add_host(entry[1].split(":", 1)[0])

    hub = props.get("hubdiscoverygeourl")
    if hub:
        parsed = urllib.parse.urlparse(hub[1])
        if parsed.hostname:
            add_host(parsed.hostname)

    return hosts


def slugify_profile_name(name: str) -> str:
    slug = re.sub(r"[^A-Za-z0-9._-]+", "-", name.strip()).strip("-.").lower()
    return slug or "avd-workspace"


def ensure_secure_dir(path: Path) -> None:
    path.mkdir(parents=True, exist_ok=True)
    os.chmod(path, 0o700)


def write_secure_file(path: Path, content: str) -> None:
    ensure_secure_dir(path.parent)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        handle = os.fdopen(fd, "w", encoding="utf-8")
    except Exception:
        os.close(fd)
        raise
    with handle:
        handle.write(content)
    os.chmod(path, 0o600)


def discover_local_rdp_files(extra_dirs: Iterable[Path] = ()) -> list[Path]:
    """Find .rdpw/.rdp files in the current directory, script directory, and any extra dirs."""
    seen: set[Path] = set()
    found: list[Path] = []
    search_dirs: list[Path] = [Path.cwd(), SCRIPT_DIR, *extra_dirs]
    for directory in search_dirs:
        if not directory.is_dir():
            continue
        for entry in sorted(directory.iterdir()):
            if not entry.is_file():
                continue
            if entry.suffix.lower() not in (".rdpw", ".rdp"):
                continue
            resolved = entry.resolve()
            if resolved not in seen:
                seen.add(resolved)
                found.append(entry)
    return found


# ---------------------------------------------------------------------------
# FreeRDP 3 Discovery, Build Capability Inspection, and Command Construction
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class FreeRDPInfo:
    binary: str
    version_str: str
    version_tuple: tuple[int, int, int]
    with_aad: bool
    with_pcsc: bool
    with_xdg_aad_helper: bool
    with_webview: bool
    azure_options: frozenset[str]
    xdg_helper_path: str | None

    @property
    def supports_azure_cloud(self) -> bool:
        return "cloud" in self.azure_options


def parse_azure_help_options(help_output: str) -> frozenset[str]:
    """
    Parse supported sub-option names from the `/azure:...` block of `xfreerdp3 /?`.
    Never guesses from version numbers alone (e.g. `cloud:` was added in 3.34.0).
    """
    lines = help_output.splitlines()
    block: list[str] = []
    collecting = False
    for line in lines:
        stripped = line.lstrip()
        if not collecting:
            if stripped.startswith("/azure:"):
                collecting = True
                block.append(stripped[len("/azure:"):])
        else:
            if not stripped or stripped.startswith(("/", "+", "-")):
                break
            block.append(stripped)
    if not block:
        return frozenset()
    spec = " ".join(block)
    known = (
        "tenantid",
        "use-tenantid",
        "ad",
        "avd-access",
        "avd-token",
        "avd-scope",
        "auth-helper",
        "user-agent",
        "cloud",
    )
    return frozenset(opt for opt in known if f"{opt}:" in spec)


def parse_version_tuple(version_output: str) -> tuple[str, tuple[int, int, int]]:
    match = re.search(r"\b(\d+)\.(\d+)\.(\d+)\b", version_output)
    if not match:
        return ("unknown", (0, 0, 0))
    ver = (int(match.group(1)), int(match.group(2)), int(match.group(3)))
    return (match.group(0), ver)


def parse_buildconfig_flags(buildconfig_output: str) -> dict[str, bool]:
    """Parse key=ON/OFF tokens from `xfreerdp3 /buildconfig`."""
    flags: dict[str, bool] = {}
    for key, val in re.findall(r"\b([A-Z0-9_]+)=(ON|OFF)\b", buildconfig_output):
        flags[key] = val == "ON"
    return flags


def find_freerdp_binary(preferred: str = "auto") -> str | None:
    if preferred != "auto":
        return shutil.which(preferred)
    candidates = [
        "/usr/local/bin/xfreerdp3",
        "/usr/local/bin/sdl-freerdp3",
        "xfreerdp3",
        "sdl-freerdp3",
    ]
    for cand in candidates:
        if os.path.isabs(cand):
            if os.path.isfile(cand) and os.access(cand, os.X_OK):
                return cand
        else:
            found = shutil.which(cand)
            if found:
                return found
    return None


def find_xdg_aad_helper() -> str | None:
    candidates = [
        "/usr/local/libexec/freerdp3/xdg-aad-helper.py",
        "/usr/local/lib/freerdp3/xdg-aad-helper.py",
        "/usr/libexec/freerdp3/xdg-aad-helper.py",
        "/usr/lib/freerdp3/xdg-aad-helper.py",
        "/usr/local/bin/freerdp-xdg-aad-helper",
        "/usr/bin/freerdp-xdg-aad-helper",
    ]
    for cand in candidates:
        if os.path.isfile(cand) and os.access(cand, os.X_OK):
            return cand
    return None


def find_builtin_popup_helper() -> str | None:
    helper = SCRIPT_DIR / "aad_auth_helper.py"
    if helper.is_file() and os.access(helper, os.X_OK):
        return str(helper)
    return None


def has_pcsc_support(flags: dict[str, bool], cfg_out: str) -> bool:
    """Return True if FreeRDP /buildconfig indicates PC/SC smartcard support is enabled."""
    if flags.get("WITH_PCSC") is True or flags.get("WITH_SMARTCARD_PCSC") is True:
        return True
    if flags.get("WITH_PCSC") is False and flags.get("WITH_SMARTCARD_PCSC") is not True:
        return False
    if flags.get("WITH_SMARTCARD_PCSC") is False and flags.get("WITH_PCSC") is not True:
        return False
    return bool(re.search(r"\bCHANNEL_SMARTCARD\b", cfg_out))


def inspect_freerdp(binary: str) -> FreeRDPInfo:
    ver_proc = subprocess.run(
        [binary, "--version"], capture_output=True, text=True, check=False
    )
    ver_out = (ver_proc.stdout + "\n" + ver_proc.stderr).strip()
    ver_str, ver_tuple = parse_version_tuple(ver_out)

    cfg_proc = subprocess.run(
        [binary, "/buildconfig"], capture_output=True, text=True, check=False
    )
    cfg_out = cfg_proc.stdout + "\n" + cfg_proc.stderr
    flags = parse_buildconfig_flags(cfg_out)

    help_proc = subprocess.run(
        [binary, "/?"], capture_output=True, text=True, check=False
    )
    help_out = help_proc.stdout + "\n" + help_proc.stderr
    azure_options = parse_azure_help_options(help_out)

    return FreeRDPInfo(
        binary=binary,
        version_str=ver_str,
        version_tuple=ver_tuple,
        with_aad=flags.get("WITH_AAD", False),
        with_pcsc=has_pcsc_support(flags, cfg_out),
        with_xdg_aad_helper=flags.get("WITH_XDG_AAD_AUTH_HELPER", False),
        with_webview=flags.get("WITH_WEBVIEW", False) or flags.get("WITH_WEBVIEW_AAD_AUTH_HELPER", False),
        azure_options=azure_options,
        xdg_helper_path=find_xdg_aad_helper(),
    )


def build_freerdp_command(
    *,
    info: FreeRDPInfo,
    profile_path: Path,
    rdp_props: dict[str, tuple[str, str]],
    cloud: CloudProfile,
    gateway_sha256s: Iterable[str] = (),
    username: str | None = None,
    tenant: str | None = None,
    reader: str | None = None,
    smartcard_logon: bool = False,
    sec_mode: str = "auto",
    use_arm_gateway: bool = True,
    avd_access_override: str | None = None,
    avd_scope_override: str | None = None,
    auth_helper_override: str | None = None,
    auth_mode: str = "auto",
    clipboard: bool | None = None,
    size: str | None = None,
    scale: int | None = None,
    fullscreen: bool = False,
    audio: bool = True,
    extra_args: Iterable[str] = (),
) -> list[str]:
    """Assemble the exact FreeRDP 3 invocation for AVD with smartcard passthrough."""
    cmd: list[str] = [info.binary, str(profile_path)]

    if use_arm_gateway:
        cmd.append("/gateway:type:arm")

    # Prefer explicit --tenant, otherwise use aadtenantid from the .rdpw file, else 'organizations'
    effective_tenant = tenant
    if not effective_tenant:
        rdp_tenant = rdp_props.get("aadtenantid")
        if rdp_tenant and re.fullmatch(r"[A-Za-z0-9._-]+", rdp_tenant[1]):
            effective_tenant = rdp_tenant[1]
        else:
            effective_tenant = "organizations"

    # Azure / Entra ID configuration — strictly uses sub-options supported by this build
    azure_parts: list[str] = []
    if info.supports_azure_cloud and not avd_access_override and not avd_scope_override:
        azure_parts.append(f"cloud:{cloud.name}")
        if effective_tenant and effective_tenant != "common":
            azure_parts.append(f"tenantid:{effective_tenant}")
    else:
        if not info.azure_options or "ad" in info.azure_options:
            azure_parts.append(f"ad:{cloud.auth_host}")
        if effective_tenant and (not info.azure_options or "tenantid" in info.azure_options):
            azure_parts.append(f"tenantid:{effective_tenant}")
        if avd_scope_override or not info.azure_options or "avd-scope" in info.azure_options:
            azure_parts.append(f"avd-scope:{avd_scope_override or cloud.avd_scope}")
        if avd_access_override or (
            cloud.needs_com_native_redirect
            and (not info.azure_options or "avd-access" in info.azure_options)
        ):
            azure_parts.append(
                f"avd-access:{avd_access_override or FREERDP_COM_NATIVE_REDIRECT_FORMAT}"
            )

    supports_helper = not info.azure_options or "auth-helper" in info.azure_options
    if auth_helper_override:
        azure_parts.append(f"auth-helper:{auth_helper_override}")
    elif auth_mode in ("auto", "popup") and supports_helper:
        popup_helper = find_builtin_popup_helper()
        if popup_helper:
            azure_parts.append(f"auth-helper:{popup_helper}")
        elif info.with_xdg_aad_helper and info.xdg_helper_path:
            azure_parts.append(f"auth-helper:{info.xdg_helper_path}")

    if azure_parts:
        cmd.append("/azure:" + ",".join(azure_parts))

    # Security layer: default 'auto' enables /sec:aad if profile sets enablerdsaadauth:i:1
    if sec_mode == "auto":
        enablerdsaad = rdp_props.get("enablerdsaadauth")
        if enablerdsaad and enablerdsaad[1] == "1":
            cmd.append("/sec:aad")
    elif sec_mode != "none":
        cmd.append(f"/sec:{sec_mode}")

    if username:
        cmd.append(f"/u:{username}")

    # Verified gateway leaf certificate SHA-256 fingerprints (avoids wildcard SAN bugs safely)
    unique_fps = list(dict.fromkeys(fp for fp in gateway_sha256s if fp))
    if unique_fps:
        cert_spec = ",".join(f"fingerprint:sha256:{fp}" for fp in unique_fps)
        cmd.append(f"/cert:{cert_spec}")

    # PC/SC smartcard redirection (MS-RDPESC)
    if reader:
        cmd.append(f"/smartcard:{reader}")
    else:
        cmd.append("/smartcard")

    if smartcard_logon:
        cmd.append("/smartcard-logon")

    # Honor redirectclipboard:i:0 in the signed .rdpw unless explicitly enabled via --clipboard
    if clipboard is True:
        cmd.append("+clipboard")
    elif clipboard is None:
        rdp_clip = rdp_props.get("redirectclipboard")
        if not (rdp_clip and rdp_clip[1] == "0"):
            cmd.append("+clipboard")

    # FreeRDP rejects /dynamic-resolution on the CLI when the .rdpw sets `smart sizing:i:1`
    rdp_smart_sizing = rdp_props.get("smart sizing")
    if not (rdp_smart_sizing and rdp_smart_sizing[1] == "1"):
        cmd.append("/dynamic-resolution")
    if size:
        if not re.fullmatch(r"(?:\d+x\d+|\d+%)", size):
            raise ValueError(
                f"Invalid --size value {size!r} (expected WxH like 1920x1080 or percentage like 90%)"
            )
        cmd.append(f"/size:{size}")
    if scale is not None:
        if scale not in (100, 140, 180):
            raise ValueError(f"Invalid --scale value {scale!r} (FreeRDP supports 100, 140, or 180)")
        cmd.append(f"/scale:{scale}")
    if fullscreen:
        cmd.append("/f")
    if audio:
        cmd.extend(["/sound:sys:pulse", "/microphone:sys:pulse"])

    cmd.extend(extra_args)
    return cmd


# ---------------------------------------------------------------------------
# CLI Subcommands
# ---------------------------------------------------------------------------


def _status(level: str, label: str, detail: str) -> None:
    print(f"[{level:<4}] {label}: {detail}")


def cmd_doctor(args: argparse.Namespace) -> int:
    print("=== Linux AVD Smartcard Passthrough Host Diagnostics ===\n")
    issues = 0

    # 1. OS & Display Server
    os_pretty = "unknown"
    os_release = Path("/etc/os-release")
    if os_release.is_file():
        for line in os_release.read_text(encoding="utf-8", errors="replace").splitlines():
            if line.startswith("PRETTY_NAME="):
                os_pretty = line.split("=", 1)[1].strip().strip('"')
                break
    session_type = os.environ.get("XDG_SESSION_TYPE", "unknown")
    _status("INFO", "OS / Session", f"{os_pretty} (session={session_type})")

    # 2. PC/SC & Smartcard Stack
    pcscd_sock = Path("/run/pcscd/pcscd.comm")
    if pcscd_sock.exists():
        _status("OK", "pcscd", f"Active socket at {pcscd_sock}")
    else:
        _status(
            "FAIL",
            "pcscd",
            "Socket /run/pcscd/pcscd.comm missing (run: sudo systemctl enable --now pcscd)",
        )
        issues += 1

    opensc_tool = shutil.which("opensc-tool")
    if opensc_tool:
        proc = subprocess.run([opensc_tool, "-l"], capture_output=True, text=True, check=False)
        readers = [
            ln.strip()
            for ln in proc.stdout.splitlines()
            if ln.strip() and not ln.startswith("#")
        ]
        if readers:
            _status("OK", "OpenSC readers", "; ".join(readers[:3]))
        else:
            _status("WARN", "OpenSC readers", "No smartcard readers reported (plug in reader)")
    else:
        _status("WARN", "opensc-tool", "Not installed (sudo apt install pcscd libccid opensc)")

    # 3. FreeRDP 3
    binary = find_freerdp_binary(args.client)
    if not binary:
        _status("FAIL", "FreeRDP 3", "Not found (install: sudo apt install freerdp3-x11 freerdp3-sdl)")
        issues += 1
    else:
        info = inspect_freerdp(binary)
        opts_str = ",".join(sorted(info.azure_options)) if info.azure_options else "<none detected>"
        _status("OK", "FreeRDP binary", f"{info.binary} (version {info.version_str}, /azure: {opts_str})")
        if info.version_tuple != (0, 0, 0) and info.version_tuple < (3, 0, 0):
            _status("FAIL", "FreeRDP version", "Version 3.x is required for AVD ARM gateway + AAD")
            issues += 1
        elif info.version_tuple != (0, 0, 0) and info.version_tuple < (3, 16, 0):
            _status(
                "WARN",
                "FreeRDP version",
                f"{info.version_str} works with explicit /azure:ad: flags, but >= 3.33 adds "
                "external auth-helper support for automatic modal-popup login",
            )

        if info.with_aad:
            _status("OK", "FreeRDP WITH_AAD", "ON")
        else:
            _status("FAIL", "FreeRDP WITH_AAD", "OFF — required for AVD Entra ID authentication")
            issues += 1

        if info.with_pcsc:
            _status("OK", "FreeRDP PCSC", "ON (MS-RDPESC smartcard redirection supported)")
        else:
            _status("FAIL", "FreeRDP PCSC", "OFF — required for smartcard passthrough")
            issues += 1

        popup_helper = find_builtin_popup_helper()
        if popup_helper and "auth-helper" in info.azure_options:
            _status("OK", "Popup auth helper", f"Ready ({popup_helper})")
        elif info.with_xdg_aad_helper:
            _status("OK", "XDG AAD Helper", f"ON ({info.xdg_helper_path or 'built-in'})")
        else:
            _status(
                "INFO",
                "AAD Auth Helper",
                "Not supported by this FreeRDP build; will fall back to terminal login URL",
            )

        sc_proc = subprocess.run([binary, "/list:smartcard"], capture_output=True, text=True, check=False)
        sc_lines = [
            ln.strip()
            for ln in (sc_proc.stdout + "\n" + sc_proc.stderr).splitlines()
            if any(k in ln.lower() for k in ("smartcard", "reader", "cert", "slot"))
        ]
        if sc_proc.returncode == 0 and sc_lines:
            _status(
                "OK",
                "FreeRDP /list:smartcard",
                f"Detected ({len(sc_lines)} lines; run `{binary} /list:smartcard` to inspect)",
            )
        else:
            _status("WARN", "FreeRDP /list:smartcard", "No smartcard certificates listed yet (is your card inserted?)")

    # 4. Native Browser Check (non-Snap/non-Flatpak preferred for PKCS#11)
    browsers_found: list[str] = []
    for name in ("google-chrome", "chromium", "chromium-browser", "firefox", "firefox-esr"):
        path = shutil.which(name)
        if path:
            real = os.path.realpath(path)
            kind = "SNAP (may limit PKCS#11)" if "/snap/" in real else "native"
            browsers_found.append(f"{name}={real} [{kind}]")
    if browsers_found:
        _status("INFO", "Browsers", "; ".join(browsers_found))
    else:
        _status("WARN", "Browsers", "No standard browser found in PATH")

    # 5. Local / Saved .rdpw Profile Detection
    all_profiles = discover_local_rdp_files(
        [DEFAULT_PROFILES_DIR] if DEFAULT_PROFILES_DIR.is_dir() else ()
    )
    tls_probes: list[tuple[str, CloudProfile]] = []
    detected_clouds: list[CloudProfile] = []

    if all_profiles:
        for p in all_profiles:
            try:
                _, props, cloud = sanitize_and_validate_rdp(decode_rdp_bytes(p.read_bytes()))
                desk = props.get("remotedesktopname", ("", p.stem))[1]
                gw = props.get("gatewayhostname", ("", "<none>"))[1]
                sc = props.get("redirectsmartcards", ("", "0"))[1]
                aad = props.get("enablerdsaadauth", ("", "0"))[1]
                _status(
                    "OK",
                    f"RDP profile {p.name}",
                    f"{desk} (cloud={cloud.name}, gateway={gw}, aad={aad}, smartcard={sc})",
                )
                if cloud not in detected_clouds:
                    detected_clouds.append(cloud)
                for h in extract_avd_hosts_from_rdp(props, cloud):
                    if (h, cloud) not in tls_probes:
                        tls_probes.append((h, cloud))
            except Exception as exc:
                _status("WARN", f"RDP profile {p.name}", f"Validation failed: {exc}")
    else:
        _status("INFO", "RDP profiles", "No .rdpw/.rdp files found locally or in ~/.config/avd-smartcard/profiles")

    if args.cloud != "auto":
        target_clouds = [CLOUDS[args.cloud]]
    elif detected_clouds:
        target_clouds = detected_clouds
    else:
        target_clouds = [CLOUDS["commercial"], CLOUDS["usgov"]]

    for cloud in target_clouds:
        for host in (cloud.auth_host, cloud.feed_host):
            if (host, cloud) not in tls_probes:
                tls_probes.insert(0, (host, cloud))

    # 6. Live TLS Verification against Detected Cloud Endpoints
    if not args.offline:
        for host, cloud in tls_probes:
            try:
                cn, fp = fetch_verified_tls_fingerprint(host, cloud)
                _status("OK", f"TLS {host}", f"Verified (CN={cn}, SHA256={fp[:16]}...)")
            except Exception as exc:
                _status("WARN", f"TLS {host}", f"Probe failed: {exc}")

    print()
    if issues:
        print(f"Doctor found {issues} blocking issue(s). Fix [FAIL] items above and re-run.")
        return 1
    print("Doctor passed with no blocking issues.")
    return 0


def cmd_feed(args: argparse.Namespace) -> int:
    cloud = CLOUDS[args.cloud]
    redirect_uri = AVD_NATIVE_REDIRECT_US if args.redirect_us else AVD_NATIVE_REDIRECT_COM
    verifier, challenge = generate_pkce_pair()
    state = secrets.token_urlsafe(24)

    auth_url = build_authorize_url(
        cloud=cloud,
        tenant=args.tenant,
        code_challenge=challenge,
        state=state,
        redirect_uri=redirect_uri,
        login_hint=args.user,
    )

    print(f"Step 1: Authenticate in your native Linux browser ({cloud.name}):\n")
    print(f"  {auth_url}\n")

    if not args.no_open:
        opener = args.browser or shutil.which("xdg-open")
        if opener:
            subprocess.Popen([opener, auth_url], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            print(f"(Opened URL via {opener})")

    print(
        "Step 2: After sign-in completes, your browser will land on a blank or\n"
        "        nativeclient URL containing '?code=...'. Copy the FULL URL from the\n"
        "        browser address bar and paste it below.\n"
    )
    try:
        pasted = input("Paste redirect URL: ").strip()
    except (EOFError, KeyboardInterrupt):
        print("\nAborted.")
        return 130

    code = extract_oauth_code(pasted, expected_state=state)
    print(f"Exchanging authorization code with {cloud.auth_host} (token stays in memory)...")
    token = exchange_code_for_token(
        cloud=cloud,
        tenant=args.tenant,
        code=code,
        code_verifier=verifier,
        redirect_uri=redirect_uri,
    )

    print(f"Querying AVD feed at {cloud.feed_url} ...")
    resources = discover_avd_resources(token, cloud, debug_feed=args.debug_feed)
    if not resources:
        print(
            "No RDP resources returned from feed discovery. If your tenant restricts direct\n"
            f"feed tokens, download the .rdpw/.rdp profile via {cloud.webclient_url} and run:\n"
            "  ./avd_connect.py import <file.rdpw>"
        )
        return 1

    saved: list[tuple[str, Path, FeedResource]] = []
    rdp_headers = {
        "Authorization": f"Bearer {token}",
        "X-MS-User-Agent": "MSRDCWindows",
    }
    for res in resources:
        _, _, rdp_bytes = https_request(res.rdp_url, cloud, headers=rdp_headers)
        rdp_text = decode_rdp_bytes(rdp_bytes)
        sanitized, _, _ = sanitize_and_validate_rdp(rdp_text, expected_cloud=cloud)
        name = slugify_profile_name(res.title)
        dest = DEFAULT_PROFILES_DIR / f"{name}.rdpw"
        write_secure_file(dest, sanitized)
        saved.append((name, dest, res))

    token = ""
    del rdp_headers

    print(f"\nSaved {len(saved)} AVD profile(s) in {DEFAULT_PROFILES_DIR}:")
    for name, dest, res in saved:
        print(f"  - {name:<28} ({res.publisher} / {res.title}) -> {dest}")
    print("\nConnect with: ./avd_connect.py connect <profile-name>")
    return 0


def cmd_import(args: argparse.Namespace) -> int:
    src = Path(args.file).expanduser()
    if not src.is_file():
        print(f"File not found: {src}", file=sys.stderr)
        return 1
    expected = None if args.cloud == "auto" else CLOUDS[args.cloud]
    raw = src.read_bytes()
    text = decode_rdp_bytes(raw)
    sanitized, props, cloud = sanitize_and_validate_rdp(
        text, expected_cloud=expected, allow_missing_gateway=args.allow_missing_gateway
    )
    profile_name = slugify_profile_name(args.name or src.stem)
    dest = DEFAULT_PROFILES_DIR / f"{profile_name}.rdpw"
    write_secure_file(dest, sanitized)

    gw = props.get("gatewayhostname", ("", "<none>"))[1]
    addr = props.get("full address", ("", "<none>"))[1]
    aad = props.get("enablerdsaadauth", ("", "0"))[1]
    print(f"Imported profile '{profile_name}' -> {dest} (mode 0600, cloud={cloud.name})")
    print(f"  full address       : {addr}")
    print(f"  gatewayhostname    : {gw}")
    print(f"  enablerdsaadauth   : {aad}")
    print("  redirectsmartcards : 1 (enforced)")
    _warn_risky_redirections(props)
    print(f"\nConnect with: ./avd_connect.py connect {profile_name}")
    return 0


def cmd_list(_args: argparse.Namespace) -> int:
    local_files = discover_local_rdp_files()
    saved_files = (
        sorted(
            p for p in DEFAULT_PROFILES_DIR.iterdir()
            if p.is_file() and p.suffix.lower() in (".rdp", ".rdpw")
        )
        if DEFAULT_PROFILES_DIR.is_dir()
        else []
    )
    if not local_files and not saved_files:
        print(f"No .rdpw/.rdp profiles found in {Path.cwd()}, {SCRIPT_DIR}, or {DEFAULT_PROFILES_DIR}.")
        print("Drop a .rdpw file in this folder, or run `./avd_connect.py feed` / `./avd_connect.py import <file.rdpw>`.")
        return 0

    def _print_group(title: str, paths: list[Path]) -> None:
        if not paths:
            return
        print(f"{title}:")
        for p in paths:
            props = parse_rdp_properties(decode_rdp_bytes(p.read_bytes()))
            desk = props.get("remotedesktopname", ("", p.stem))[1]
            gw = props.get("gatewayhostname", ("", "<none>"))[1]
            sc = props.get("redirectsmartcards", ("", "0"))[1]
            aad = props.get("enablerdsaadauth", ("", "0"))[1]
            cloud = detect_cloud_from_rdp(props)
            cloud_name = cloud.name if cloud else "unknown"
            print(f"  {p.name:<24} name={desk!r}  cloud={cloud_name}  gateway={gw}  aad={aad}  smartcard={sc}")

    _print_group("Local workspace files (auto-loaded by `connect`)", local_files)
    _print_group(f"Saved profiles ({DEFAULT_PROFILES_DIR})", saved_files)
    return 0


def resolve_profile_path(target: str | None) -> Path:
    """Resolve an explicit profile path/name, or auto-select when a single profile exists."""
    if target:
        candidate = Path(target).expanduser()
        if candidate.is_file():
            return candidate
        for base in (Path.cwd(), SCRIPT_DIR, DEFAULT_PROFILES_DIR):
            for name in (target, f"{target}.rdpw", f"{target}.rdp"):
                p = base / name
                if p.is_file():
                    return p
        raise FileNotFoundError(
            f"Profile {target!r} not found in current dir, {SCRIPT_DIR}, or {DEFAULT_PROFILES_DIR}"
        )

    candidates = discover_local_rdp_files(
        [DEFAULT_PROFILES_DIR] if DEFAULT_PROFILES_DIR.is_dir() else ()
    )
    if not candidates:
        raise FileNotFoundError(
            "No .rdpw/.rdp file found. Drop one in this directory, run `./avd_connect.py feed`, "
            "or pass a path to `./avd_connect.py connect <file.rdpw>`."
        )
    if len(candidates) == 1:
        return candidates[0]

    names = ", ".join(p.name for p in candidates)
    raise ValueError(
        f"Multiple .rdpw/.rdp profiles found ({names}). Specify one: `./avd_connect.py connect <file>`"
    )


def cmd_inspect(args: argparse.Namespace) -> int:
    profile_path = resolve_profile_path(args.profile)
    text = decode_rdp_bytes(profile_path.read_bytes())
    expected = None if args.cloud == "auto" else CLOUDS[args.cloud]
    _, props, cloud = sanitize_and_validate_rdp(
        text, expected_cloud=expected, allow_missing_gateway=args.allow_missing_gateway
    )
    print(f"Profile: {profile_path.resolve()} (detected cloud: {cloud.name})")
    summary_keys = (
        "remotedesktopname",
        "full address",
        "gatewayhostname",
        "aadtenantid",
        "workspace id",
        "resourceprovider",
        "gatewaybrokeringtype",
        "enablerdsaadauth",
        "targetisaadjoined",
        "redirectsmartcards",
        "redirectwebauthn",
        "redirectclipboard",
        "usbdevicestoredirect",
        "hubdiscoverygeourl",
        "armpath",
    )
    for key in summary_keys:
        if key in props:
            print(f"  {key:<24}: {props[key][1]}")
    if "signature" in props:
        print(f"  {'signature':<24}: <present, {len(props['signature'][1])} chars>")
    _warn_risky_redirections(props)
    return 0


def cmd_connect(args: argparse.Namespace) -> int:
    profile_path = resolve_profile_path(args.profile)
    text = decode_rdp_bytes(profile_path.read_bytes())
    expected = None if args.cloud == "auto" else CLOUDS[args.cloud]
    _, props, cloud = sanitize_and_validate_rdp(
        text, expected_cloud=expected, allow_missing_gateway=args.allow_missing_gateway
    )
    print(f"Loaded AVD profile: {profile_path.resolve()} (cloud={cloud.name})")
    _warn_risky_redirections(props)

    binary = find_freerdp_binary(args.client)
    if not binary:
        print(
            "FreeRDP 3 not found. Install official distro packages:\n"
            "  sudo apt update && sudo apt install freerdp3-x11 freerdp3-sdl",
            file=sys.stderr,
        )
        return 1

    info = inspect_freerdp(binary)
    opts_str = ",".join(sorted(info.azure_options)) if info.azure_options else "<none detected>"
    print(f"Using {info.binary} v{info.version_str} (/azure options: {opts_str})")
    if not info.with_aad:
        print(f"Error: {info.binary} was compiled with WITH_AAD=OFF.", file=sys.stderr)
        return 1
    if not info.with_pcsc:
        print(f"Error: {info.binary} was compiled without PC/SC smartcard support.", file=sys.stderr)
        return 1

    # Verify all AVD gateway/hub TLS certs against OS CA store and pin SHA-256s
    gateway_fps: list[str] = []
    if not args.no_pin_gateway_cert:
        for gw_host in extract_avd_hosts_from_rdp(props, cloud):
            print(f"Verifying TLS certificate for {gw_host}:443 against OS CA trust store...")
            cn, fp = fetch_verified_tls_fingerprint(gw_host, cloud, 443)
            print(f"  Verified CN={cn}, SHA-256={fp}")
            if fp not in gateway_fps:
                gateway_fps.append(fp)

    clipboard_opt: bool | None = None
    if args.clipboard:
        clipboard_opt = True
    elif args.no_clipboard:
        clipboard_opt = False

    cmd = build_freerdp_command(
        info=info,
        profile_path=profile_path,
        rdp_props=props,
        cloud=cloud,
        gateway_sha256s=gateway_fps,
        username=args.user,
        tenant=args.tenant,
        reader=args.reader,
        smartcard_logon=args.smartcard_logon,
        sec_mode=args.sec,
        use_arm_gateway=not args.no_arm_gateway,
        avd_access_override=args.avd_access,
        avd_scope_override=args.avd_scope,
        auth_helper_override=args.auth_helper,
        auth_mode=args.auth_mode,
        clipboard=clipboard_opt,
        size=args.size,
        scale=args.scale,
        fullscreen=args.fullscreen,
        audio=not args.no_audio,
        extra_args=args.extra_arg,
    )

    quoted = " ".join(shlex.quote(arg) for arg in cmd)
    print(f"\nFreeRDP command:\n  {quoted}\n")
    if args.dry_run:
        return 0

    # Provide an ephemeral RAM-backed ($XDG_RUNTIME_DIR) profile dir shared across
    # multiple auth-helper invocations (AVD gateway token + RDS AAD token), wiped on exit.
    runtime_base = os.environ.get("XDG_RUNTIME_DIR")
    tmp_base = runtime_base if (runtime_base and os.path.isdir(runtime_base)) else None
    chrome_session_dir = tempfile.mkdtemp(prefix="avd-chrome-", dir=tmp_base)
    os.chmod(chrome_session_dir, 0o700)
    child_env = os.environ.copy()
    child_env["AVD_CHROME_PROFILE_DIR"] = chrome_session_dir
    child_env["AVD_AUTH_CLOUD"] = cloud.name
    try:
        proc = subprocess.run(cmd, env=child_env, check=False)
        return proc.returncode
    finally:
        shutil.rmtree(chrome_session_dir, ignore_errors=True)


# ---------------------------------------------------------------------------
# CLI Argument Parser
# ---------------------------------------------------------------------------


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="avd_connect.py",
        description="Minimal, stdlib-only Linux launcher for Azure Virtual Desktop with smartcard (PIV/CAC) passthrough.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_doc = sub.add_parser("doctor", help="Check PC/SC smartcard, FreeRDP 3, browser, and AVD TLS")
    p_doc.add_argument(
        "--client", default="auto", choices=["auto", "xfreerdp3", "sdl-freerdp3"],
        help="FreeRDP 3 client binary to inspect (default: auto)",
    )
    p_doc.add_argument(
        "--cloud", default="auto", choices=["auto", "commercial", "usgov"],
        help="Azure cloud to probe (default: auto-detect from local .rdpw files)",
    )
    p_doc.add_argument("--offline", action="store_true", help="Skip live TLS probes")
    p_doc.set_defaults(func=cmd_doctor)

    p_feed = sub.add_parser("feed", help="Authenticate in native browser and discover AVD workspaces")
    p_feed.add_argument(
        "--cloud", default="commercial", choices=["commercial", "usgov"],
        help="Target Azure cloud (commercial or usgov)",
    )
    p_feed.add_argument("--tenant", default="organizations", help="Entra ID tenant (default: organizations)")
    p_feed.add_argument("--user", help="Optional UPN / email login hint")
    p_feed.add_argument("--browser", help="Explicit browser binary (defaults to xdg-open)")
    p_feed.add_argument("--no-open", action="store_true", help="Print auth URL without launching browser")
    p_feed.add_argument(
        "--redirect-us", action="store_true",
        help="Use login.microsoftonline.us nativeclient redirect_uri instead of .com",
    )
    p_feed.add_argument(
        "--debug-feed", action="store_true",
        help="Print raw feed discovery response preview (never prints tokens)",
    )
    p_feed.set_defaults(func=cmd_feed)

    p_imp = sub.add_parser("import", help="Import and validate a downloaded .rdp/.rdpw file")
    p_imp.add_argument("file", help="Path to .rdp or .rdpw file")
    p_imp.add_argument("--name", help="Profile name (default: derived from filename)")
    p_imp.add_argument(
        "--cloud", default="auto", choices=["auto", "commercial", "usgov"],
        help="Expected Azure cloud (default: auto-detect from gatewayhostname)",
    )
    p_imp.add_argument(
        "--allow-missing-gateway", action="store_true",
        help="Allow profiles without a gatewayhostname property",
    )
    p_imp.set_defaults(func=cmd_import)

    p_ls = sub.add_parser("list", help="List local and saved AVD .rdpw/.rdp profiles")
    p_ls.set_defaults(func=cmd_list)

    p_insp = sub.add_parser("inspect", help="Validate and display key settings from a .rdpw/.rdp profile")
    p_insp.add_argument("profile", nargs="?", default=None, help="Profile name/path (auto-detects if omitted)")
    p_insp.add_argument(
        "--cloud", default="auto", choices=["auto", "commercial", "usgov"],
        help="Expected Azure cloud (default: auto-detect from gatewayhostname)",
    )
    p_insp.add_argument(
        "--allow-missing-gateway", action="store_true",
        help="Allow inspecting a profile without gatewayhostname",
    )
    p_insp.set_defaults(func=cmd_inspect)

    p_conn = sub.add_parser("connect", help="Launch FreeRDP 3 with AVD settings and smartcard passthrough")
    p_conn.add_argument(
        "profile", nargs="?", default=None,
        help="Saved profile name or .rdpw/.rdp path (auto-loads single local .rdpw if omitted)",
    )
    p_conn.add_argument("--user", "-u", help="Your Entra ID UPN / email")
    p_conn.add_argument(
        "--cloud", default="auto", choices=["auto", "commercial", "usgov"],
        help="Azure cloud override (default: auto-detected from .rdpw gatewayhostname)",
    )
    p_conn.add_argument(
        "--tenant", default=None,
        help="Entra ID tenant override (default: uses aadtenantid from .rdpw, else 'organizations')",
    )
    p_conn.add_argument(
        "--client", default="auto", choices=["auto", "xfreerdp3", "sdl-freerdp3"],
        help="FreeRDP 3 client binary (default: auto; prefers xfreerdp3 for smartcard stability)",
    )
    p_conn.add_argument("--reader", help="Optional specific PC/SC reader name from `xfreerdp3 /list:smartcard`")
    p_conn.add_argument(
        "--smartcard-logon", action="store_true",
        help="Also pass /smartcard-logon (only if required by NLA; /smartcard alone is normally right for AVD)",
    )
    p_conn.add_argument(
        "--sec", default="auto", choices=["auto", "aad", "nla", "tls", "none"],
        help="RDP security mode (default: auto — enables /sec:aad if profile sets enablerdsaadauth:i:1)",
    )
    p_conn.add_argument("--no-arm-gateway", action="store_true", help="Do not pass /gateway:type:arm")
    p_conn.add_argument("--no-pin-gateway-cert", action="store_true", help="Skip pre-verified gateway SHA-256 pinning")
    p_conn.add_argument("--avd-scope", help="Override FreeRDP /azure:avd-scope value")
    p_conn.add_argument("--avd-access", help="Override FreeRDP /azure:avd-access value")
    p_conn.add_argument("--auth-helper", help="Explicit path to FreeRDP AAD auth helper binary")
    p_conn.add_argument(
        "--auth-mode", default="auto", choices=["auto", "popup", "terminal"],
        help="Entra login UX: 'auto'/'popup' opens a native Chromium modal popup (default); 'terminal' prints URL",
    )
    p_conn.add_argument("--clipboard", action="store_true", help="Force +clipboard even if .rdpw sets redirectclipboard:i:0")
    p_conn.add_argument("--no-clipboard", action="store_true", help="Disable clipboard redirection")
    p_conn.add_argument(
        "--size",
        help="Optional remote desktop resolution (e.g. 1920x1080 or 90%%); leaves FreeRDP default if omitted",
    )
    p_conn.add_argument(
        "--scale", type=int, choices=[100, 140, 180],
        help="Optional Windows HiDPI scale factor (100, 140, or 180)",
    )
    p_conn.add_argument("--fullscreen", "-f", action="store_true", help="Start fullscreen")
    p_conn.add_argument("--no-audio", action="store_true", help="Disable audio/mic redirection")
    p_conn.add_argument(
        "--allow-missing-gateway", action="store_true",
        help="Allow launching a profile without gatewayhostname",
    )
    p_conn.add_argument("--extra-arg", action="append", default=[], help="Extra argument forwarded to FreeRDP (repeatable)")
    p_conn.add_argument("--dry-run", action="store_true", help="Print the exact FreeRDP command without executing")
    p_conn.set_defaults(func=cmd_connect)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except Exception as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
