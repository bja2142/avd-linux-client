#!/usr/bin/env python3
"""
aad_auth_helper.py — Minimal, zero-port, stdlib-only FreeRDP 3 AAD Auth Helper.

Implements FreeRDP's JSON-RPC 2.0 over anonymous pipes protocol (--cmdInFd / --cmdOutFd)
and drives a native Chromium/Chrome modal popup strictly over Chromium's
`--remote-debugging-pipe` (inherited anonymous OS pipes on FD 3 & FD 4, NUL-delimited
JSON).

Security Architecture:
  - ZERO listening TCP/UDP ports (not even on 127.0.0.1) and ZERO Unix socket files.
  - Immune to CORS, Cross-Site WebSocket Hijacking, DNS rebinding, and localhost port
    hijacking because no HTTP/WebSocket debugging server is ever started.
  - Pure Python 3 standard library only (zero third-party packages).
  - Enforces strict Entra ID host allowlist before navigating to any auth URL.
  - Reuses ONE Chromium process across multiple `navigate` calls within a session
    (preserving in-memory Entra ID ESTSAUTH SSO cookies and avoiding NSS/PC-SC teardown
    races that can trigger AADSTS500192 on the second AVD/RDS-AAD token).
  - Intercepts the final OAuth 302 redirect via CDP Fetch.enable on the Entra authority
    host (leaving certauth.* untouched) so custom ms-appx-web:// schemes never invoke
    xdg-open.
  - Ephemeral RAM-backed profile directory ($XDG_RUNTIME_DIR, mode 0700), wiped on exit.
"""

from __future__ import annotations

import base64
import fcntl
import json
import os
import re
import select
import shutil
import stat
import subprocess
import sys
import tempfile
import time
from typing import Any
import urllib.parse

# Public Microsoft Entra ID authorities
# Source: https://learn.microsoft.com/en-us/entra/identity-platform/authentication-national-cloud
CLOUD_AUTH_CONFIG: dict[str, tuple[frozenset[str], tuple[str, ...], str]] = {
    "commercial": (
        frozenset({"login.microsoftonline.com"}),
        (".microsoftonline.com", ".wvd.microsoft.com"),
        "https://login.microsoftonline.com/*",
    ),
    "usgov": (
        frozenset({"login.microsoftonline.us"}),
        (".microsoftonline.us", ".wvd.azure.us"),
        "https://login.microsoftonline.us/*",
    ),
}

DEBUG = os.environ.get("AVD_AUTH_DEBUG", "") not in ("", "0", "false", "False")


def _log(msg: str) -> None:
    if DEBUG:
        print(f"[avd-auth-helper pid={os.getpid()}] {msg}", file=sys.stderr, flush=True)


def _active_cloud_names() -> tuple[str, ...]:
    env_cloud = os.environ.get("AVD_AUTH_CLOUD", "").strip().lower()
    if env_cloud in CLOUD_AUTH_CONFIG:
        return (env_cloud,)
    return ("commercial", "usgov")


def is_allowed_auth_url(url: str, *, cloud: str | None = None) -> bool:
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme != "https":
        return False
    if parsed.username is not None or parsed.password is not None:
        return False
    if parsed.port not in (None, 443):
        return False
    host = (parsed.hostname or "").lower().rstrip(".")
    clouds = (cloud,) if (cloud in CLOUD_AUTH_CONFIG) else _active_cloud_names()
    for name in clouds:
        exact_hosts, suffixes, _ = CLOUD_AUTH_CONFIG[name]
        if host in exact_hosts:
            return True
        if any(host.endswith(s) and len(host) > len(s) for s in suffixes):
            return True
    return False


def _fetch_intercept_patterns() -> list[dict[str, str]]:
    patterns: list[dict[str, str]] = []
    for name in _active_cloud_names():
        _, _, url_pattern = CLOUD_AUTH_CONFIG[name]
        patterns.append({"urlPattern": url_pattern, "requestStage": "Response"})
    patterns.append({"urlPattern": "ms-appx-web://*", "requestStage": "Request"})
    return patterns


def _summarize_auth_url(url: str) -> str:
    """Return a non-sensitive summary of an OAuth authorize URL for debug logs."""
    parsed = urllib.parse.urlparse(url)
    qs = urllib.parse.parse_qs(parsed.query)
    client_id = qs.get("client_id", ["?"])[0]
    scope = qs.get("scope", ["?"])[0]
    redir = qs.get("redirect_uri", ["?"])[0]
    prompt = qs.get("prompt", ["-"])[0]
    return (
        f"host={parsed.hostname} path={parsed.path} client_id={client_id} "
        f"scope={scope} redirect_uri={redir} prompt={prompt}"
    )


def parse_winpr_fd(raw: str) -> int:
    """
    Parse a WinPR-exported POSIX pipe handle string passed via --cmdInFd / --cmdOutFd.
    WinPR formats POSIX anonymous pipes as 'P<hex>' (e.g. 'P19' -> fd 25, 'P18' -> fd 24).
    Also supports plain decimal ('5'), 'P:12', or '0x10'.
    """
    val = raw.strip()
    if not val:
        raise ValueError("Empty file descriptor value")

    m_winpr_pipe = re.fullmatch(r"[pPfF]([0-9a-fA-F]+)", val)
    if m_winpr_pipe:
        digits = m_winpr_pipe.group(1)
        hex_fd = int(digits, 16)
        try:
            if stat.S_ISFIFO(os.fstat(hex_fd).st_mode):
                return hex_fd
        except OSError:
            pass
        if digits.isdigit():
            dec_fd = int(digits, 10)
            try:
                if stat.S_ISFIFO(os.fstat(dec_fd).st_mode):
                    return dec_fd
            except OSError:
                pass
        return hex_fd

    cleaned = re.sub(r"^(?:pipe:|fd:|p:|f:)", "", val, flags=re.IGNORECASE)
    if cleaned.lower().startswith("0x"):
        return int(cleaned, 16)
    return int(cleaned, 10)


def parse_cli_fds(argv: list[str]) -> tuple[int, int]:
    """Extract (cmd_in_fd, cmd_out_fd) from FreeRDP helper CLI args."""
    in_raw: str | None = None
    out_raw: str | None = None
    i = 0
    while i < len(argv):
        arg = argv[i]
        if arg.startswith("--cmdInFd="):
            in_raw = arg.split("=", 1)[1]
        elif arg == "--cmdInFd" and i + 1 < len(argv):
            in_raw = argv[i + 1]
            i += 1
        elif arg.startswith("--cmdOutFd="):
            out_raw = arg.split("=", 1)[1]
        elif arg == "--cmdOutFd" and i + 1 < len(argv):
            out_raw = argv[i + 1]
            i += 1
        i += 1
    if in_raw is None or out_raw is None:
        raise ValueError(f"Expected --cmdInFd and --cmdOutFd arguments, got: {argv!r}")
    return parse_winpr_fd(in_raw), parse_winpr_fd(out_raw)


def find_chromium_browser(explicit: str | None = None) -> str | None:
    """Find a native Chromium-based browser (preferring non-Snap for NSS/PKCS#11 access)."""
    if explicit:
        return shutil.which(explicit)
    env_browser = os.environ.get("AVD_BROWSER") or os.environ.get("FREERDP_AAD_BROWSER")
    if env_browser:
        found = shutil.which(env_browser)
        if found:
            return found

    names = (
        "google-chrome",
        "google-chrome-stable",
        "chromium",
        "chromium-browser",
        "microsoft-edge",
        "brave-browser",
    )
    native: list[str] = []
    sandboxed: list[str] = []
    for name in names:
        path = shutil.which(name)
        if not path:
            continue
        real = os.path.realpath(path)
        if "/snap/" in real:
            sandboxed.append(path)
        else:
            native.append(path)
    if native:
        return native[0]
    if sandboxed:
        return sandboxed[0]
    return None


def matches_redirect(candidate_url: str, redirect_uri: str) -> bool:
    """Return True if candidate_url strictly matches the expected OAuth redirect_uri."""
    if not candidate_url:
        return False
    cand = candidate_url.strip()
    cand_lower = cand.lower()

    if redirect_uri:
        target_lower = urllib.parse.unquote(redirect_uri.strip()).lower()
        if cand_lower.startswith(target_lower):
            if len(cand_lower) == len(target_lower) or cand_lower[len(target_lower)] in (
                "?",
                "#",
                "/",
            ):
                return True

    # Strict fallback for official Microsoft nativeclient or AAD BrokerPlugin redirects only
    parsed = urllib.parse.urlparse(cand)
    query_lower = parsed.query.lower()
    has_oauth_param = "code=" in query_lower or "error=" in query_lower
    if not has_oauth_param:
        return False
    if (
        parsed.scheme == "https"
        and parsed.port in (None, 443)
        and (parsed.hostname or "").lower()
        in ("login.microsoftonline.com", "login.microsoftonline.us")
        and parsed.path.lower().endswith("/oauth2/nativeclient")
    ):
        return True
    if cand_lower.startswith("ms-appx-web://microsoft.aad.brokerplugin/"):
        return True
    return False


INTERCEPTED_HTML_B64 = base64.b64encode(
    b"<!doctype html><html><head><title>AVD Sign-In</title></head>"
    b"<body style='font-family:sans-serif;padding:2em;color:#222'>"
    b"<h3>Completing AVD sign-in...</h3>"
    b"<p>Authentication succeeded. This window will close automatically.</p>"
    b"</body></html>"
).decode("ascii")

LOADING_DATA_URL = (
    "data:text/html,<title>AVD Sign-In</title>"
    "<body style='font-family:sans-serif;padding:2em;color:#222'>"
    "<h3>Completing AVD sign-in...</h3></body>"
)


def extract_fetch_paused_redirect(params: dict[str, Any], redirect_uri: str) -> str | None:
    """
    Inspect a CDP Fetch.requestPaused event for a matching OAuth redirect URL
    (either in the request URL itself or in a 3xx Response Location header).
    """
    req = params.get("request")
    if isinstance(req, dict):
        req_url = req.get("url")
        if isinstance(req_url, str) and matches_redirect(req_url, redirect_uri):
            return req_url

    resp_headers = params.get("responseHeaders")
    if isinstance(resp_headers, list):
        for header in resp_headers:
            if not isinstance(header, dict):
                continue
            name = header.get("name")
            value = header.get("value")
            if (
                isinstance(name, str)
                and name.lower() == "location"
                and isinstance(value, str)
                and matches_redirect(value, redirect_uri)
            ):
                return value
    return None


def extract_url_from_cdp_event(msg: dict[str, Any]) -> list[str]:
    """Extract any navigation/redirect candidate URLs from a Chrome DevTools Protocol event."""
    method = msg.get("method", "")
    params = msg.get("params")
    if not isinstance(params, dict):
        return []
    urls: list[str] = []

    if method == "Network.requestWillBeSent":
        req = params.get("request")
        if isinstance(req, dict) and isinstance(req.get("url"), str):
            urls.append(req["url"])
        redir = params.get("redirectResponse")
        if isinstance(redir, dict):
            headers = redir.get("headers")
            if isinstance(headers, dict):
                for k, v in headers.items():
                    if k.lower() == "location" and isinstance(v, str):
                        urls.append(v)
    elif method == "Page.frameNavigated":
        frame = params.get("frame")
        if isinstance(frame, dict) and isinstance(frame.get("url"), str):
            urls.append(frame["url"])
    elif method in ("Page.frameRequestedNavigation", "Page.navigatedWithinDocument"):
        if isinstance(params.get("url"), str):
            urls.append(params["url"])
    elif method == "Target.targetInfoChanged":
        info = params.get("targetInfo")
        if isinstance(info, dict) and isinstance(info.get("url"), str):
            urls.append(info["url"])
    return urls


# ---------------------------------------------------------------------------
# Zero-Port CDP Anonymous Pipe Transport (Chromium --remote-debugging-pipe)
# ---------------------------------------------------------------------------


def make_fd34_preexec(read_fd: int, write_fd: int):
    """
    Build a POSIX preexec_fn that maps (read_fd -> FD 3, write_fd -> FD 4) without
    ever clobbering either descriptor even if read_fd/write_fd already equal 3 or 4.
    """

    def _remap() -> None:
        # Relocate both descriptors >= 10 first so dup2(->3) and dup2(->4) cannot collide.
        safe_in = fcntl.fcntl(read_fd, fcntl.F_DUPFD, 10)
        safe_out = fcntl.fcntl(write_fd, fcntl.F_DUPFD, 10)
        os.close(read_fd)
        os.close(write_fd)
        os.dup2(safe_in, 3)
        os.dup2(safe_out, 4)
        os.close(safe_in)
        os.close(safe_out)
        os.set_inheritable(3, True)
        os.set_inheritable(4, True)

    return _remap


class CdpPipeTransport:
    """
    Non-blocking NUL-delimited JSON transport over two anonymous OS pipes connected
    to Chromium's `--remote-debugging-pipe` (FD 3 in, FD 4 out).
    """

    def __init__(self, write_fd: int, read_fd: int) -> None:
        self._write_fd: int | None = write_fd
        self._read_fd: int | None = read_fd
        os.set_blocking(read_fd, False)
        self._rx_buf = bytearray()
        self._eof = False

    def send(self, payload: dict[str, Any]) -> None:
        if self._write_fd is None:
            raise BrokenPipeError("CDP pipe closed")
        data = (json.dumps(payload, separators=(",", ":")) + "\0").encode("utf-8")
        view = memoryview(data)
        total = 0
        while total < len(data):
            written = os.write(self._write_fd, view[total:])
            if written <= 0:
                raise BrokenPipeError("Short write on CDP pipe")
            total += written

    def _drain_frames(self) -> list[dict[str, Any]]:
        frames: list[dict[str, Any]] = []
        while True:
            nul_idx = self._rx_buf.find(0)
            if nul_idx < 0:
                break
            raw = bytes(self._rx_buf[:nul_idx])
            del self._rx_buf[: nul_idx + 1]
            if not raw:
                continue
            try:
                parsed = json.loads(raw.decode("utf-8", errors="replace"))
            except json.JSONDecodeError as exc:
                _log(f"Ignoring malformed CDP JSON frame: {exc}")
                continue
            if isinstance(parsed, dict):
                frames.append(parsed)
        return frames

    def poll_messages(self, timeout: float = 0.25) -> list[dict[str, Any]]:
        """Read all complete NUL-delimited JSON messages available within `timeout` seconds."""
        ready_frames = self._drain_frames()
        if ready_frames:
            return ready_frames
        if self._read_fd is None or self._eof:
            return []

        readable, _, _ = select.select([self._read_fd], [], [], max(0.0, timeout))
        if not readable:
            return []

        while True:
            try:
                chunk = os.read(self._read_fd, 65536)
            except BlockingIOError:
                break
            except OSError:
                self._eof = True
                break
            if not chunk:
                self._eof = True
                break
            self._rx_buf.extend(chunk)
        return self._drain_frames()

    @property
    def eof(self) -> bool:
        return self._eof

    def close(self) -> None:
        for attr in ("_write_fd", "_read_fd"):
            fd = getattr(self, attr)
            if fd is not None:
                setattr(self, attr, None)
                try:
                    os.close(fd)
                except OSError:
                    pass


# ---------------------------------------------------------------------------
# Persistent-Within-Session Chromium Modal Popup Manager (Zero Listening Ports)
# ---------------------------------------------------------------------------


class ChromiumModalSession:
    """
    Maintains a single Chromium --app modal popup across multiple `navigate` calls
    within one auth-helper lifetime, communicating exclusively over inherited OS pipes
    (`--remote-debugging-pipe`, FD 3 & FD 4).
    """

    def __init__(self, browser_bin: str) -> None:
        self.browser_bin = browser_bin
        shared_dir = os.environ.get("AVD_CHROME_PROFILE_DIR", "").strip()
        if shared_dir:
            self.profile_dir = shared_dir
            self._owns_profile_dir = False
            os.makedirs(self.profile_dir, mode=0o700, exist_ok=True)
            os.chmod(self.profile_dir, 0o700)
        else:
            runtime_base = os.environ.get("XDG_RUNTIME_DIR")
            base = runtime_base if (runtime_base and os.path.isdir(runtime_base)) else None
            self.profile_dir = tempfile.mkdtemp(prefix="avd-auth-", dir=base)
            os.chmod(self.profile_dir, 0o700)
            self._owns_profile_dir = True

        self.proc: subprocess.Popen[bytes] | None = None
        self.pipe: CdpPipeTransport | None = None
        self._cdp_id = 1
        self._attached_targets: set[str] = set()
        self._enabled_sessions: set[str] = set()
        self._primary_session_id: str | None = None
        self._get_targets_req_id: int | None = None
        self._attach_req_ids: set[int] = set()

    def _send_cdp(
        self,
        method: str,
        params: dict[str, Any] | None = None,
        *,
        session_id: str | None = None,
    ) -> int:
        if self.pipe is None:
            raise BrokenPipeError("CDP pipe not initialized")
        req_id = self._cdp_id
        self._cdp_id += 1
        payload: dict[str, Any] = {"id": req_id, "method": method}
        if params:
            payload["params"] = params
        if session_id:
            payload["sessionId"] = session_id
        self.pipe.send(payload)
        return req_id

    def _enable_page_domains(self, session_id: str) -> None:
        if session_id in self._enabled_sessions:
            return
        self._enabled_sessions.add(session_id)
        if self._primary_session_id is None:
            self._primary_session_id = session_id
        self._send_cdp("Page.enable", session_id=session_id)
        self._send_cdp("Network.enable", session_id=session_id)
        self._send_cdp(
            "Fetch.enable",
            {"patterns": _fetch_intercept_patterns()},
            session_id=session_id,
        )
        _log(f"Enabled Page/Network/Fetch CDP domains on pipe session {session_id}")

    def _request_attach_page_target(self, target_info: dict[str, Any]) -> None:
        if target_info.get("type") != "page":
            return
        tid = target_info.get("targetId")
        if not isinstance(tid, str) or tid in self._attached_targets:
            return
        self._attached_targets.add(tid)
        req_id = self._send_cdp(
            "Target.attachToTarget",
            {"targetId": tid, "flatten": True},
        )
        self._attach_req_ids.add(req_id)

    def _ensure_browser_running(self, *, headless: bool = False) -> bool:
        """Start Chromium with --remote-debugging-pipe if not already running."""
        if self.proc is not None and self.proc.poll() is None and self.pipe is not None:
            return False

        self.close_browser_only()
        r_to_chrome, w_to_chrome = os.pipe()
        r_from_chrome, w_from_chrome = os.pipe()

        # Start on a harmless data: loading page so Fetch.enable is armed on the page
        # session BEFORE navigating to the OAuth authorize URL (zero race condition).
        cmd = [
            self.browser_bin,
            f"--app={LOADING_DATA_URL}",
            "--window-size=540,740",
            "--new-window",
            f"--user-data-dir={self.profile_dir}",
            "--remote-debugging-pipe",
            "--no-first-run",
            "--no-default-browser-check",
            "--disable-extensions",
            "--disable-background-networking",
        ]
        if headless:
            cmd.append("--headless=new")

        _log(f"Launching zero-port Chromium modal popup via --remote-debugging-pipe (profile={self.profile_dir})")
        try:
            self.proc = subprocess.Popen(
                cmd,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                close_fds=True,
                pass_fds=(3, 4),
                preexec_fn=make_fd34_preexec(r_to_chrome, w_from_chrome),
            )
        except Exception:
            for fd in (r_to_chrome, w_to_chrome, r_from_chrome, w_from_chrome):
                try:
                    os.close(fd)
                except OSError:
                    pass
            raise

        # Close child-side pipe ends in parent so EOF works cleanly on browser exit
        os.close(r_to_chrome)
        os.close(w_from_chrome)

        self.pipe = CdpPipeTransport(write_fd=w_to_chrome, read_fd=r_from_chrome)
        self._attached_targets.clear()
        self._enabled_sessions.clear()
        self._primary_session_id = None
        self._attach_req_ids.clear()

        self._send_cdp("Target.setDiscoverTargets", {"discover": True})
        self._send_cdp(
            "Target.setAutoAttach",
            {"autoAttach": True, "waitForDebuggerOnStart": False, "flatten": True},
        )
        self._get_targets_req_id = self._send_cdp("Target.getTargets")
        return True

    def _process_target_lifecycle_msg(self, msg: dict[str, Any]) -> None:
        method = msg.get("method")
        params = msg.get("params") if isinstance(msg.get("params"), dict) else {}

        if method == "Target.targetCreated":
            info = params.get("targetInfo")
            if isinstance(info, dict):
                self._request_attach_page_target(info)
        elif method == "Target.attachedToTarget":
            sid = params.get("sessionId")
            info = params.get("targetInfo")
            if isinstance(info, dict) and info.get("type") == "page":
                tid = info.get("targetId")
                if isinstance(tid, str):
                    self._attached_targets.add(tid)
                if isinstance(sid, str):
                    self._enable_page_domains(sid)
        elif method == "Target.detachedFromTarget":
            sid = params.get("sessionId")
            if isinstance(sid, str):
                self._enabled_sessions.discard(sid)
                if self._primary_session_id == sid:
                    self._primary_session_id = next(iter(self._enabled_sessions), None)

        req_id = msg.get("id")
        result = msg.get("result") if isinstance(msg.get("result"), dict) else None
        if req_id is not None and result is not None:
            if req_id == self._get_targets_req_id:
                for info in result.get("targetInfos", ()):
                    if isinstance(info, dict):
                        self._request_attach_page_target(info)
            elif req_id in self._attach_req_ids:
                self._attach_req_ids.discard(req_id)
                sid = result.get("sessionId")
                if isinstance(sid, str):
                    self._enable_page_domains(sid)

    def _wait_for_primary_session(self, timeout_seconds: float = 10.0) -> str | None:
        deadline = time.monotonic() + timeout_seconds
        next_retry = time.monotonic() + 0.5
        while time.monotonic() < deadline:
            if self._primary_session_id is not None:
                return self._primary_session_id
            if self.proc is None or self.proc.poll() is not None or self.pipe is None or self.pipe.eof:
                return None
            for msg in self.pipe.poll_messages(timeout=0.15):
                self._process_target_lifecycle_msg(msg)
            if self._primary_session_id is None and time.monotonic() >= next_retry:
                next_retry = time.monotonic() + 0.5
                self._get_targets_req_id = self._send_cdp("Target.getTargets")
        return self._primary_session_id

    def _handle_fetch_paused(
        self,
        params: dict[str, Any],
        redirect_uri: str,
        session_id: str | None,
    ) -> str | None:
        request_id = params.get("requestId")
        if not isinstance(request_id, str):
            return None

        matched = extract_fetch_paused_redirect(params, redirect_uri)
        if matched:
            _log("Intercepted OAuth redirect in Fetch.requestPaused (suppressed xdg-open)")
            try:
                self._send_cdp(
                    "Fetch.fulfillRequest",
                    {
                        "requestId": request_id,
                        "responseCode": 200,
                        "responseHeaders": [
                            {"name": "Content-Type", "value": "text/html; charset=utf-8"}
                        ],
                        "body": INTERCEPTED_HTML_B64,
                    },
                    session_id=session_id,
                )
            except Exception as exc:
                _log(f"Fetch.fulfillRequest warning: {exc}")
            return matched

        status_code = params.get("responseStatusCode")
        try:
            if status_code is None or status_code in (301, 302, 303, 307, 308):
                self._send_cdp(
                    "Fetch.continueRequest", {"requestId": request_id}, session_id=session_id
                )
            else:
                self._send_cdp(
                    "Fetch.continueResponse", {"requestId": request_id}, session_id=session_id
                )
        except Exception as exc:
            _log(f"Fetch continue warning: {exc}")
        return None

    def navigate(
        self,
        *,
        url: str,
        redirect_uri: str,
        timeout_seconds: float,
    ) -> tuple[str, str | None]:
        newly_launched = self._ensure_browser_running()
        sid = self._wait_for_primary_session(timeout_seconds=min(10.0, timeout_seconds))
        if sid is None:
            _log("Failed to attach to Chromium page target over CDP pipe")
            return ("cancelled", None)

        if not newly_launched:
            _log("Reusing existing zero-port Chromium modal popup (preserves SSO + smartcard)")
        self._send_cdp("Page.navigate", {"url": url}, session_id=sid)

        deadline = time.monotonic() + timeout_seconds
        while time.monotonic() < deadline:
            if self.proc is None or self.proc.poll() is not None or self.pipe is None or self.pipe.eof:
                return ("cancelled", None)

            for msg in self.pipe.poll_messages(timeout=0.2):
                self._process_target_lifecycle_msg(msg)
                evt_sid = msg.get("sessionId") if isinstance(msg.get("sessionId"), str) else sid
                if msg.get("method") == "Fetch.requestPaused" and isinstance(
                    msg.get("params"), dict
                ):
                    intercepted = self._handle_fetch_paused(msg["params"], redirect_uri, evt_sid)
                    if intercepted:
                        return ("ok", intercepted)
                    continue
                for cand in extract_url_from_cdp_event(msg):
                    if matches_redirect(cand, redirect_uri):
                        self._park_window_blank(evt_sid)
                        return ("ok", cand)

        return ("timeout", None)

    def _park_window_blank(self, session_id: str | None) -> None:
        if self.pipe is not None and session_id:
            try:
                self._send_cdp("Page.navigate", {"url": LOADING_DATA_URL}, session_id=session_id)
            except Exception:
                pass

    def close_browser_only(self) -> None:
        """Gracefully close Chromium via Browser.close over the pipe so pcscd releases cleanly."""
        if self.pipe is not None:
            try:
                self._send_cdp("Browser.close")
                _log("Sent graceful CDP Browser.close over pipe")
            except Exception:
                pass
            self.pipe.close()
            self.pipe = None

        if self.proc is not None:
            if self.proc.poll() is None:
                try:
                    self.proc.wait(timeout=3.0)
                except subprocess.TimeoutExpired:
                    self.proc.terminate()
                    try:
                        self.proc.wait(timeout=2.0)
                    except subprocess.TimeoutExpired:
                        self.proc.kill()
                        self.proc.wait(timeout=2.0)
            self.proc = None

        self._attached_targets.clear()
        self._enabled_sessions.clear()
        self._primary_session_id = None
        self._attach_req_ids.clear()

    def cleanup(self) -> None:
        self.close_browser_only()
        if self._owns_profile_dir:
            shutil.rmtree(self.profile_dir, ignore_errors=True)


def navigate_terminal_fallback(url: str) -> tuple[str, str | None]:
    """Fallback when no Chromium browser is available: open default browser & read from /dev/tty."""
    opener = shutil.which("xdg-open")
    if opener:
        subprocess.Popen([opener, url], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    print(f"\nSign in at:\n  {url}\n", file=sys.stderr, flush=True)
    try:
        with open("/dev/tty", "r", encoding="utf-8") as tty:
            print("Paste final redirect URL here: ", end="", file=sys.stderr, flush=True)
            line = tty.readline().strip()
    except OSError:
        return ("cancelled", None)
    if not line:
        return ("cancelled", None)
    return ("ok", line)


# ---------------------------------------------------------------------------
# FreeRDP JSON-RPC 2.0 Server Loop
# ---------------------------------------------------------------------------


def handle_rpc_request(
    req: dict[str, Any],
    session: ChromiumModalSession | None,
) -> tuple[dict[str, Any] | None, bool]:
    """Handle a single FreeRDP JSON-RPC request. Returns (response_dict_or_None, should_exit)."""
    req_id = req.get("id")
    method = req.get("method", "")
    params = req.get("params") or {}

    if method == "hello":
        _log(f"RPC hello: {params}")
        return (
            {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "protocol_version": 1,
                    "helper": "avd-popup-helper/2.0-pipe",
                },
            },
            False,
        )

    if method in ("shutdown", "quit", "close"):
        _log(f"RPC {method}")
        resp = (
            {"jsonrpc": "2.0", "id": req_id, "result": {"status": "ok"}}
            if req_id is not None
            else None
        )
        return (resp, True)

    if method == "navigate":
        url = str(params.get("url") or "")
        redirect_uri = str(params.get("redirect_uri") or "")
        timeout_ms = int(params.get("timeout_ms") or 180000)
        timeout_s = max(15.0, min(timeout_ms / 1000.0, 600.0))

        parsed = urllib.parse.urlparse(url)
        _log(f"RPC navigate: {_summarize_auth_url(url)} (expected redirect_uri={redirect_uri!r})")
        if not is_allowed_auth_url(url):
            return (
                {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {
                        "code": -32602,
                        "message": f"Blocked non-allowlisted auth URL host: {parsed.hostname!r}",
                    },
                },
                False,
            )

        if session is not None:
            status, captured = session.navigate(
                url=url,
                redirect_uri=redirect_uri,
                timeout_seconds=timeout_s,
            )
        else:
            status, captured = navigate_terminal_fallback(url)

        _log(f"RPC navigate result: status={status}")
        if status == "ok" and captured:
            return (
                {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {"status": "ok", "redirect_url": captured},
                },
                False,
            )
        return (
            {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {"status": status},
            },
            False,
        )

    if req_id is None:
        return (None, False)
    return (
        {
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {"code": -32601, "message": f"Unknown method: {method!r}"},
        },
        False,
    )


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    _log(f"Started with argv={args!r}")
    in_fd, out_fd = parse_cli_fds(args)
    _log(f"Opened pipes cmdInFd={in_fd} (fifo={stat.S_ISFIFO(os.fstat(in_fd).st_mode)}), cmdOutFd={out_fd}")

    browser_bin = find_chromium_browser()
    _log(f"Selected modal popup browser: {browser_bin or '<none, terminal fallback>'}")
    session = ChromiumModalSession(browser_bin) if browser_bin else None

    try:
        with os.fdopen(in_fd, "r", encoding="utf-8", errors="replace") as cmd_in, os.fdopen(
            out_fd, "w", encoding="utf-8", buffering=1
        ) as cmd_out:
            while True:
                idle_timeout = 12.0 if (session is not None and session.proc is not None) else None
                ready, _, _ = select.select([cmd_in], [], [], idle_timeout)
                if not ready:
                    if session is not None and session.proc is not None:
                        _log("No further auth RPC within 12s; closing parked modal popup")
                        session.close_browser_only()
                    continue

                line = cmd_in.readline()
                if not line:
                    break
                stripped = line.strip()
                if not stripped:
                    continue
                try:
                    req = json.loads(stripped)
                except json.JSONDecodeError as exc:
                    _log(f"Malformed JSON-RPC line: {exc}")
                    continue
                resp, should_exit = handle_rpc_request(req, session)
                if resp is not None:
                    cmd_out.write(json.dumps(resp) + "\n")
                    cmd_out.flush()
                if should_exit:
                    break
    finally:
        if session is not None:
            session.cleanup()
        _log("Exiting cleanly")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
