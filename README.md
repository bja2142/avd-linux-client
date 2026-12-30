# Linux Azure Virtual Desktop (AVD) Smartcard / CAC Passthrough Launcher

Minimal, auditable Linux launcher for connecting to **Azure Virtual Desktop (AVD)** (Commercial `*.wvd.microsoft.com` and Azure US Government `*.wvd.azure.us`) with **PC/SC smartcard (PIV/CAC) passthrough (`MS-RDPESC`)** on **Debian 13 (Trixie)** and **Ubuntu / Kubuntu 24.04 & 26.04**.

## Security & Provenance Model

No third-party AVD wrappers, Flatpaks, or PyPI packages are used:

1. **`avd_connect.py` & `aad_auth_helper.py`** — **Pure Python 3 standard library only** (zero third-party imports). What you read is literally what runs.
   - **Auto-detected cloud & strict host allowlist:** Detects Commercial vs. Azure US Government straight from your `.rdpw` file's `gatewayhostname` and refuses any request or HTTP redirect outside official Microsoft AVD/Entra endpoints for that cloud.
   - **No `/cert:ignore`:** Verifies the AVD gateway TLS certificate(s) against your OS CA trust store and passes the verified SHA-256 fingerprint (`/cert:fingerprint:sha256:...`) to FreeRDP 3.
   - **No credential/token storage:** OAuth Bearer tokens stay in memory only; smartcard private keys never leave hardware; ephemeral modal-browser profiles live in RAM (`$XDG_RUNTIME_DIR`, mode `0700`) and are wiped on exit.
   - **Zero listening ports & native modal popup auth:** Implements FreeRDP 3's JSON-RPC external auth-helper protocol over anonymous OS pipes and drives your native Chrome/Chromium in `--app` modal mode strictly via Chromium's `--remote-debugging-pipe` (inherited FD 3 & FD 4, NUL-delimited JSON). No TCP/UDP ports or Unix sockets are opened—eliminating CORS, Cross-Site WebSocket Hijacking, DNS rebinding, and localhost hijacking attack surfaces while preserving `~/.pki/nssdb` smartcard access and suppressing `xdg-open` prompts.
2. **FreeRDP 3** — Official Apache-2.0 RDP engine installed from your distro's GPG-signed repos (`freerdp3-x11` / `freerdp3-sdl`).
3. **`pcsc-lite` / `ccid` / `opensc`** — Installed exclusively from Debian/Ubuntu's official GPG-signed repos.

## Quickstart (Kubuntu / Ubuntu 24.04 & 26.04, Debian 13)

### 1. Install Official Distro Packages

```bash
sudo apt update
sudo apt install freerdp3-x11 freerdp3-sdl pcscd libccid opensc
sudo systemctl enable --now pcscd
```

### 2. Run Host Diagnostics

Insert your smartcard / CAC reader and run:

```bash
chmod +x avd_connect.py aad_auth_helper.py
./avd_connect.py doctor
```

Verify that:
- `pcscd` is active and your reader is detected
- `FreeRDP WITH_AAD` and `FreeRDP PCSC` are both `ON`
- `xfreerdp3 /list:smartcard` lists your smartcard certificates

### 3. Load Your `.rdpw` File (or Discover via Feed)

**Option A — Drop your `.rdpw` file directly in this directory (auto-loaded):**

Place your workspace `.rdpw` file (e.g., `connect.rdpw`, excluded from git via `.gitignore`) into this folder and inspect it:

```bash
./avd_connect.py list
./avd_connect.py inspect ./connect.rdpw
```

**Option B — Automatic ARM Feed Discovery (opens your native browser for sign-in):**

```bash
./avd_connect.py feed --cloud usgov --user your.name@example.gov
# or for commercial Azure:
./avd_connect.py feed --cloud commercial --user your.name@example.com
```

### 4. Connect with Smartcard Passthrough

Pass your `.rdpw` file explicitly (or omit it to auto-load a single local `.rdpw` file). The target Azure cloud, `aadtenantid`, `gatewayhostname`, and policy flags are read straight from the file without modifying its digital signature:

```bash
./avd_connect.py connect ./connect.rdpw --user your.name@example.gov --dry-run
./avd_connect.py connect ./connect.rdpw --user your.name@example.gov
```

Optional display sizing flags (defaults left untouched when omitted):

```bash
./avd_connect.py connect ./connect.rdpw --user your.name@example.gov --size 1920x1080
./avd_connect.py connect ./connect.rdpw --user your.name@example.gov --size 1920x1080 --scale 140
./avd_connect.py connect ./connect.rdpw --user your.name@example.gov --fullscreen
```

#### Display Client Choice (KDE / Wayland)
- By default, `avd_connect.py` prefers **`xfreerdp3`** (even on Wayland via XWayland) for the most mature smartcard and clipboard handling.
- Pass `--client sdl-freerdp3` if you prefer native Wayland HiDPI scaling.

#### Older FreeRDP 3 Builds (`< 3.33`)
- On FreeRDP builds without `/azure:auth-helper:` support (such as Debian 13's `3.15.0`), FreeRDP prints the Entra ID login URL in the terminal; open it in your native browser, sign in, and paste the redirect URL back. For automatic modal-popup login, use a distro/backport shipping FreeRDP `>= 3.33` (e.g., Ubuntu 24.04/26.04's official `freerdp3-x11` package).

## Security Notes & Warnings

- **Ephemeral browser profile lifetime:** During a session, `avd_connect.py` creates a mode-`0700` temporary Chrome profile directory in RAM (`$XDG_RUNTIME_DIR`, falling back to `/tmp` only if `XDG_RUNTIME_DIR` is unavailable) so Entra ID SSO cookies survive across the AVD gateway and RDS-AAD login steps. This directory is never written to persistent storage on standard systemd Linux desktops and is deleted automatically when `xfreerdp3` exits—however, it remains in user-private RAM for the duration of the RDP session. Avoid running this on untrusted or shared multi-user systems, and disconnect cleanly when finished.
- **Only open trusted `.rdpw` files:** Treat `.rdpw`/`.rdp` profiles like executables—only use files obtained from your own organization's official AVD portal. `avd_connect.py` checks gateway hostnames against official Microsoft AVD domains and warns if a profile enables local drive, device, or printer redirection.
- **Smartcard access while connected:** While connected with `/smartcard`, the remote Windows session can submit PC/SC requests to your inserted smartcard (private keys remain on the card chip and require PIN verification).

## Running the Unit Tests

```bash
python3 -m unittest discover -s tests -v
```

## Disclosures

This tool was written by Gemini 4 Neon using agy.

**Disclaimer:** This is an independent, unofficial open-source utility released under the [MIT License](LICENSE). It is not affiliated with, endorsed by, or supported by Microsoft, the FreeRDP project, or any government or defense organization. Users are responsible for reviewing the source code and verifying compliance with their organization's security policies before use.
