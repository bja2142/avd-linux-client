#!/usr/bin/env python3
"""Unit tests for avd_connect.py and aad_auth_helper.py (pure Python stdlib unittest)."""

from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import aad_auth_helper
import avd_connect

DUMMY_TENANT_ID = "00000000-0000-0000-0000-000000000001"
USGOV = avd_connect.CLOUDS["usgov"]
COMMERCIAL = avd_connect.CLOUDS["commercial"]


class TestAllowlistAndCloudDetection(unittest.TestCase):
    def test_valid_usgov_hosts(self) -> None:
        for host in (
            "login.microsoftonline.us",
            "rdweb.wvd.azure.us",
            "client.wvd.azure.us",
            "gateway.wvd.azure.us",
            "hub.wvd.azure.us",
            "RDWEB.WVD.AZURE.US.",
        ):
            self.assertTrue(avd_connect.is_allowed_host(host, USGOV), host)

    def test_valid_commercial_hosts(self) -> None:
        for host in (
            "login.microsoftonline.com",
            "rdweb.wvd.microsoft.com",
            "gateway.wvd.microsoft.com",
        ):
            self.assertTrue(avd_connect.is_allowed_host(host, COMMERCIAL), host)

    def test_cross_cloud_and_spoofed_hosts_blocked(self) -> None:
        for host in (
            "",
            "login.microsoftonline.com",
            "rdweb.wvd.microsoft.com",
            "evilwvd.azure.us",
            "wvd.azure.us.attacker.example",
            "microsoftonline.us.evil.example",
            "127.0.0.1",
            "localhost",
        ):
            self.assertFalse(avd_connect.is_allowed_host(host, USGOV), host)

    def test_validate_allowed_url_blocks_bad_schemes_ports_and_creds(self) -> None:
        avd_connect.validate_allowed_url(
            "https://rdweb.wvd.azure.us/api/arm/feeddiscovery", USGOV
        )
        avd_connect.validate_allowed_url(
            "https://login.microsoftonline.us:443/organizations/oauth2/v2.0/token", USGOV
        )
        for bad in (
            "http://rdweb.wvd.azure.us/api/arm/feeddiscovery",
            "https://rdweb.wvd.azure.us:8443/api/arm/feeddiscovery",
            "https://user:pass@rdweb.wvd.azure.us/api/arm/feeddiscovery",
            "https://evil.example/rdweb.wvd.azure.us",
        ):
            with self.assertRaises(ValueError, msg=bad):
                avd_connect.validate_allowed_url(bad, USGOV)

    def test_detect_cloud_from_rdp(self) -> None:
        usgov_props = {"gatewayhostname": ("s", "gateway.wvd.azure.us:443")}
        comm_props = {"gatewayhostname": ("s", "gateway.wvd.microsoft.com:443")}
        self.assertEqual(avd_connect.detect_cloud_from_rdp(usgov_props), USGOV)
        self.assertEqual(avd_connect.detect_cloud_from_rdp(comm_props), COMMERCIAL)


class TestOAuthAndPKCE(unittest.TestCase):
    def test_pkce_and_state_verification(self) -> None:
        verifier, challenge = avd_connect.generate_pkce_pair()
        self.assertGreaterEqual(len(verifier), 43)
        self.assertNotIn("=", challenge)

        url = avd_connect.build_authorize_url(
            cloud=USGOV,
            tenant="organizations",
            code_challenge=challenge,
            state="state-123",
            login_hint="user@example.gov",
        )
        self.assertTrue(
            url.startswith("https://login.microsoftonline.us/organizations/oauth2/v2.0/authorize?")
        )
        self.assertIn(f"client_id={avd_connect.AVD_CLIENT_ID}", url)
        self.assertIn("code_challenge_method=S256", url)

        code = avd_connect.extract_oauth_code(
            "https://login.microsoftonline.com/common/oauth2/nativeclient?code=AUTH_CODE_XYZ&state=state-123",
            expected_state="state-123",
        )
        self.assertEqual(code, "AUTH_CODE_XYZ")

        with self.assertRaises(ValueError):
            avd_connect.extract_oauth_code(
                "https://login.microsoftonline.com/common/oauth2/nativeclient?code=AUTH_CODE_XYZ&state=WRONG",
                expected_state="state-123",
            )


class TestFeedParsing(unittest.TestCase):
    def test_xml_resource_collection(self) -> None:
        xml_payload = b"""<?xml version="1.0" encoding="utf-8"?>
<ResourceCollection xmlns="http://schemas.microsoft.com/ts/2007/05/tswf">
  <Publisher Name="Example AVD">
    <Resources>
      <Resource ID="res-1" Alias="Desktop-East" Type="Desktop" Title="Example Desktop - East">
        <HostingTerminalServers>
          <HostingTerminalServer>
            <ResourceFile FileExtension=".rdp" URL="/api/arm/v2/rdp/desktop-east.rdp" />
          </HostingTerminalServer>
        </HostingTerminalServers>
      </Resource>
    </Resources>
  </Publisher>
</ResourceCollection>"""
        nested, resources = avd_connect.parse_feed_payload(
            xml_payload, "https://rdweb.wvd.azure.us/api/arm/feeddiscovery", USGOV
        )
        self.assertEqual(nested, [])
        self.assertEqual(len(resources), 1)
        self.assertEqual(resources[0].title, "Example Desktop - East")
        self.assertEqual(
            resources[0].rdp_url,
            "https://rdweb.wvd.azure.us/api/arm/v2/rdp/desktop-east.rdp",
        )

    def test_xml_rejects_doctype_entity(self) -> None:
        malicious = b'<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><ResourceCollection/>'
        with self.assertRaises(ValueError):
            avd_connect.parse_feed_payload(
                malicious, "https://rdweb.wvd.azure.us/api/arm/feeddiscovery", USGOV
            )

    def test_xml_rejects_external_host_rdp_url(self) -> None:
        xml_payload = b"""<ResourceCollection>
  <Publisher Name="Bad">
    <Resources>
      <Resource Title="Trap">
        <HostingTerminalServers>
          <HostingTerminalServer>
            <ResourceFile URL="https://attacker.example/evil.rdp" />
          </HostingTerminalServer>
        </HostingTerminalServers>
      </Resource>
    </Resources>
  </Publisher>
</ResourceCollection>"""
        with self.assertRaises(ValueError):
            avd_connect.parse_feed_payload(
                xml_payload, "https://rdweb.wvd.azure.us/api/arm/feeddiscovery", USGOV
            )


class TestRDPValidationAndCommand(unittest.TestCase):
    def test_utf16_decode_and_smartcard_enforcement(self) -> None:
        raw_text = (
            "full address:s:gateway.wvd.azure.us\r\n"
            "gatewayhostname:s:gateway.wvd.azure.us:443\r\n"
            "enablerdsaadauth:i:1\r\n"
            "redirectsmartcards:i:0\r\n"
        )
        decoded = avd_connect.decode_rdp_bytes(raw_text.encode("utf-16"))
        sanitized, props, cloud = avd_connect.sanitize_and_validate_rdp(decoded)
        self.assertEqual(cloud, USGOV)
        self.assertEqual(props["redirectsmartcards"], ("i", "1"))
        self.assertIn("redirectsmartcards:i:1", sanitized)

    def test_rejects_unrecognized_gateway(self) -> None:
        bad_rdp = "full address:s:host\ngatewayhostname:s:rdgateway.attacker.example\n"
        with self.assertRaises(ValueError):
            avd_connect.sanitize_and_validate_rdp(bad_rdp)

    def test_pcsc_buildconfig_detection(self) -> None:
        cfg_off = "Build configuration: WITH_AAD=ON WITH_PCSC=OFF WITH_SMARTCARD_PCSC=OFF"
        flags_off = avd_connect.parse_buildconfig_flags(cfg_off)
        self.assertFalse(avd_connect.has_pcsc_support(flags_off, cfg_off))

        cfg_on = "Build configuration: WITH_AAD=ON WITH_PCSC=ON"
        flags_on = avd_connect.parse_buildconfig_flags(cfg_on)
        self.assertTrue(avd_connect.has_pcsc_support(flags_on, cfg_on))

    def test_command_debian13_freerdp_315_usgov(self) -> None:
        info = avd_connect.FreeRDPInfo(
            binary="/usr/bin/xfreerdp3",
            version_str="3.15.0",
            version_tuple=(3, 15, 0),
            with_aad=True,
            with_pcsc=True,
            with_xdg_aad_helper=False,
            with_webview=False,
            azure_options=frozenset({"tenantid", "ad", "avd-access", "avd-token", "avd-scope"}),
            xdg_helper_path=None,
        )
        props = {
            "gatewayhostname": ("s", "gateway.wvd.azure.us:443"),
            "aadtenantid": ("s", DUMMY_TENANT_ID),
            "enablerdsaadauth": ("i", "1"),
            "redirectclipboard": ("i", "0"),
            "smart sizing": ("i", "1"),
        }
        cmd = avd_connect.build_freerdp_command(
            info=info,
            profile_path=Path("/tmp/connect.rdpw"),
            rdp_props=props,
            cloud=USGOV,
            gateway_sha256s=["ab" * 32, "ef" * 32],
            username="user@example.gov",
            auth_mode="terminal",
        )
        self.assertEqual(cmd[0], "/usr/bin/xfreerdp3")
        self.assertIn("/gateway:type:arm", cmd)
        self.assertIn(
            f"/azure:ad:login.microsoftonline.us,tenantid:{DUMMY_TENANT_ID},"
            "avd-scope:https://www.wvd.azure.us/.default,"
            "avd-access:https%%3A%%2F%%2Flogin.microsoftonline.com%%2Fcommon%%2Foauth2%%2Fnativeclient",
            cmd,
        )
        self.assertIn("/sec:aad", cmd)
        self.assertIn("/smartcard", cmd)
        self.assertNotIn("+clipboard", cmd)
        self.assertNotIn("/dynamic-resolution", cmd)
        self.assertIn(
            f"/cert:fingerprint:sha256:{'ab' * 32},fingerprint:sha256:{'ef' * 32}",
            cmd,
        )
        self.assertNotIn("/cert:ignore", cmd)

    def test_command_commercial_omits_usgov_avd_access_override(self) -> None:
        info = avd_connect.FreeRDPInfo(
            binary="/usr/bin/xfreerdp3",
            version_str="3.33.1",
            version_tuple=(3, 33, 1),
            with_aad=True,
            with_pcsc=True,
            with_xdg_aad_helper=False,
            with_webview=False,
            azure_options=frozenset({"ad", "auth-helper", "avd-access", "avd-scope", "tenantid"}),
            xdg_helper_path=None,
        )
        props = {
            "gatewayhostname": ("s", "gateway.wvd.microsoft.com:443"),
            "aadtenantid": ("s", DUMMY_TENANT_ID),
            "enablerdsaadauth": ("i", "1"),
        }
        cmd = avd_connect.build_freerdp_command(
            info=info,
            profile_path=Path("/tmp/connect.rdpw"),
            rdp_props=props,
            cloud=COMMERCIAL,
            auth_mode="terminal",
        )
        azure_arg = next(a for a in cmd if a.startswith("/azure:"))
        self.assertIn("ad:login.microsoftonline.com", azure_arg)
        self.assertIn("avd-scope:https://www.wvd.microsoft.com/.default", azure_arg)
        self.assertNotIn("avd-access:", azure_arg)

    def test_command_freerdp_334_with_cloud_and_xdg_helper(self) -> None:
        info = avd_connect.FreeRDPInfo(
            binary="/usr/local/bin/xfreerdp3",
            version_str="3.34.0",
            version_tuple=(3, 34, 0),
            with_aad=True,
            with_pcsc=True,
            with_xdg_aad_helper=True,
            with_webview=False,
            azure_options=frozenset({"cloud", "tenantid", "ad", "avd-scope", "auth-helper"}),
            xdg_helper_path="/usr/local/libexec/freerdp3/xdg-aad-helper.py",
        )
        props = {
            "gatewayhostname": ("s", "gateway.wvd.azure.us"),
            "aadtenantid": ("s", DUMMY_TENANT_ID),
            "enablerdsaadauth": ("i", "1"),
        }
        cmd = avd_connect.build_freerdp_command(
            info=info,
            profile_path=Path("/tmp/connect.rdpw"),
            rdp_props=props,
            cloud=USGOV,
            gateway_sha256s=["cd" * 32],
            auth_helper_override="/usr/local/libexec/freerdp3/xdg-aad-helper.py",
        )
        self.assertIn(
            f"/azure:cloud:usgov,tenantid:{DUMMY_TENANT_ID},"
            "auth-helper:/usr/local/libexec/freerdp3/xdg-aad-helper.py",
            cmd,
        )
        self.assertIn("+clipboard", cmd)

    def test_command_uses_builtin_popup_helper_in_auto_mode(self) -> None:
        info = avd_connect.FreeRDPInfo(
            binary="/usr/bin/xfreerdp3",
            version_str="3.33.1",
            version_tuple=(3, 33, 1),
            with_aad=True,
            with_pcsc=True,
            with_xdg_aad_helper=False,
            with_webview=False,
            azure_options=frozenset({"ad", "auth-helper", "avd-access", "avd-scope", "tenantid"}),
            xdg_helper_path=None,
        )
        props = {
            "gatewayhostname": ("s", "gateway.wvd.azure.us:443"),
            "aadtenantid": ("s", DUMMY_TENANT_ID),
            "enablerdsaadauth": ("i", "1"),
            "smart sizing": ("i", "1"),
        }
        cmd = avd_connect.build_freerdp_command(
            info=info,
            profile_path=Path("/tmp/connect.rdpw"),
            rdp_props=props,
            cloud=USGOV,
        )
        azure_arg = next(a for a in cmd if a.startswith("/azure:"))
        self.assertIn(
            "avd-access:https%%3A%%2F%%2Flogin.microsoftonline.com%%2Fcommon%%2Foauth2%%2Fnativeclient",
            azure_arg,
        )
        self.assertIn("auth-helper:", azure_arg)
        self.assertIn("aad_auth_helper.py", azure_arg)

    def test_parse_azure_help_options(self) -> None:
        help_333 = """
    /azure:[tenantid:id],[use-tenantid:[on|off]],
           [ad:url],[avd-access:format string],
           [avd-token:format string],[avd-scope:format string],
           [auth-helper:path|autodetect]
                                      AzureAD options
    /bpp:<depth>                      Session bpp
"""
        opts_333 = avd_connect.parse_azure_help_options(help_333)
        self.assertIn("ad", opts_333)
        self.assertIn("avd-scope", opts_333)
        self.assertIn("auth-helper", opts_333)
        self.assertNotIn("cloud", opts_333)

        help_334 = """
    /azure:[tenantid:id],[ad:url],[cloud:[commercial|usgov|<name>]]
    /bpp:<depth>
"""
        self.assertIn("cloud", avd_connect.parse_azure_help_options(help_334))

    def test_extract_avd_hosts_from_rdp(self) -> None:
        props = {
            "gatewayhostname": ("s", "gateway.wvd.azure.us:443"),
            "full address": ("s", "gateway.wvd.azure.us"),
            "hubdiscoverygeourl": ("s", "https://hub.wvd.azure.us/api/arm/hubdiscovery?resourceId=123"),
        }
        self.assertEqual(
            avd_connect.extract_avd_hosts_from_rdp(props, USGOV),
            ["gateway.wvd.azure.us", "hub.wvd.azure.us"],
        )

    def test_size_and_scale_flags(self) -> None:
        info = avd_connect.FreeRDPInfo(
            binary="/usr/bin/xfreerdp3",
            version_str="3.33.1",
            version_tuple=(3, 33, 1),
            with_aad=True,
            with_pcsc=True,
            with_xdg_aad_helper=False,
            with_webview=False,
            azure_options=frozenset({"ad", "auth-helper", "avd-access", "avd-scope", "tenantid"}),
            xdg_helper_path=None,
        )
        props = {
            "gatewayhostname": ("s", "gateway.wvd.azure.us:443"),
            "aadtenantid": ("s", DUMMY_TENANT_ID),
            "enablerdsaadauth": ("i", "1"),
            "smart sizing": ("i", "1"),
        }
        cmd_default = avd_connect.build_freerdp_command(
            info=info, profile_path=Path("/tmp/connect.rdpw"), rdp_props=props, cloud=USGOV
        )
        self.assertFalse(any(a.startswith("/size:") for a in cmd_default))
        self.assertFalse(any(a.startswith("/scale:") for a in cmd_default))

        cmd_sized = avd_connect.build_freerdp_command(
            info=info,
            profile_path=Path("/tmp/connect.rdpw"),
            rdp_props=props,
            cloud=USGOV,
            size="1920x1080",
            scale=140,
        )
        self.assertIn("/size:1920x1080", cmd_sized)
        self.assertIn("/scale:140", cmd_sized)

        with self.assertRaises(ValueError):
            avd_connect.build_freerdp_command(
                info=info,
                profile_path=Path("/tmp/connect.rdpw"),
                rdp_props=props,
                cloud=USGOV,
                size="1920x1080 /cert:ignore",
            )


class TestAadAuthHelper(unittest.TestCase):
    def test_parse_winpr_fd_variants(self) -> None:
        self.assertEqual(aad_auth_helper.parse_winpr_fd("5"), 5)
        self.assertEqual(aad_auth_helper.parse_winpr_fd("P5"), 5)
        self.assertEqual(aad_auth_helper.parse_winpr_fd("P19"), 25)
        self.assertEqual(aad_auth_helper.parse_winpr_fd("P18"), 24)
        self.assertEqual(aad_auth_helper.parse_winpr_fd("P:12"), 12)
        self.assertEqual(aad_auth_helper.parse_winpr_fd("0x10"), 16)
        self.assertEqual(
            aad_auth_helper.parse_cli_fds(["--cmdInFd=P19", "--cmdOutFd=P18"]),
            (25, 24),
        )

    def test_auth_url_allowlist_and_rpc_hello(self) -> None:
        self.assertTrue(
            aad_auth_helper.is_allowed_auth_url(
                f"https://login.microsoftonline.us/{DUMMY_TENANT_ID}/oauth2/v2.0/authorize?client_id=123",
                cloud="usgov",
            )
        )
        self.assertTrue(
            aad_auth_helper.is_allowed_auth_url(
                f"https://login.microsoftonline.com/{DUMMY_TENANT_ID}/oauth2/v2.0/authorize?client_id=123",
                cloud="commercial",
            )
        )
        self.assertFalse(
            aad_auth_helper.is_allowed_auth_url(
                "https://login.microsoftonline.com/organizations/oauth2/v2.0/authorize",
                cloud="usgov",
            )
        )
        self.assertFalse(
            aad_auth_helper.is_allowed_auth_url("https://evil.example/oauth2/v2.0/authorize")
        )
        self.assertFalse(
            aad_auth_helper.is_allowed_auth_url(
                "https://login.microsoftonline.us:8443/organizations/oauth2/v2.0/authorize",
                cloud="usgov",
            )
        )
        resp, should_exit = aad_auth_helper.handle_rpc_request(
            {"jsonrpc": "2.0", "id": 1, "method": "hello", "params": {"protocol_version": 1}},
            session=None,
        )
        self.assertFalse(should_exit)
        assert resp is not None
        self.assertEqual(resp["result"]["protocol_version"], 1)

        blocked, _ = aad_auth_helper.handle_rpc_request(
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "navigate",
                "params": {"url": "https://attacker.invalid/login", "redirect_uri": "https://x"},
            },
            session=None,
        )
        assert blocked is not None
        self.assertIn("error", blocked)

    def test_cdp_redirect_matching(self) -> None:
        redir = "https://login.microsoftonline.com/common/oauth2/nativeclient"
        event = {
            "method": "Network.requestWillBeSent",
            "params": {
                "request": {"url": "https://login.microsoftonline.us/kmsi"},
                "redirectResponse": {
                    "headers": {
                        "Location": "https://login.microsoftonline.com/common/oauth2/nativeclient?code=SECRET_CODE&state=abc"
                    }
                },
            },
        }
        urls = aad_auth_helper.extract_url_from_cdp_event(event)
        self.assertTrue(any(aad_auth_helper.matches_redirect(u, redir) for u in urls))
        self.assertTrue(
            aad_auth_helper.matches_redirect(
                "https://login.microsoftonline.com/common/oauth2/nativeclient?code=XYZ",
                "https%3A%2F%2Flogin.microsoftonline.com%2Fcommon%2Foauth2%2Fnativeclient",
            )
        )
        self.assertTrue(
            aad_auth_helper.matches_redirect(
                f"ms-appx-web://Microsoft.AAD.BrokerPlugin/{avd_connect.AVD_CLIENT_ID}?code=XYZ",
                f"ms-appx-web://Microsoft.AAD.BrokerPlugin/{avd_connect.AVD_CLIENT_ID}",
            )
        )
        # Prefix spoofing and untrusted-host nativeclient fallback must be rejected
        self.assertFalse(
            aad_auth_helper.matches_redirect(
                "https://login.microsoftonline.com/common/oauth2/nativeclient.evil?code=XYZ",
                redir,
            )
        )
        self.assertFalse(
            aad_auth_helper.matches_redirect(
                "https://attacker.example/common/oauth2/nativeclient?code=XYZ",
                redir,
            )
        )
        self.assertFalse(
            aad_auth_helper.matches_redirect(
                "ms-appx-web://attacker.plugin/id?code=XYZ",
                f"ms-appx-web://Microsoft.AAD.BrokerPlugin/{avd_connect.AVD_CLIENT_ID}",
            )
        )

    def test_risky_rdp_redirection_detection(self) -> None:
        safe_props = {
            "drivestoredirect": ("s", ""),
            "devicestoredirect": ("s", ""),
            "usbdevicestoredirect": ("s", ""),
            "redirectprinters": ("i", "0"),
            "redirectcomports": ("i", "0"),
        }
        self.assertEqual(avd_connect.find_risky_rdp_redirections(safe_props), [])

        risky_props = {
            "drivestoredirect": ("s", "*"),
            "redirectprinters": ("i", "1"),
        }
        found = avd_connect.find_risky_rdp_redirections(risky_props)
        self.assertEqual(found, ["drivestoredirect='*'", "redirectprinters=1"])

    def test_fetch_paused_redirect_interception(self) -> None:
        redir = f"ms-appx-web://Microsoft.AAD.BrokerPlugin/{avd_connect.AVD_CLIENT_ID}"
        paused_302 = {
            "requestId": "req-1",
            "request": {"url": f"https://login.microsoftonline.us/{DUMMY_TENANT_ID}/kmsi"},
            "responseStatusCode": 302,
            "responseHeaders": [
                {"name": "Cache-Control", "value": "no-store"},
                {
                    "name": "Location",
                    "value": f"{redir}?code=AUTH_CODE&state=s1",
                },
            ],
        }
        self.assertEqual(
            aad_auth_helper.extract_fetch_paused_redirect(paused_302, redir),
            f"{redir}?code=AUTH_CODE&state=s1",
        )
        paused_other = {
            "requestId": "req-2",
            "request": {
                "url": f"https://login.microsoftonline.us/{DUMMY_TENANT_ID}/oauth2/v2.0/authorize"
            },
            "responseStatusCode": 302,
            "responseHeaders": [
                {"name": "Location", "value": "https://certauth.login.microsoftonline.us/auth"}
            ],
        }
        self.assertIsNone(
            aad_auth_helper.extract_fetch_paused_redirect(paused_other, redir)
        )

    def test_cdp_pipe_transport_nul_framing_and_fd34_remapping(self) -> None:
        r_to_child, w_to_child = os.pipe()
        r_from_child, w_from_child = os.pipe()
        child_code = (
            "import json, os\n"
            "data = b''\n"
            "while b'\\x00' not in data:\n"
            "    chunk = os.read(3, 4096)\n"
            "    if not chunk: break\n"
            "    data += chunk\n"
            "msg = json.loads(data.split(b'\\x00', 1)[0].decode('utf-8'))\n"
            "reply = json.dumps({'id': msg['id'], 'result': {'echo': msg['method']}}).encode() + b'\\x00'\n"
            "os.write(4, reply)\n"
        )
        proc = subprocess.Popen(
            [sys.executable, "-c", child_code],
            close_fds=True,
            pass_fds=(3, 4),
            preexec_fn=aad_auth_helper.make_fd34_preexec(r_to_child, w_from_child),
        )
        os.close(r_to_child)
        os.close(w_from_child)
        pipe = aad_auth_helper.CdpPipeTransport(write_fd=w_to_child, read_fd=r_from_child)
        try:
            pipe.send({"id": 7, "method": "Target.getTargets"})
            msgs = pipe.poll_messages(timeout=2.0)
            self.assertEqual(msgs, [{"id": 7, "result": {"echo": "Target.getTargets"}}])
            self.assertEqual(proc.wait(timeout=5), 0)
        finally:
            pipe.close()


if __name__ == "__main__":
    unittest.main()
