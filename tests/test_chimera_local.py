import contextlib
import importlib.util
import io
import json
import os
import socket
import tempfile
import threading
import unittest

PATH = os.path.join(os.path.dirname(__file__), "..", "portable",
                    "chimera-local.py")
spec = importlib.util.spec_from_file_location("chimera_local", PATH)
cl = importlib.util.module_from_spec(spec)
spec.loader.exec_module(cl)


class FakeSock:
    def close(self):
        pass


def fake_connect(open_set):
    def connect(addr, timeout=None):
        if addr in open_set:
            return FakeSock()
        raise OSError("refused")
    return connect


class ScopeTests(unittest.TestCase):
    def test_public_scope_refused(self):
        with self.assertRaises(ValueError):
            cl.validate_scope("8.8.8.0/24")

    def test_oversized_scope_refused(self):
        with self.assertRaises(ValueError):
            cl.validate_scope("192.168.0.0/16")

    def test_private_scope_ok(self):
        self.assertEqual(str(cl.validate_scope("192.168.1.0/24")),
                         "192.168.1.0/24")

    def test_discovery_requires_authorization(self):
        with self.assertRaises(ValueError):
            cl.build_report(scope="192.168.1.0/30", authorized=False,
                            local={})

    def test_port_allowlist_and_cap(self):
        with self.assertRaises(ValueError):
            cl.validate_ports([23])
        with self.assertRaises(ValueError):
            cl.validate_ports(list(cl.ALLOWED_PORTS))


class DiscoveryTests(unittest.TestCase):
    def test_bounded_discovery_mocked(self):
        net = cl.validate_scope("192.168.1.0/30")
        report = cl.build_report(
            scope="192.168.1.0/30", authorized=True, ports=(80, 443),
            connect=fake_connect({("192.168.1.1", 80)}),
            local={"hostname": "me", "gateway_hint": "192.168.1.1"})
        d = report["discovery"]
        self.assertEqual(d["observed_hosts"][0]["address"], "192.168.1.1")
        self.assertEqual(d["observed_hosts"][0]["open_tcp_ports"], [80])
        self.assertIn("not proof of absence", d["interpretation"])
        self.assertIsNone(report["verdict"])
        self.assertFalse(report["bounds"]["backdoor"])
        self.assertFalse(report["bounds"]["persistence"])
        json.dumps(report)

    def test_local_only_no_discovery(self):
        report = cl.build_report(local={"hostname": "me"})
        self.assertEqual(report["mode"], "local_only")
        self.assertIsNone(report["discovery"])


class SourceBoundsTests(unittest.TestCase):
    def test_no_dangerous_primitives(self):
        import ast
        with open(PATH, encoding="utf-8") as fh:
            tree = ast.parse(fh.read())
        imported = set()
        called = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imported.update(a.name.split(".")[0] for a in node.names)
            elif isinstance(node, ast.ImportFrom) and node.module:
                imported.add(node.module.split(".")[0])
            elif isinstance(node, ast.Call):
                func = node.func
                if isinstance(func, ast.Name):
                    called.add(func.id)
                elif isinstance(func, ast.Attribute):
                    called.add(func.attr)
        for banned in ("subprocess", "urllib", "requests", "winreg",
                       "getpass", "pty", "ctypes"):
            self.assertNotIn(banned, imported, banned)
        for banned in ("eval", "exec", "system", "popen", "daemonize"):
            self.assertNotIn(banned, called, banned)

    def test_clear_name_and_uninstall(self):
        self.assertEqual(cl.NAME, "chimera-local")
        self.assertIn("Delete this file", cl.UNINSTALL_INFO)


class ReportTests(unittest.TestCase):
    def test_refuses_overwrite(self):
        with tempfile.TemporaryDirectory() as td:
            path = os.path.join(td, "r.json")
            cl.write_report({"a": 1}, path)
            with self.assertRaises(ValueError):
                cl.write_report({"a": 2}, path)
            cl.write_report({"a": 2}, path, force=True)
            with open(path) as fh:
                self.assertEqual(json.load(fh), {"a": 2})


class CanaryTests(unittest.TestCase):
    def test_routable_requires_flag(self):
        with self.assertRaises(ValueError):
            cl.CanaryTarpit(host="0.0.0.0")

    def test_loopback_banner_and_log(self):
        tarpit = cl.CanaryTarpit(port=0, hold_seconds=0.2).start()
        port = tarpit.address[1]
        received = []

        def client():
            with socket.create_connection(("127.0.0.1", port),
                                          timeout=5) as s:
                s.sendall(b"hello probe")
                received.append(s.recv(4096))

        t = threading.Thread(target=client)
        t.start()
        log = tarpit.serve(1.0)
        t.join(timeout=5)
        self.assertIn(b"Canary tarpit", received[0])
        self.assertEqual(len(log), 1)
        self.assertEqual(log[0]["received_bytes"], 11)
        self.assertEqual(log[0]["attribution"], "lead_not_conclusion")


class WarningConsentTests(unittest.TestCase):
    def test_warning_is_explicit(self):
        w = cl.BACKDOOR_SHAPED_WARNING
        for phrase in ("BACKDOOR-SHAPED CAPABILITY", "OPTIONAL",
                       "Controlled by you, the operator",
                       "not the author",
                       "author has no access",
                       "Ethics: only probe networks you own"):
            self.assertIn(phrase, w)

    def test_report_carries_disclosure(self):
        report = cl.build_report(local={"hostname": "me"})
        self.assertEqual(report["ethics_disclosure"],
                         cl.BACKDOOR_SHAPED_WARNING)
        self.assertTrue(report["bounds"]["backdoor_shaped_capability"])
        self.assertTrue(report["bounds"]["optional_lan_and_canary_modes"])
        self.assertTrue(report["bounds"]["operator_controlled"])
        self.assertFalse(report["bounds"]["author_access"])
        self.assertFalse(report["bounds"]["backdoor"])

    def test_require_consent_decline_and_eof_refuse(self):
        err = io.StringIO()
        self.assertFalse(cl.require_consent(
            "LAN discovery", input_fn=lambda prompt: "no", stream=err))
        self.assertIn("BACKDOOR-SHAPED", err.getvalue())
        def eof(prompt):
            raise EOFError
        self.assertFalse(cl.require_consent(
            "canary", input_fn=eof, stream=io.StringIO()))
        self.assertTrue(cl.require_consent(
            "canary", input_fn=lambda prompt: " yes ",
            stream=io.StringIO()))

    def test_acknowledgement_flag_still_warns(self):
        err = io.StringIO()
        self.assertTrue(cl.require_consent(
            "LAN discovery", acknowledged=True, stream=err))
        self.assertIn("BACKDOOR-SHAPED", err.getvalue())

    def test_scope_decline_runs_no_discovery(self):
        called = []
        orig = cl.build_report
        cl.build_report = lambda **kw: called.append(kw) or {}
        try:
            out, err = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(out), \
                    contextlib.redirect_stderr(err):
                rc = cl.main(
                    ["--scope", "127.0.0.1/32",
                     "--i-am-authorized-for-this-scope"],
                    input_fn=lambda prompt: "no")
        finally:
            cl.build_report = orig
        self.assertEqual(rc, 2)
        self.assertEqual(called, [])
        self.assertEqual(out.getvalue(), "")
        self.assertIn("BACKDOOR-SHAPED", err.getvalue())

    def test_canary_decline_opens_no_listener(self):
        orig = cl.CanaryTarpit
        def boom(*a, **kw):
            raise AssertionError("listener constructed without consent")
        cl.CanaryTarpit = boom
        try:
            with contextlib.redirect_stderr(io.StringIO()):
                rc = cl.main(["--canary", "1"],
                             input_fn=lambda prompt: "")
        finally:
            cl.CanaryTarpit = orig
        self.assertEqual(rc, 2)

    def test_docs_carry_warning(self):
        docs = os.path.join(os.path.dirname(__file__), "..", "docs",
                            "chimera-local.md")
        with open(docs, encoding="utf-8") as fh:
            text = fh.read()
        for phrase in ("BACKDOOR-SHAPED CAPABILITY", "OPTIONAL",
                       "not the", "author has no access",
                       "consent"):
            self.assertIn(phrase, text)


if __name__ == "__main__":
    unittest.main()
