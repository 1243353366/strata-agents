import pathlib, socket, sys, threading, time, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from strata.tarpit_listener import (TarpitListener, DEFAULT_PORT,
                                    DEFAULT_HOST, DISCLOSURE_BANNER,
                                    MAX_HOLD_SECONDS_CAP)

class TarpitListenerTests(unittest.TestCase):
    def test_defaults_loopback_6668(self):
        l = TarpitListener()
        self.assertEqual((l.host, l.port), (DEFAULT_HOST, 6668))
        self.assertTrue(l.loopback)

    def test_routable_requires_flag(self):
        with self.assertRaises(ValueError):
            TarpitListener(host="0.0.0.0")
        l = TarpitListener(host="0.0.0.0", allow_routable=True)
        self.assertFalse(l.loopback)

    def test_bounds_capped(self):
        l = TarpitListener(max_connections=9999, hold_seconds=9999)
        self.assertLessEqual(l.max_connections, 32)
        self.assertLessEqual(l.hold_seconds, MAX_HOLD_SECONDS_CAP)

    def test_loopback_banner_decoy_log(self):
        l = TarpitListener(port=0, hold_seconds=0.3, drip_interval=0.05,
                           max_total=1).start()
        port = l.address[1]
        t = threading.Thread(target=l.serve, daemon=True); t.start()
        with socket.create_connection(("127.0.0.1", port), timeout=5) as s:
            s.sendall(b"GET /admin HTTP/1.0\r\n\r\n")
            data = b""
            s.settimeout(5)
            try:
                while True:
                    chunk = s.recv(4096)
                    if not chunk:
                        break
                    data += chunk
            except socket.timeout:
                self.fail("listener did not close after bounded hold")
        t.join(timeout=5)
        self.assertIn(b"Canary tarpit", data)
        self.assertIn(b"logged locally", data)
        self.assertIn(b"processing", data)
        exp = l.export()
        self.assertEqual(exp["served"], 1)
        self.assertEqual(len(exp["log"]), 1)
        entry = exp["log"][0]
        self.assertTrue(entry["first_line"].startswith("GET /admin"))
        self.assertFalse(entry["probed_peer"])
        self.assertFalse(exp["hack_back"])
        self.assertIsNone(exp["verdict"])

    def test_visitor_exit_immediate(self):
        l = TarpitListener(port=0, hold_seconds=5, drip_interval=0.05,
                           max_total=1).start()
        port = l.address[1]
        t = threading.Thread(target=l.serve, daemon=True); t.start()
        s = socket.create_connection(("127.0.0.1", port), timeout=5)
        s.recv(4096); s.close()  # exit is theirs
        started = time.monotonic()
        t.join(timeout=8)
        self.assertFalse(t.is_alive())
        self.assertLess(time.monotonic() - started, 8)

    def test_no_outbound_or_probing_code(self):
        src = (ROOT / "src/strata/tarpit_listener.py").read_text()
        for banned in ("create_connection", "gethostbyaddr", "connect("):
            self.assertNotIn(banned, src)

if __name__ == "__main__":
    unittest.main()
