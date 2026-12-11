"""Optional canary tarpit listener (default port 6668), own machine only.

Dual-gray, bounded: my repo, my machine, their intrusion. A visitor who
connects to a port the owner deliberately opened is held briefly with a
harmless decoy and logged locally. That is the whole mechanism.

Bounds (enforced, not aspirational):
- Opt-in only: nothing listens unless the owner runs the CLI command.
- Default bind is loopback (127.0.0.1). A routable bind requires the
  explicit allow_routable flag AND sends a disclosure banner first.
- Bounded connections (semaphore), bounded hold, bounded read,
  bounded log. The tarpit cannot exhaust the owner's resources, and
  the visitor can disconnect at any time -- exit is theirs.
- Request-side signals only: peer address as presented, first bytes
  the peer chose to send (hashed, capped), timing. No reverse DNS,
  no probing the peer, no outbound connections, no hack-back.
- Decoy is harmless and marked non-evidence. Attribution is a lead,
  not a conclusion: shared IP/VPN/CGNAT mean an address is not a person.
"""
import hashlib, ipaddress, json, socket, threading, time

DEFAULT_PORT = 6668
DEFAULT_HOST = "127.0.0.1"
MAX_CONNECTIONS_CAP = 32
MAX_HOLD_SECONDS_CAP = 10.0
MAX_READ_BYTES = 4096
MAX_LOG = 200
DISCLOSURE_BANNER = (
    b"Canary tarpit. This port is a decoy on the owner's machine.\r\n"
    b"Connections are logged locally (request-side signals only).\r\n"
    b"No service is available here. You may disconnect at any time.\r\n")
DECOY_LINE = b"processing...\r\n"

def _is_loopback(host):
    if host in ("localhost",):
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False

class TarpitListener:
    def __init__(self, host=DEFAULT_HOST, port=DEFAULT_PORT,
                 allow_routable=False, max_connections=8,
                 hold_seconds=3.0, drip_interval=1.0,
                 log_path=None, max_total=None):
        self.host = str(host)
        self.port = int(port)
        if not (0 <= self.port <= 65535):
            raise ValueError("port out of range")
        self.loopback = _is_loopback(self.host)
        if not self.loopback and not allow_routable:
            raise ValueError(
                "routable bind requires explicit allow_routable flag; "
                "default is loopback only")
        self.allow_routable = bool(allow_routable)
        self.max_connections = max(1, min(int(max_connections),
                                          MAX_CONNECTIONS_CAP))
        self.hold_seconds = max(0.0, min(float(hold_seconds),
                                         MAX_HOLD_SECONDS_CAP))
        self.drip_interval = max(0.01, min(float(drip_interval), 5.0))
        self.log_path = log_path
        self.max_total = max_total
        self.log = []
        self._sem = threading.BoundedSemaphore(self.max_connections)
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._sock = None
        self._threads = []
        self.served = 0
        self.rejected_over_cap = 0

    @property
    def address(self):
        return self._sock.getsockname() if self._sock else (self.host, self.port)

    def start(self):
        family = socket.AF_INET6 if ":" in self.host else socket.AF_INET
        self._sock = socket.socket(family, socket.SOCK_STREAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind((self.host, self.port))
        self._sock.listen(self.max_connections)
        self._sock.settimeout(0.2)
        return self

    def serve(self, duration=None):
        """Accept loop. Stops on stop(), duration, or max_total served."""
        if self._sock is None:
            self.start()
        deadline = time.monotonic() + duration if duration else None
        try:
            while not self._stop.is_set():
                if deadline and time.monotonic() >= deadline:
                    break
                with self._lock:
                    if self.max_total is not None and \
                            self.served >= self.max_total:
                        break
                try:
                    conn, peer = self._sock.accept()
                except socket.timeout:
                    continue
                except OSError:
                    break
                if not self._sem.acquire(blocking=False):
                    with self._lock:
                        self.rejected_over_cap += 1
                    try:
                        conn.sendall(DISCLOSURE_BANNER)
                    except OSError:
                        pass
                    conn.close()
                    continue
                with self._lock:
                    self.served += 1
                t = threading.Thread(target=self._handle, args=(conn, peer),
                                     daemon=True)
                t.start()
                self._threads.append(t)
        finally:
            # Close the listener; let in-flight bounded holds finish
            # naturally rather than cutting them (or the log) short.
            self._close_sock()
            for t in self._threads:
                t.join(timeout=self.hold_seconds + 2)
            self._threads = []
            self._stop.set()
        return self.export()

    def _close_sock(self):
        if self._sock is not None:
            try:
                self._sock.close()
            except OSError:
                pass
            self._sock = None

    def stop(self):
        self._stop.set()
        self._close_sock()
        for t in self._threads:
            t.join(timeout=self.hold_seconds + 2)
        self._threads = []

    def _handle(self, conn, peer):
        started = time.monotonic()
        received = b""
        try:
            conn.settimeout(min(2.0, max(0.1, self.hold_seconds or 0.1)))
            # Disclosure first, always -- routable or not. Hide the
            # bait, disclose the logging.
            conn.sendall(DISCLOSURE_BANNER)
            try:
                received = conn.recv(MAX_READ_BYTES) or b""
            except (socket.timeout, OSError):
                received = b""
            # Bounded hold with slow drip; peer disconnect ends it.
            end = started + self.hold_seconds
            while time.monotonic() < end and not self._stop.is_set():
                time.sleep(min(self.drip_interval,
                               max(0.0, end - time.monotonic())))
                try:
                    conn.sendall(DECOY_LINE)
                except OSError:
                    break
        except OSError:
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass
            self._sem.release()
            self._record(peer, received, time.monotonic() - started)

    def _record(self, peer, received, held):
        entry = {
            "at": time.time(),
            "peer": "%s:%s" % (peer[0], peer[1]) if len(peer) >= 2 else str(peer),
            "received_bytes": len(received),
            "received_sha256": hashlib.sha256(received).hexdigest(),
            # First line only, capped, as the peer chose to present it.
            "first_line": received.split(b"\n", 1)[0][:120].decode(
                "utf-8", "replace").strip(),
            "held_seconds": round(held, 3),
            "disclosure_banner_sent": True,
            "probed_peer": False, "outbound_connection": False,
            "attribution": "lead_not_conclusion_shared_ip_vpn_cgnat",
            "verdict": None}
        with self._lock:
            self.log.append(entry)
            if len(self.log) > MAX_LOG:
                del self.log[:len(self.log) - MAX_LOG]
            if self.log_path:
                with open(self.log_path, "a", encoding="utf-8") as fh:
                    fh.write(json.dumps(entry) + "\n")

    def export(self):
        return {"listener": "canary_tarpit", "host": self.host,
                "port": self.port, "loopback": self.loopback,
                "routable": not self.loopback,
                "allow_routable": self.allow_routable,
                "max_connections": self.max_connections,
                "hold_seconds": self.hold_seconds,
                "served": self.served,
                "rejected_over_cap": self.rejected_over_cap,
                "log": list(self.log), "external_callback": False,
                "probes_peer": False, "hack_back": False,
                "decoy_is_evidence": False, "verdict": None}

LISTENER_POLICY = {
    "default_port": DEFAULT_PORT, "default_host": DEFAULT_HOST,
    "opt_in_cli_only": True,
    "routable_requires": "explicit_flag_plus_disclosure_banner",
    "max_connections_cap": MAX_CONNECTIONS_CAP,
    "max_hold_seconds_cap": MAX_HOLD_SECONDS_CAP,
    "max_read_bytes": MAX_READ_BYTES, "max_log": MAX_LOG,
    "request_side_signals_only": True, "probes_peer": False,
    "outbound_connections": False, "hack_back": False,
    "visitor_exit": "disconnect_any_time",
    "attribution": "lead_not_conclusion",
    "bounds": "my_repo_my_machine_their_intrusion_disclosed_bounded"}
