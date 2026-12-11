#!/usr/bin/env python3
"""chimera-local -- portable, explicit-run local network inventory.

WARNING -- BACKDOOR-SHAPED CAPABILITY, OPTIONAL: see
BACKDOOR_SHAPED_WARNING below. LAN discovery probes other hosts and
the canary opens a listening port; that is the same basic shape as
malicious backdoor/scanner tooling. The difference is operator
control, consent, disclosure, and bounds -- not magic. It is
controlled solely by the person running it; the author has no
access to your machine, network, or reports through this file.

Repurposed idea, inverted: typosquatting/backdoor droppers rely on
deception, persistence, and remote access. This file is the opposite:

- Clearly named ``chimera-local``. It does not imitate any package,
  product, or system tool, and it is not installed by anything.
- Single file, Python standard library only, no dependencies, no
  scaffolding, no downloads, no subprocesses, no code execution.
- Nothing runs unless a person explicitly runs this file in the
  foreground on their own machine. No daemon, service, scheduled task,
  startup entry, or other persistence is created. Closing it ends it.
- No remote access, no command channel, no credential collection, no
  authentication attempts, no exploitation, no payloads sent to hosts.
- Default mode touches no network at all: it reports only local facts
  (platform, Python version, interface names, local addresses).
- LAN discovery happens ONLY when the operator supplies an explicit
  private CIDR scope AND the authorization flag, and is bounded:
  private/loopback/link-local scope only, at most 256 addresses, at
  most 8 TCP ports per host from a small allowlist, short timeouts,
  capped concurrency, an overall deadline, TCP connect only (no data
  sent, no banner grabbing), reverse DNS off unless requested.
- Optional canary tarpit on port 6668: foreground, loopback by
  default, disclosure banner first, bounded hold/connections, visitor
  disconnect ends the hold. Routable bind needs an extra explicit flag.
- Output is a local JSON report (stdout, or a file path the operator
  names; existing files are not overwritten without --force).
  Nothing is uploaded anywhere.

Delete/uninstall: delete this file and any report JSON you created.
There is nothing else to remove -- no installed package, no config,
no persistence. ``--uninstall-info`` prints these instructions.

Usage:
  python3 chimera-local.py                      # local facts only
  python3 chimera-local.py --scope 192.168.1.0/24 \\
      --i-am-authorized-for-this-scope          # bounded LAN inventory (warning + consent prompt first)
  python3 chimera-local.py --canary 60          # 60s tarpit, loopback (warning + consent first)
  python3 chimera-local.py --out report.json    # write local report
"""
import argparse
import concurrent.futures
import datetime
import hashlib
import ipaddress
import json
import os
import platform
import socket
import sys
import threading
import time

VERSION = "1.0.0"
NAME = "chimera-local"
MAX_HOSTS = 256
MAX_PORTS = 8
ALLOWED_PORTS = (22, 53, 80, 443, 445, 631, 3389, 8080, 8443, 9100)
DEFAULT_PORTS = (22, 53, 80, 443, 445, 3389)
MAX_CONCURRENCY = 16
DEFAULT_TIMEOUT = 0.35
MAX_TIMEOUT = 2.0
MAX_DEADLINE_SECONDS = 120.0
CANARY_PORT = 6668
CANARY_MAX_SECONDS = 3600.0
CANARY_MAX_HOLD = 10.0
CANARY_MAX_CONNECTIONS = 8
CANARY_BANNER = (
    b"Canary tarpit. This port is a decoy on the owner's machine.\r\n"
    b"Connections are logged locally (request-side signals only).\r\n"
    b"No service is available here. You may disconnect at any time.\r\n")
BACKDOOR_SHAPED_WARNING = """\
WARNING: BACKDOOR-SHAPED CAPABILITY -- OPTIONAL, OPERATOR-CONTROLLED
LAN discovery probes other hosts and the canary opens a listening
port. That is still a backdoor-shaped capability: the same basic
shape malicious backdoor/scanner tooling uses. Do not let the
friendly framing hide that.

What makes this version different is control, consent, disclosure,
and bounds -- not magic:
  * Optional: default mode is local facts only. LAN/canary modes run
    only if you explicitly choose them and consent at the prompt.
  * Controlled by you, the operator running it -- not the author.
    The author has no access to your machine, network, or reports
    through this file: no remote-access or command channel, no
    callback, no upload, no persistence.
  * Ethics: only probe networks you own or are authorized to
    inventory, and only open the canary on machines you control.
    Probing can alarm people and systems even when it is benign.
  * A modified copy could behave differently; verify the file hash
    against the repo before trusting a copy from elsewhere.
Ctrl-C stops it. Deleting this file removes it."""
UNINSTALL_INFO = """\
chimera-local uninstall:
  1. Stop it if it is running (Ctrl-C). It never runs in background.
  2. Delete this file (chimera-local.py).
  3. Delete any report JSON files you asked it to write.
Nothing was installed: no package, service, scheduled task, startup
entry, config, or account. Deleting the file is complete removal."""


def _now():
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


def local_facts():
    """Local-only facts. No network traffic is generated."""
    interfaces = []
    try:
        interfaces = [name for _idx, name in socket.if_nameindex()]
    except (AttributeError, OSError):
        interfaces = []
    addresses = set()
    try:
        for info in socket.getaddrinfo(socket.gethostname(), None):
            addresses.add(info[4][0])
    except OSError:
        pass
    return {
        "hostname": socket.gethostname(),
        "platform": platform.platform(),
        "python": platform.python_version(),
        "interfaces": sorted(interfaces)[:64],
        "local_addresses": sorted(addresses)[:64],
        "gateway_hint": _gateway_hint(),
    }


def _gateway_hint():
    """Default gateway from the local routing table, if readable.

    Linux /proc only; absence is reported as None, never guessed.
    Reading a local file generates no network traffic.
    """
    try:
        with open("/proc/net/route", "r", encoding="ascii",
                  errors="replace") as fh:
            lines = fh.read(65536).splitlines()
    except OSError:
        return None
    for line in lines[1:]:
        parts = line.split()
        if len(parts) >= 3 and parts[1] == "00000000":
            try:
                raw = bytes.fromhex(parts[2])
                return str(ipaddress.IPv4Address(raw[::-1]))
            except (ValueError, ipaddress.AddressValueError):
                return None
    return None


def validate_scope(scope_text):
    """Return an ip_network, or raise ValueError with the reason.

    Only private, loopback, or link-local scopes of at most
    MAX_HOSTS addresses are accepted. Public ranges are refused:
    this tool is for the operator's own machine/LAN, full stop.
    """
    try:
        network = ipaddress.ip_network(str(scope_text), strict=False)
    except ValueError:
        raise ValueError("scope is not a valid CIDR: %r" % (scope_text,))
    if not (network.is_private or network.is_loopback
            or network.is_link_local):
        raise ValueError(
            "scope %s is not private/loopback/link-local; refused. "
            "chimera-local only inventories your own LAN." % network)
    if network.num_addresses > MAX_HOSTS:
        raise ValueError(
            "scope %s has %d addresses; cap is %d (use a /24 or "
            "smaller)." % (network, network.num_addresses, MAX_HOSTS))
    return network


def validate_ports(ports):
    ports = tuple(dict.fromkeys(int(p) for p in ports))
    if not ports:
        raise ValueError("at least one port is required")
    if len(ports) > MAX_PORTS:
        raise ValueError("at most %d ports per host" % MAX_PORTS)
    bad = [p for p in ports if p not in ALLOWED_PORTS]
    if bad:
        raise ValueError(
            "ports %s not in allowlist %s" % (bad, list(ALLOWED_PORTS)))
    return ports


def _probe(host, port, timeout, connect=None):
    """One TCP connect. Sends no data, reads no banner."""
    connect = connect or socket.create_connection
    try:
        sock = connect((str(host), int(port)), timeout=timeout)
    except OSError:
        return False
    try:
        sock.close()
    except OSError:
        pass
    return True


def discover(network, ports=DEFAULT_PORTS, timeout=DEFAULT_TIMEOUT,
             concurrency=8, deadline_seconds=60.0, reverse_dns=False,
             connect=None, clock=None):
    """Bounded inventory of an explicitly authorized private scope.

    A host is 'observed' only if a TCP connect succeeds. Absence of a
    response is recorded as not-observed, never as 'host absent':
    firewalls and silent devices are ordinary explanations.
    """
    ports = validate_ports(ports)
    timeout = max(0.05, min(float(timeout), MAX_TIMEOUT))
    concurrency = max(1, min(int(concurrency), MAX_CONCURRENCY))
    deadline_seconds = max(1.0, min(float(deadline_seconds),
                                    MAX_DEADLINE_SECONDS))
    clock = clock or time.monotonic
    started = clock()
    hosts = list(network.hosts()) or [network.network_address]
    hosts = hosts[:MAX_HOSTS]
    observed = {}
    attempts = 0
    truncated = False

    def task(host, port):
        return host, port, _probe(host, port, timeout, connect=connect)

    jobs = [(h, p) for h in hosts for p in ports]
    with concurrent.futures.ThreadPoolExecutor(
            max_workers=concurrency) as pool:
        futures = {}
        for host, port in jobs:
            if clock() - started > deadline_seconds:
                truncated = True
                break
            futures[pool.submit(task, host, port)] = (host, port)
            attempts += 1
        for future in concurrent.futures.as_completed(futures):
            try:
                host, port, open_ = future.result()
            except Exception:
                continue
            if open_:
                observed.setdefault(str(host), []).append(port)

    nodes = []
    for host in sorted(observed, key=lambda h: ipaddress.ip_address(h)):
        node = {"address": host,
                "open_tcp_ports": sorted(observed[host]),
                "label": "observed"}
        if reverse_dns:
            try:
                node["reverse_dns"] = socket.gethostbyaddr(host)[0][:255]
            except OSError:
                node["reverse_dns"] = None
        nodes.append(node)
    return {
        "scope": str(network),
        "ports_checked": list(ports),
        "hosts_in_scope": len(hosts),
        "connect_attempts": attempts,
        "observed_hosts": nodes,
        "not_observed_count": len(hosts) - len(nodes),
        "truncated_by_deadline": truncated,
        "interpretation": (
            "Observed = a TCP connect succeeded. Not-observed is not "
            "proof of absence (firewall, silent device, no listener "
            "on checked ports). Open port is not proof of service "
            "identity, vulnerability, or ownership."),
    }


def topology(local, discovery):
    """Nodes/edges view. Edges mean 'same declared scope', nothing more."""
    nodes = [{"id": "local", "kind": "this_machine",
              "label": local.get("hostname") or "local"}]
    edges = []
    gateway = local.get("gateway_hint")
    if gateway:
        nodes.append({"id": "gateway", "kind": "gateway_hint",
                      "address": gateway})
        edges.append({"from": "local", "to": "gateway",
                      "relation": "default_route_hint"})
    if discovery:
        for node in discovery["observed_hosts"]:
            nid = "host:%s" % node["address"]
            nodes.append({"id": nid, "kind": "observed_host",
                          "address": node["address"],
                          "open_tcp_ports": node["open_tcp_ports"]})
            edges.append({"from": "local", "to": nid,
                          "relation": "same_authorized_scope"})
    return {"nodes": nodes, "edges": edges,
            "note": "Edges record scope/route hints, not verified "
                    "physical topology."}


class CanaryTarpit:
    """Foreground, bounded, disclosed decoy listener (port 6668)."""

    def __init__(self, host="127.0.0.1", port=CANARY_PORT,
                 allow_routable=False, hold_seconds=3.0):
        self.host = str(host)
        self.port = int(port)
        try:
            self.loopback = ipaddress.ip_address(self.host).is_loopback
        except ValueError:
            self.loopback = self.host == "localhost"
        if not self.loopback and not allow_routable:
            raise ValueError(
                "routable canary bind requires --allow-routable; "
                "default is loopback only")
        self.hold_seconds = max(0.0, min(float(hold_seconds),
                                         CANARY_MAX_HOLD))
        self.log = []
        self._sem = threading.BoundedSemaphore(CANARY_MAX_CONNECTIONS)
        self._stop = threading.Event()
        self._sock = None

    def start(self):
        family = socket.AF_INET6 if ":" in self.host else socket.AF_INET
        self._sock = socket.socket(family, socket.SOCK_STREAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind((self.host, self.port))
        self._sock.listen(CANARY_MAX_CONNECTIONS)
        self._sock.settimeout(0.2)
        return self

    @property
    def address(self):
        return self._sock.getsockname() if self._sock else (
            self.host, self.port)

    def serve(self, duration):
        if self._sock is None:
            self.start()
        duration = max(0.0, min(float(duration), CANARY_MAX_SECONDS))
        deadline = time.monotonic() + duration
        try:
            while not self._stop.is_set() \
                    and time.monotonic() < deadline:
                try:
                    conn, peer = self._sock.accept()
                except socket.timeout:
                    continue
                except OSError:
                    break
                if not self._sem.acquire(blocking=False):
                    self._send_banner(conn)
                    conn.close()
                    continue
                threading.Thread(target=self._handle, args=(conn, peer),
                                 daemon=True).start()
        finally:
            self.stop()
        return self.log

    def stop(self):
        self._stop.set()
        if self._sock is not None:
            try:
                self._sock.close()
            except OSError:
                pass
            self._sock = None

    @staticmethod
    def _send_banner(conn):
        try:
            conn.sendall(CANARY_BANNER)
        except OSError:
            pass

    def _handle(self, conn, peer):
        started = time.monotonic()
        received = b""
        try:
            self._send_banner(conn)
            conn.settimeout(0.5)
            try:
                received = conn.recv(4096)
            except OSError:
                received = b""
            # Bounded hold; visitor disconnect ends it early.
            end = started + self.hold_seconds
            while time.monotonic() < end and not self._stop.is_set():
                try:
                    conn.sendall(b"processing...\r\n")
                except OSError:
                    break
                time.sleep(min(1.0, max(0.0, end - time.monotonic())))
        finally:
            try:
                conn.close()
            except OSError:
                pass
            self._sem.release()
            if len(self.log) < 200:
                self.log.append({
                    "peer": str(peer[0]) if peer else None,
                    "received_bytes": len(received),
                    "received_sha256_prefix": hashlib.sha256(
                        received).hexdigest()[:16],
                    "held_seconds": round(time.monotonic() - started, 3),
                    "attribution": "lead_not_conclusion",
                })


def build_report(scope=None, authorized=False, ports=DEFAULT_PORTS,
                 timeout=DEFAULT_TIMEOUT, concurrency=8,
                 deadline_seconds=60.0, reverse_dns=False,
                 connect=None, local=None):
    local = local if local is not None else local_facts()
    discovery = None
    if scope is not None:
        if not authorized:
            raise ValueError(
                "LAN discovery requires explicit authorization: pass "
                "--i-am-authorized-for-this-scope only for a network "
                "you own or are authorized to inventory")
        network = validate_scope(scope)
        discovery = discover(network, ports=ports, timeout=timeout,
                             concurrency=concurrency,
                             deadline_seconds=deadline_seconds,
                             reverse_dns=reverse_dns, connect=connect)
    return {
        "tool": NAME,
        "version": VERSION,
        "generated_at": _now(),
        "mode": "authorized_lan_inventory" if discovery else "local_only",
        "local": local,
        "discovery": discovery,
        "topology": topology(local, discovery),
        "ethics_disclosure": BACKDOOR_SHAPED_WARNING,
        "bounds": {
            "backdoor": False,
            "backdoor_shaped_capability": True,
            "optional_lan_and_canary_modes": True,
            "operator_controlled": True, "author_access": False,
            "persistence": False,
            "remote_access": False, "credentials_collected": False,
            "data_uploaded": False, "payloads_sent": False,
            "scope_required_for_discovery": True,
            "max_hosts": MAX_HOSTS, "max_ports_per_host": MAX_PORTS,
        },
        "verdict": None,
    }


def write_report(report, path, force=False):
    text = json.dumps(report, indent=2, sort_keys=True) + "\n"
    if path is None:
        sys.stdout.write(text)
        return None
    if os.path.exists(path) and not force:
        raise ValueError(
            "refusing to overwrite %s (pass --force)" % path)
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        fh.write(text)
    os.replace(tmp, path)
    return path


def require_consent(mode_detail, acknowledged=False, input_fn=None,
                    stream=None):
    """Warn, then require explicit operator consent for a mode.

    Returns True only on an explicit "yes" at the prompt, or when the
    operator passed the acknowledgement flag (warning still printed).
    Decline, blank input, and EOF (non-interactive stdin) all refuse:
    consent is never assumed.
    """
    stream = stream if stream is not None else sys.stderr
    print(BACKDOOR_SHAPED_WARNING, file=stream)
    print("Requested mode: %s" % mode_detail, file=stream)
    if acknowledged:
        print("Consent: acknowledgement flag supplied by operator.",
              file=stream)
        return True
    input_fn = input_fn if input_fn is not None else input
    try:
        answer = input_fn(
            "Type 'yes' to consent to this optional mode, "
            "anything else to abort: ")
    except (EOFError, KeyboardInterrupt):
        print("Consent not given; aborting.", file=stream)
        return False
    if str(answer).strip().lower() != "yes":
        print("Consent not given; aborting.", file=stream)
        return False
    return True


def main(argv=None, input_fn=None):
    parser = argparse.ArgumentParser(
        prog=NAME,
        description="Portable explicit-run local/LAN inventory. "
                    "WARNING: optional LAN/canary modes are a "
                    "backdoor-shaped capability, operator-controlled, "
                    "no author access; consent prompt required.",
        epilog=BACKDOOR_SHAPED_WARNING)
    parser.add_argument("--scope", help="private CIDR you own, "
                        "e.g. 192.168.1.0/24")
    parser.add_argument("--i-am-authorized-for-this-scope",
                        action="store_true",
                        help="required with --scope: you own or are "
                             "authorized to inventory this network")
    parser.add_argument("--ports", default=",".join(
        str(p) for p in DEFAULT_PORTS),
        help="comma list from allowlist %s" % (list(ALLOWED_PORTS),))
    parser.add_argument("--timeout", type=float, default=DEFAULT_TIMEOUT)
    parser.add_argument("--concurrency", type=int, default=8)
    parser.add_argument("--deadline", type=float, default=60.0)
    parser.add_argument("--reverse-dns", action="store_true",
                        help="resolve observed hosts (queries your DNS)")
    parser.add_argument("--out", help="write JSON report to this local "
                        "path instead of stdout")
    parser.add_argument("--force", action="store_true",
                        help="allow overwriting --out file")
    parser.add_argument("--canary", type=float, metavar="SECONDS",
                        help="run disclosed canary tarpit on port %d "
                             "for SECONDS (foreground)" % CANARY_PORT)
    parser.add_argument("--canary-host", default="127.0.0.1")
    parser.add_argument("--allow-routable", action="store_true",
                        help="allow canary bind beyond loopback")
    parser.add_argument(
        "--i-understand-backdoor-shaped-capability",
        action="store_true",
        help="non-interactive acknowledgement of the warning above "
             "for --scope/--canary (warning is still printed; "
             "without this flag an interactive 'yes' is required)")
    parser.add_argument("--uninstall-info", action="store_true")
    args = parser.parse_args(argv)

    if args.uninstall_info:
        print(UNINSTALL_INFO)
        return 0
    try:
        ports = validate_ports(
            [p for p in args.ports.split(",") if p.strip()])
        if args.scope is not None:
            if not args.i_am_authorized_for_this_scope:
                raise ValueError(
                    "LAN discovery requires explicit authorization: "
                    "pass --i-am-authorized-for-this-scope only for "
                    "a network you own or are authorized to inventory")
            validate_scope(args.scope)
            if not require_consent(
                    "LAN discovery (probing hosts in %s)" % args.scope,
                    acknowledged=(
                        args.i_understand_backdoor_shaped_capability),
                    input_fn=input_fn):
                return 2
        if args.canary:
            # Consent for every optional mode is collected before any
            # probing or listening happens.
            if not require_consent(
                    "canary tarpit (listening on %s:%d for %.0fs)"
                    % (args.canary_host, CANARY_PORT, args.canary),
                    acknowledged=(
                        args.i_understand_backdoor_shaped_capability),
                    input_fn=input_fn):
                return 2
        report = build_report(
            scope=args.scope,
            authorized=args.i_am_authorized_for_this_scope,
            ports=ports, timeout=args.timeout,
            concurrency=args.concurrency, deadline_seconds=args.deadline,
            reverse_dns=args.reverse_dns)
        if args.canary:
            tarpit = CanaryTarpit(host=args.canary_host,
                                  allow_routable=args.allow_routable)
            print("canary tarpit on %s:%d for %.0fs (Ctrl-C stops; "
                  "disclosure banner first)" % (
                      args.canary_host, CANARY_PORT, args.canary),
                  file=sys.stderr)
            try:
                report["canary_log"] = tarpit.serve(args.canary)
            except KeyboardInterrupt:
                tarpit.stop()
                report["canary_log"] = tarpit.log
        write_report(report, args.out, force=args.force)
    except ValueError as exc:
        print("%s: %s" % (NAME, exc), file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
