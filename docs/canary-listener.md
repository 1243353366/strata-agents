# Canary tarpit listener (port 6668)

Optional, opt-in, own machine only. Nothing listens unless the owner
runs it:

```bash
PYTHONPATH=src python3 -m strata.cli canary-listen            # 127.0.0.1:6668
PYTHONPATH=src python3 -m strata.cli canary-listen --host 0.0.0.0 --allow-routable
```

## Dual-gray bounds

My repo. My machine. Their intrusion. They won't expect port 6668 —
and the bounds are what keep it gray, not black:

- **Opt-in only.** No listener exists until the owner starts one.
- **Loopback by default.** A routable bind requires the explicit
  `--allow-routable` flag, and a disclosure banner is sent first,
  before any hold: hide the bait, disclose the logging.
- **Bounded everything.** Connections capped (semaphore, ≤32), hold
  capped (≤10s, slow drip), read capped (4096 bytes), log capped.
  The tarpit cannot exhaust the owner's resources.
- **Request-side signals only.** Peer address as presented, first
  bytes the peer chose to send (hashed; first line capped), timing.
  No reverse DNS, no probing the peer, no outbound connections,
  no hack-back. Probe the probe means *hold* them, nothing more.
- **Visitor exit is theirs.** Disconnect ends the hold immediately.
- **Decoy is harmless and non-evidence.** "processing..." lines,
  marked decoy; never pollutes an investigation.
- **Attribution is a lead, not a conclusion.** Shared IP / VPN /
  CGNAT: an address identifies tooling or a connection, not a person.

Remove the bounds — undisclosed, unbounded, probing back — and it
turns black fast. The bounds are the design.
