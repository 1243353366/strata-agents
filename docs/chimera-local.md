# chimera-local — portable launcher, repurposed

> **WARNING: BACKDOOR-SHAPED CAPABILITY — OPTIONAL,
> OPERATOR-CONTROLLED.** LAN discovery probes other hosts and the
> canary opens a listening port. That is still a backdoor-shaped
> capability: the same basic shape malicious backdoor/scanner
> tooling uses. Do not let the friendly framing hide that.
>
> What makes this version different is control, consent,
> disclosure, and bounds — not magic:
>
> - **Optional.** Default mode is local facts only. LAN/canary
>   modes run only if you explicitly choose them and consent at
>   the CLI prompt (type `yes`; decline/EOF aborts, nothing runs).
> - **Controlled by you, the operator running it — not the
>   author.** The author has no access to your machine, network,
>   or reports through this file: no remote-access or command
>   channel, no callback, no upload, no persistence.
> - **Ethics.** Only probe networks you own or are authorized to
>   inventory, and only open the canary on machines you control.
>   Probing can alarm people and systems even when it is benign.
> - A modified copy could behave differently; verify the file
>   hash against the repo before trusting a copy from elsewhere.
>
> Ctrl-C stops it. Deleting the file removes it.

The typosquatting/backdoor pattern, inverted. A typosquat dropper
relies on a deceptive name, silent installation, persistence, and a
remote-access channel. `portable/chimera-local.py` is built as the
opposite on every axis, so someone can run Chimera-style inventory
inside their own machine/LAN/network topology without any of the
Strata scaffolding — one file, stdlib Python, no dependencies.

## Run it (explicitly, in the foreground)

```bash
python3 chimera-local.py                       # local facts only, no network
python3 chimera-local.py --scope 192.168.1.0/24 \
    --i-am-authorized-for-this-scope           # bounded own-LAN inventory
python3 chimera-local.py --scope 192.168.1.0/24 \
    --i-am-authorized-for-this-scope --out report.json
python3 chimera-local.py --canary 60           # disclosed tarpit, port 6668
python3 chimera-local.py --uninstall-info
```

LAN (`--scope`) and canary (`--canary`) modes print the warning
above and require an interactive `yes` consent prompt before any
probing or listening happens; consent for both is collected up
front when both are requested. For non-interactive use,
`--i-understand-backdoor-shaped-capability` acknowledges the
warning explicitly (the warning is still printed). There is no
silent path into either mode.

Copy the single file anywhere Python 3.10+ runs. Nothing to install.

## Bounds (enforced in code, pinned by tests)

- **Clearly named.** `chimera-local` imitates no package, product, or
  system tool. No typosquat naming, no lookalike anything.
- **Explicit run only.** Foreground process a person started. No
  daemon, service, scheduled task, startup entry, or persistence of
  any kind. Ctrl-C / process exit ends everything.
- **Backdoor-shaped, warned and consented.** The optional
  LAN/canary modes are a backdoor-shaped capability (probing /
  listening); the CLI prints the warning and requires consent
  before either runs, and every report carries the ethics
  disclosure plus `backdoor_shaped_capability: true`,
  `operator_controlled: true`, `author_access: false`.
- **No author backdoor.** No remote access, command channel, reverse
  connection, credential collection, authentication attempts,
  exploitation, payloads, downloads, subprocesses, or code execution.
  Source-scan test bans those primitives.
- **Default touches no network.** Local facts only (platform,
  interfaces, local addresses, gateway hint from the local routing
  table where readable).
- **Discovery needs explicit authorized scope.** `--scope` (private,
  loopback, or link-local CIDR only; public ranges refused) plus
  `--i-am-authorized-for-this-scope`. Authorization is
  operator-asserted — the tool enforces scope consistency, it cannot
  verify underlying permission. Only run it on networks you own or
  are authorized to inventory.
- **Bounded discovery.** ≤256 addresses, ≤8 ports/host from a small
  allowlist, TCP connect only (no data sent, no banner grabbing),
  short timeouts, capped concurrency, overall deadline, reverse DNS
  off unless requested. No enumeration beyond the declared scope:
  no subdomain/path/port guessing.
- **Honest interpretation.** Observed = a TCP connect succeeded.
  Not-observed is not proof of absence. Open port is not proof of
  service identity, vulnerability, or ownership. Topology edges mean
  "same declared scope / route hint", not verified physical topology.
  `verdict: null`.
- **Local report only.** JSON to stdout or a path the operator names;
  refuses to overwrite without `--force`. Nothing uploaded.
- **Canary tarpit optional.** `--canary SECONDS` on port 6668,
  loopback by default, disclosure banner first, bounded
  hold/connections, request-side log (peer, byte count, hash prefix),
  visitor disconnect ends the hold. Routable bind requires
  `--allow-routable`. Attribution is a lead, not a conclusion.

## Threat bounds / what this is not

- Not a scanner for other people's networks: public scope is refused
  in code, and the authorization flag is a deliberate speed bump, not
  a legal shield. Misuse against networks you don't own is on the
  operator.
- Not stealthy, by design: connects are visible to the hosts touched,
  the canary discloses itself, and the report states its own bounds.
- Not an agent runtime: no model, no hosted services, no browser.
  It is the portable inventory core; the full Chimera lives in the
  browser page / Strata package.
- Residual risk: a copied file can be modified by whoever copies it.
  Verify the file hash against the repo before running a copy from
  elsewhere. The report's `bounds` block describes this version's
  behavior, not a modified copy's.

## Uninstall / delete

Stop it (Ctrl-C), delete `chimera-local.py`, delete any report JSON
you created. Nothing was installed — no package, service, config, or
account — so deleting the file is complete removal.
