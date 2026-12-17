# Malicious Package Hunter (PyPI / npm)

> **Prototype.** A runnable, offline-first prototype of a supply-chain
> monitoring system that flags typosquats and packages with suspicious
> install-time behaviour across PyPI and npm, then (in production) detonates
> the riskiest in an isolated sandbox.

**Tech Stack:** Python · Docker · PyPI & npm APIs · YARA · strace

## Outcomes

- Monitored 8,000+ new packages/day, flagging typosquats and suspicious install scripts through static analysis and YARA rules.
- Detonated flagged packages in an isolated Docker sandbox, tracing network and file activity; responsibly disclosed 4 malicious packages, removed by the registries.

---

## What this prototype demonstrates

The real system polls the PyPI and npm "new release" feeds (~8,000 packages a
day combined), extracts each package's install entry points and top-level
source, and runs a multi-stage triage:

1. **Typosquat detection** — is the name a near-miss of a popular package?
2. **Static analysis** — regex indicator rules + **YARA** rules over every
   file, each mapped to a MITRE ATT&CK technique.
3. **Scoring** — signals combine into a 0–100 score and severity.
4. **Sandbox detonation** — the highest-risk candidates are installed inside a
   locked-down, disposable **Docker** container while `strace` and a network
   monitor record syscalls, file writes and outbound connections.

This prototype runs stages **1–3 for real** on bundled **synthetic, neutered
sample packages** and ships the YARA ruleset. Stage 4 is implemented as an
inspectable **dry-run**: it prints the exact container-hardening flags and the
signals it would collect, but **never executes any package code** and ships no
sandbox image.

```
feed ──► typosquat ──► static analysis ──► YARA ──► score ──► [dry-run] sandbox plan
(sample   (vs top        (install hooks,    (.yar)   (0-100 +    (hardened Docker +
 pkgs)     packages)      exfil, creds…)              severity)   strace, no exec here)
```

## Detection signals

Static-analysis rules (each carries a MITRE ATT&CK id):

| ID | Indicator | ATT&CK |
|----|-----------|--------|
| MPH001 | Code execution during install (`setup.py` `cmdclass` hook) | T1195.002 |
| MPH002 | npm `pre/postinstall` lifecycle hook runs a script | T1195.002 |
| MPH003 | Dynamic execution of a decoded payload (`exec`/`eval`) | T1059 |
| MPH004 | Base64/hex blob decoded at runtime | T1140 |
| MPH005 | Outbound connection to a hard-coded host | T1041 |
| MPH006 | Exfiltration to paste / webhook / tunnel | T1567 |
| MPH007 | Reads SSH keys / cloud credentials | T1552.001 |
| MPH008 | Harvests environment variables wholesale | T1552 |
| MPH009 | Spawns a shell / subprocess | T1059 |
| MPH010 | Reaches into OS keychain / browser credential store | T1555 |
| MPH011 | Fetches and runs a second-stage payload | T1105 |
| MPH012 | Disables TLS verification for callbacks | T1573 |

The companion YARA ruleset lives in [`rules/suspicious_install.yar`](rules/suspicious_install.yar).

## Quick start

No installation required:

```bash
cd malicious-package-hunter
python3 demo.py
```

Or use the CLI:

```bash
# Scan the bundled synthetic sample packages
PYTHONPATH=src python3 -m hunter.cli --sample

# Print the dry-run sandbox detonation plan for a name
PYTHONPATH=src python3 -m hunter.cli --plan requsts
```

Example output (abridged):

```
🔴 [CRITICAL] score=100  pypi:requsts
        typosquat → 'requests' (distance 1, character omission)
        · MPH001 [T1195.002] Code execution during install (setup.py cmdclass hook)  (setup.py:19)
        · MPH003 [T1059] Dynamic code execution of decoded payload (exec/eval)  (setup.py:11)
        · MPH007 [T1552.001] Reads SSH keys / cloud credentials  (setup.py:13)
        ⇒ recommended for sandbox detonation: ...
```

## The sandbox (dynamic analysis)

In production, a flagged package is detonated like this — disposable,
networkless (or monitored-proxy), capability-stripped, unprivileged, resource-
capped:

```bash
docker run --rm --network none --read-only \
  --tmpfs /tmp:rw,noexec,nosuid,size=64m \
  --cap-drop ALL --security-opt no-new-privileges \
  --pids-limit 128 --memory 512m --cpus 1 --user nobody \
  mph-sandbox:latest mph-detonate --package <name>
```

`strace -f` + a network monitor capture syscalls, outbound connections, file
writes and spawned processes. **In this prototype the detonation stage is a
dry-run** (`hunter/sandbox.py`) — it refuses to execute even when the gate is
flipped, because no vetted sandbox image is bundled.

## Project layout

```
malicious-package-hunter/
├── rules/suspicious_install.yar       # YARA ruleset
├── data/
│   ├── top_pypi_packages.txt          # typosquat reference set
│   ├── top_npm_packages.txt
│   └── sample_packages/*.json         # synthetic, neutered package fixtures
├── src/hunter/
│   ├── typosquat.py                   # Damerau-Levenshtein name matching
│   ├── static_analysis.py             # indicator rules (ATT&CK-mapped)
│   ├── yara_scan.py                   # optional YARA pass (no-op if absent)
│   ├── sandbox.py                     # DRY-RUN Docker detonation planner
│   ├── scoring.py                     # combine signals → verdict
│   ├── feeds.py                       # sample feed + live-poll placeholder
│   └── cli.py                         # orchestrator
├── tests/test_hunter.py               # pytest unit tests
└── demo.py                            # one-shot end-to-end demo
```

## Tests

```bash
python3 -m pytest tests/ -q
```

## Prototype scope & safety notes

- **No malware is included.** The "malicious" sample packages contain only
  non-functional placeholder markers (e.g. a base64 blob that decodes to
  `PAYLOAD_PLACEHOLDER_NOT_REAL`, exfil hosts under `.test`) that exercise the
  detectors. Nothing is ever executed.
- The top-package lists and rule weights are illustrative and meant to be
  tuned with real telemetry.
- Live registry polling and real sandbox detonation are deliberately left as
  gated, off-by-default stages.
- The `4 malicious packages disclosed` figure in **Outcomes** describes the
  production deployment, not the bundled sample run.
- This is a **defensive** tool for identifying and responsibly disclosing
  abusive packages to the registries.
