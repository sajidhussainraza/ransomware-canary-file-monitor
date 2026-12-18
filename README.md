<p align="center">
  <img src="assets/banner.svg" alt="Ransomware Canary File Monitor banner" width="1280">
</p>

<h1 align="center">Ransomware Canary File Monitor</h1>

<p align="center"><strong>Plant decoy canary files in folders you own and get an early, scored warning when ransomware-style mass modification starts. Dependency-free Python CLI, fully offline.</strong></p>

<p align="center">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-green.svg" alt="License: MIT"></a>
  <img src="https://img.shields.io/badge/python-3.10%2B-blue.svg" alt="Python 3.10 or newer">
  <img src="https://img.shields.io/badge/dependencies-none-brightgreen.svg" alt="No dependencies">
</p>

## Why this exists

Ransomware rarely encrypts one file. It sweeps a directory, rewriting or
renaming everything it can reach and dropping a ransom note. Canary files
turn that behaviour into a tripwire: decoy documents with known hashes and
low entropy sit in the folder, and a scheduled check measures exactly how
many changed, how their entropy moved, and whether ransom-note or
encrypted-extension artefacts appeared. One score, one verdict, ready to
gate a cron job, a CI step or a SOC alert.

> Defensive use only, on folders you own or are authorised to monitor.
> Checks are read-only and the tool has no network code at all. The only
> files it ever writes are the canaries and manifest it creates in `init`,
> plus a report file you explicitly ask for.

## Quick start

```bash
# 1. Plant 10 canaries in a shared folder
python3 ransomware_canary_file_monitor.py init /srv/shared/finance

# 2. Check them (run this on a schedule, e.g. every 5 minutes)
python3 ransomware_canary_file_monitor.py check /srv/shared/finance

# Machine-readable output and alerting gate
python3 ransomware_canary_file_monitor.py check /srv/shared/finance --format json
python3 ransomware_canary_file_monitor.py check /srv/shared/finance --min-score 90
```

Exit codes: `0` on success, `1` when `--min-score` trips, `2` on usage,
file or validation errors. Keep a copy of `canary-manifest.json` outside
the monitored folder and pass it with `--manifest` so an attacker who
rewrites the folder cannot quietly rewrite the baseline too.

## What it detects

| Signal | Deduction | Meaning |
|---|---:|---|
| Canary modified (hash change) | 30 | File content was rewritten |
| Entropy jump of 2.0+ bits/byte | 15 | New content looks encrypted or compressed |
| Canary missing | 25 | File was deleted or moved |
| Ransom-note filename | 30 | e.g. `HOW_TO_DECRYPT.txt`, `README_RESTORE_FILES.txt` |
| Suspicious extension | 10 | e.g. `.locked`, `.encrypted`, `.crypt` |

Deductions are capped per category so one signal type cannot mask the
others. Score starts at 100.

## Verdicts

| Score / condition | Verdict |
|---|---|
| 90-100 | `CLEAN` |
| 70-89 | `WATCH` |
| 40-69 | `SUSPICIOUS` |
| Below 40, or ransom note plus 30%+ canaries changed | `LIKELY_ENCRYPTION_IN_PROGRESS` |

Sample outputs for a clean folder and a simulated attack are in
`examples/` (`sample-clean-output.txt`, `sample-attack-output.txt`,
`.json`, `.csv`). The simulation overwrote 6 of 10 canaries with random
bytes, added a synthetic ransom note and a `.locked` file: score 0/100,
`LIKELY_ENCRYPTION_IN_PROGRESS`.

## Scheduling example

```cron
*/5 * * * * python3 /opt/canary/ransomware_canary_file_monitor.py check /srv/shared/finance --manifest /etc/canary/finance-manifest.json --min-score 90 || /usr/local/bin/alert-soc "canary trip: finance share"
```

## Lab use

`docs/lab-guide.md` walks through a safe classroom exercise: plant
canaries, simulate an encryption sweep in a throwaway folder, read the
findings, and tune the alert threshold. Suitable for SOC, DFIR and
ransomware-defence training.

## Tests

```bash
python3 -m unittest discover -s tests
```

19 tests cover entropy maths, init/overwrite guards, every detection
signal, verdict logic, all three output formats and CLI exit codes.

## Author

Sajid Hussain Raza, AI Security Engineer and AI Red Teamer, Director and
Co-founder of [Cyber Legends](https://cyberlegends.org), Lahore, Pakistan.
University lecturer in cybersecurity.

## License

MIT. See `LICENSE`.
