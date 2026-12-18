# Lab Guide: Canary Files as a Ransomware Tripwire

A 30-minute hands-on exercise for SOC, DFIR and ransomware-defence classes.
Everything happens in a throwaway folder. Never simulate against real data.

## Learning goals

- Explain why canary (decoy) files detect ransomware earlier than user reports.
- Read hash, entropy and filename signals and combine them into a verdict.
- Tune an alert threshold and wire the exit code into an alerting command.

## Steps

1. Create the lab folder and plant canaries:

   ```bash
   mkdir -p /tmp/canary-lab
   python3 ransomware_canary_file_monitor.py init /tmp/canary-lab --count 10
   python3 ransomware_canary_file_monitor.py check /tmp/canary-lab
   ```

   Expected: score 100/100, verdict `CLEAN`.

2. Simulate a single-file incident (accidental edit or one encrypted file):

   ```bash
   echo "edited by mistake" >> /tmp/canary-lab/canary-00-operations-summary.docx
   python3 ransomware_canary_file_monitor.py check /tmp/canary-lab
   ```

   Discuss: one modified canary, no entropy jump. Is this an alert or a ticket?

3. Simulate an encryption sweep with random bytes:

   ```bash
   python3 - <<'PY'
   import os, pathlib
   d = pathlib.Path("/tmp/canary-lab")
   for p in sorted(d.glob("canary-*"))[:6]:
       p.write_bytes(os.urandom(2048))
   (d / "README_RESTORE_FILES.txt").write_text("synthetic ransom note\n")
   (d / "invoice.pdf.locked").write_bytes(os.urandom(512))
   PY
   python3 ransomware_canary_file_monitor.py check /tmp/canary-lab
   python3 ransomware_canary_file_monitor.py check /tmp/canary-lab --format json
   ```

   Expected: score 0/100, `LIKELY_ENCRYPTION_IN_PROGRESS`, with modified,
   entropy-jump, ransom-note and suspicious-extension findings.

4. Tune the gate: run with `--min-score 90` and check the exit code
   (`echo $?`). Decide where your team would page a human: `WATCH`,
   `SUSPICIOUS`, or only the final verdict?

5. Hardening discussion: why should the manifest live outside the monitored
   folder? What can an attacker who knows the canary naming pattern do, and
   how would you randomise names and placement in production?

## Cleanup

```bash
rm -rf /tmp/canary-lab
```
