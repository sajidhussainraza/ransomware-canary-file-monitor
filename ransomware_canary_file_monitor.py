#!/usr/bin/env python3
"""Ransomware Canary File Monitor.

Plant decoy "canary" files in a folder you own, then check them on a
schedule. Ransomware that sweeps a directory usually modifies, renames or
deletes files in bulk and leaves a ransom note behind. Canaries turn that
behaviour into an early, measurable signal: hash changes, entropy jumps,
missing files, suspicious extensions and ransom-note filenames are scored
into one verdict a cron job or CI gate can act on.

Dependency-free, offline, and read-only during checks. It never encrypts,
deletes or modifies anything outside the canary files it created itself.

Author: Sajid Hussain Raza, Cyber Legends, Lahore.
License: MIT.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import io
import json
import math
import os
import sys
from collections import Counter
from dataclasses import asdict, dataclass, field
from pathlib import Path

MANIFEST_NAME = "canary-manifest.json"
CANARY_PREFIX = "canary-"
DEFAULT_EXTENSIONS = (".docx", ".xlsx", ".pdf", ".txt", ".jpg")

SUSPICIOUS_EXTENSIONS = {
    ".locked", ".encrypted", ".crypt", ".crypto", ".ransom", ".enc",
    ".locky", ".cerber", ".zepto", ".odin", ".zzzzz", ".micro",
}

RANSOM_NOTE_HINTS = (
    "readme_restore", "how_to_decrypt", "how-to-decrypt", "decrypt_files",
    "restore_files", "your_files_are_encrypted", "ransom", "recover_files",
    "help_decrypt", "instruction_decrypt",
)

# Deduction weights (score starts at 100).
W_MISSING = 25
W_MODIFIED = 30
W_ENTROPY_JUMP = 15
W_RANSOM_NOTE = 30
W_SUSPICIOUS_EXT = 10
CAP_PER_CATEGORY = 60
ENTROPY_JUMP_THRESHOLD = 2.0


@dataclass
class CanaryEntry:
    name: str
    sha256: str
    size: int
    entropy: float


@dataclass
class Finding:
    kind: str
    target: str
    detail: str
    deduction: int


@dataclass
class Report:
    directory: str
    canaries_total: int
    canaries_changed: int
    changed_ratio: float
    score: int
    verdict: str
    findings: list = field(default_factory=list)

    def to_dict(self) -> dict:
        data = asdict(self)
        data["changed_ratio"] = round(self.changed_ratio, 3)
        return data


def shannon_entropy(data: bytes) -> float:
    """Shannon entropy in bits per byte (0.0 to 8.0)."""
    if not data:
        return 0.0
    counts = Counter(data)
    length = len(data)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def canary_content(index: int, extension: str) -> bytes:
    """Deterministic, low-entropy, human-looking decoy content."""
    lines = [
        f"Quarterly operations summary {index}",
        "Prepared for internal review. Figures are provisional.",
        "Revenue, costs and headcount are tracked in the shared workbook.",
        "Next review meeting is scheduled after the monthly close.",
        "Please keep this document in the shared folder for the team.",
    ]
    body = ("\n".join(lines) + "\n") * 12
    header = f"% canary document {index} ({extension})\n"
    return (header + body).encode("utf-8")


def init_canaries(directory: Path, count: int = 10, force: bool = False) -> Path:
    """Create canary files plus a manifest. Refuses to overwrite by default."""
    if count < 1:
        raise ValueError("count must be at least 1")
    directory.mkdir(parents=True, exist_ok=True)
    manifest_path = directory / MANIFEST_NAME
    if manifest_path.exists() and not force:
        raise FileExistsError(
            f"{manifest_path} already exists; pass --force to recreate canaries"
        )
    entries = []
    for i in range(count):
        ext = DEFAULT_EXTENSIONS[i % len(DEFAULT_EXTENSIONS)]
        name = f"{CANARY_PREFIX}{i:02d}-operations-summary{ext}"
        content = canary_content(i, ext)
        (directory / name).write_bytes(content)
        entries.append(
            CanaryEntry(
                name=name,
                sha256=sha256_hex(content),
                size=len(content),
                entropy=round(shannon_entropy(content), 4),
            )
        )
    manifest = {"version": 1, "canaries": [asdict(e) for e in entries]}
    manifest_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    return manifest_path


def load_manifest(directory: Path, manifest_path: Path | None = None) -> list[CanaryEntry]:
    path = manifest_path or (directory / MANIFEST_NAME)
    if not path.exists():
        raise FileNotFoundError(
            f"manifest not found: {path} (run 'init' first)"
        )
    raw = json.loads(path.read_text(encoding="utf-8"))
    canaries = raw.get("canaries")
    if not isinstance(canaries, list) or not canaries:
        raise ValueError("manifest has no 'canaries' list")
    entries = []
    for item in canaries:
        entries.append(
            CanaryEntry(
                name=str(item["name"]),
                sha256=str(item["sha256"]),
                size=int(item["size"]),
                entropy=float(item["entropy"]),
            )
        )
    return entries


def is_ransom_note_name(name: str) -> bool:
    lowered = name.lower()
    if lowered.startswith(CANARY_PREFIX):
        return False
    return any(hint in lowered for hint in RANSOM_NOTE_HINTS)


def verdict_for(score: int, changed_ratio: float, has_ransom_note: bool) -> str:
    if has_ransom_note and changed_ratio >= 0.3:
        return "LIKELY_ENCRYPTION_IN_PROGRESS"
    if score >= 90:
        return "CLEAN"
    if score >= 70:
        return "WATCH"
    if score >= 40:
        return "SUSPICIOUS"
    return "LIKELY_ENCRYPTION_IN_PROGRESS"


def check_directory(directory: Path, manifest_path: Path | None = None) -> Report:
    """Read-only check of canaries and directory-level ransomware signals."""
    if not directory.is_dir():
        raise NotADirectoryError(f"not a directory: {directory}")
    entries = load_manifest(directory, manifest_path)
    findings: list[Finding] = []
    changed = 0
    deductions = Counter()

    def add(kind: str, target: str, detail: str, weight: int) -> None:
        capped = min(weight, max(0, CAP_PER_CATEGORY - deductions[kind]))
        deductions[kind] += capped
        findings.append(Finding(kind, target, detail, capped))

    for entry in entries:
        path = directory / entry.name
        if not path.exists():
            changed += 1
            add("missing", entry.name, "canary file is missing", W_MISSING)
            continue
        data = path.read_bytes()
        if sha256_hex(data) != entry.sha256:
            changed += 1
            add(
                "modified", entry.name,
                f"hash changed (size {entry.size} -> {len(data)} bytes)",
                W_MODIFIED,
            )
            new_entropy = shannon_entropy(data)
            if new_entropy - entry.entropy >= ENTROPY_JUMP_THRESHOLD:
                add(
                    "entropy_jump", entry.name,
                    f"entropy {entry.entropy:.2f} -> {new_entropy:.2f} "
                    "(consistent with encryption or compression)",
                    W_ENTROPY_JUMP,
                )

    has_ransom_note = False
    for child in sorted(directory.iterdir()):
        if not child.is_file():
            continue
        if is_ransom_note_name(child.name):
            has_ransom_note = True
            add("ransom_note", child.name,
                "filename matches a known ransom-note pattern", W_RANSOM_NOTE)
        elif child.suffix.lower() in SUSPICIOUS_EXTENSIONS:
            add("suspicious_extension", child.name,
                f"extension {child.suffix.lower()} is associated with "
                "ransomware-encrypted files", W_SUSPICIOUS_EXT)

    total = len(entries)
    ratio = changed / total if total else 0.0
    score = max(0, 100 - sum(f.deduction for f in findings))
    return Report(
        directory=str(directory),
        canaries_total=total,
        canaries_changed=changed,
        changed_ratio=ratio,
        score=score,
        verdict=verdict_for(score, ratio, has_ransom_note),
        findings=findings,
    )


def render_text(report: Report) -> str:
    lines = [
        "Ransomware Canary File Monitor",
        f"Directory : {report.directory}",
        f"Canaries  : {report.canaries_changed}/{report.canaries_total} changed "
        f"({report.changed_ratio:.0%})",
        f"Score     : {report.score}/100",
        f"Verdict   : {report.verdict}",
    ]
    if report.findings:
        lines.append("Findings:")
        for f in report.findings:
            lines.append(f"  [-{f.deduction:>2}] {f.kind}: {f.target} - {f.detail}")
    else:
        lines.append("Findings: none. All canaries intact.")
    return "\n".join(lines) + "\n"


def render_json(report: Report) -> str:
    return json.dumps(report.to_dict(), indent=2) + "\n"


def render_csv(report: Report) -> str:
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["kind", "target", "detail", "deduction"])
    for f in report.findings:
        writer.writerow([f.kind, f.target, f.detail, f.deduction])
    return buf.getvalue()


RENDERERS = {"text": render_text, "json": render_json, "csv": render_csv}


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="ransomware_canary_file_monitor",
        description="Plant canary files and detect ransomware-style mass "
                    "modification early. Offline and dependency-free.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_init = sub.add_parser("init", help="create canary files and a manifest")
    p_init.add_argument("directory")
    p_init.add_argument("--count", type=int, default=10,
                        help="number of canary files (default 10)")
    p_init.add_argument("--force", action="store_true",
                        help="recreate canaries if a manifest already exists")

    p_check = sub.add_parser("check", help="check canaries (read-only)")
    p_check.add_argument("directory")
    p_check.add_argument("--manifest", default=None,
                         help="manifest path (default: <dir>/canary-manifest.json)")
    p_check.add_argument("--format", choices=sorted(RENDERERS), default="text")
    p_check.add_argument("--output", default=None, help="write report to this file")
    p_check.add_argument("--min-score", type=int, default=None,
                         help="exit 1 if the score falls below this value")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        if args.command == "init":
            manifest = init_canaries(Path(args.directory), args.count, args.force)
            print(f"Created {args.count} canary files in {args.directory}")
            print(f"Manifest: {manifest}")
            print("Tip: store a copy of the manifest outside the monitored "
                  "folder, then run 'check' on a schedule.")
            return 0
        report = check_directory(
            Path(args.directory),
            Path(args.manifest) if args.manifest else None,
        )
    except (FileNotFoundError, FileExistsError, NotADirectoryError,
            ValueError, KeyError, json.JSONDecodeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    rendered = RENDERERS[args.format](report)
    if args.output:
        Path(args.output).write_text(rendered, encoding="utf-8")
        print(f"Report written to {args.output} "
              f"(score {report.score}/100, {report.verdict})")
    else:
        sys.stdout.write(rendered)
    if args.min_score is not None and report.score < args.min_score:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
