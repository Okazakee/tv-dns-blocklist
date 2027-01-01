#!/usr/bin/env python3
"""One-time migration helper: build data/rules.toml from the e552a9b baseline.

This script is not used by the normal build or CI. It exists to make the
initial migration reproducible and reviewable. It reads the immutable baseline
artifacts, parses their comments/rules/layout, imports the 135 exception
metadata rows from the 2026-12-31 audit matrix, and writes the canonical TOML
database.

Usage:
    python3 tools/import_legacy.py

Defaults use the committed current-main fixture:
    tests/fixtures/baseline-ff57c5f/
    tests/fixtures/exception-matrix-20261231.csv

Both the original immutable baseline (e552a9b) and the current-main
acceptance baseline (ff57c5f) are recorded in the generated database. The
historical fixture remains available for historical evidence. This helper
intentionally asserts invariant baseline structure and exception class
distribution; it is a one-time migration tool, not a general importer.
"""
from __future__ import annotations

import argparse
import csv
import re
from pathlib import Path

SONY_MARK = "! ================= SONY"
KEEP_MARK = "! ============= KEEP-WORKING EXCEPTIONS"
EXTRAS_MARK = "! ============ STRICT EXTRAS ============"
VERSION_RE = re.compile(r"^! Version: (.+)$", re.M)
DOMAIN_RE = re.compile(r"^[a-z0-9_](?:[a-z0-9_.-]*[a-z0-9_])?$")
OPTIONAL_RE = re.compile(r"^![|@A-Za-z0-9]")

STRICT_REPLACEMENTS = [
    (
        "! ================= OPTIONAL / HIGHER-TRADEOFF =================",
        "! ============ OPTIONAL ROWS — ENABLED IN THIS TIER ============",
    ),
    (
        "! Uncomment only if you accept the listed consequence.",
        "! These rows are ACTIVE here. Features may degrade or break.",
    ),
    (
        "! (all verified as NOT needed for updates)",
        "! (all still verified as NOT needed for updates)",
    ),
]

VENDOR_MARKERS = [
    ("! ================= SONY BRAVIA", "Sony"),
    ("! ================= LG webOS", "LG"),
    ("! ================= SAMSUNG", "Samsung"),
    ("! ================= HISENSE", "Hisense"),
    ("! ================= VIZIO", "Vizio"),
    ("! ================= ROKU", "Roku"),
    ("! ================= AMAZON FIRE TV", "Amazon Fire TV"),
    ("! ================= PHILIPS", "Philips"),
    ("! ================= XIAOMI", "Xiaomi"),
    ("! ================= PANASONIC", "Panasonic"),
    ("! --- Samsung optional rows", "Samsung"),
    ("! --- Xiaomi optional rows", "Xiaomi"),
    ("! --- Fire TV optional rows", "Amazon Fire TV"),
    ("! --- Hisense optional rows", "Hisense"),
    ("! --- Vizio optional rows", "Vizio"),
    ("! --- Philips optional rows", "Philips"),
    ("! --- Panasonic optional rows", "Panasonic"),
    ("! --- Unknown-risk", "unknown"),
    ("! Hisense web properties", "Hisense"),
    ("! TV IoT / ThinQ", "LG"),
    ("! Could affect Apple services", "Apple"),
    ("! Sony notification ACK", "Sony"),
    ("! Legacy appliCast", "Sony"),
    ("! Base service channel of older Bravia", "Sony"),
]

EVIDENCE_ENUM = {
    "Device-tested functionality": "device-tested-functional",
    "Community-reported": "community-reported",
    "Project documentation": "project-documentation",
    "Device-session resolution": "device-session-resolution",
}


def parse_rule(raw: str, line_no: int) -> dict:
    """Parse one AdGuard rule line into semantic fields."""
    if raw.startswith("@@"):
        body = raw[2:]
        important = body.endswith("$important")
        if important:
            body = body[: -len("$important")]
        if body.startswith("||") and body.endswith("^"):
            return {"action": "allow", "match": "subtree", "value": body[2:-1], "important": important}
        if body.startswith("|") and body.endswith("^"):
            return {"action": "allow", "match": "exact", "value": body[1:-1], "important": important}
        raise ValueError(f"line {line_no}: unsupported exception syntax: {raw}")
    if raw.startswith("/") and raw.endswith("/") and len(raw) > 2:
        re.compile(raw[1:-1])
        return {"action": "block", "match": "regex", "value": raw, "important": False}
    if raw.startswith("||") and raw.endswith("^"):
        return {"action": "block", "match": "subtree", "value": raw[2:-1], "important": False}
    if DOMAIN_RE.fullmatch(raw):
        return {"action": "block", "match": "exact", "value": raw, "important": False}
    raise ValueError(f"line {line_no}: unsupported rule syntax: {raw}")


def parse_body(lines: list[str], start_marker: str | None, source_name: str) -> tuple[str, list[dict], str]:
    """Parse a blocklist body into ordered items with exact preceding comments.

    Returns (header_text, items, trailing_comments). Each item is
    {comments, raw, optional, vendor, line_no}. Comment and blank-line layout
    is preserved verbatim in `comments`.
    """
    if start_marker is not None:
        idx = next(i for i, line in enumerate(lines) if line.startswith(start_marker))
        header = "\n".join(lines[:idx]) + "\n"
        body = lines[idx:]
        offset = idx + 1
    else:
        header = ""
        body = lines
        offset = 1

    items: list[dict] = []
    pending: list[str] = []
    current_vendor = "unknown"
    for line_no, line in enumerate(body, offset):
        stripped = line.strip()
        if not stripped:
            pending.append("")
            continue
        for marker, vendor in VENDOR_MARKERS:
            if stripped.startswith(marker):
                current_vendor = vendor
                break
        if stripped.startswith("!") and not OPTIONAL_RE.match(stripped):
            pending.append(line)
            continue
        optional = stripped.startswith("!")
        raw = stripped[1:] if optional else stripped
        parsed = parse_rule(raw, line_no)
        parsed.update(
            {
                "comments": "\n".join(pending),
                "raw": raw,
                "optional": optional,
                "vendor": current_vendor,
                "line_no": line_no,
                "source": source_name,
            }
        )
        items.append(parsed)
        pending = []
    return header, items, "\n".join(pending)


def parse_extras(strict_lines: list[str]) -> list[dict]:
    start = next(i for i, line in enumerate(strict_lines) if line == EXTRAS_MARK)
    end = next(i for i, line in enumerate(strict_lines) if line.startswith(KEEP_MARK))
    block = strict_lines[start:end]
    while block and not block[-1].strip():
        block.pop()
    items: list[dict] = []
    pending: list[str] = []
    current_vendor = "unknown"
    for i, line in enumerate(block):
        stripped = line.strip()
        if not stripped:
            pending.append("")
            continue
        for marker, vendor in VENDOR_MARKERS:
            if stripped.startswith(marker):
                current_vendor = vendor
                break
        if stripped.startswith("!") and not OPTIONAL_RE.match(stripped):
            pending.append(line)
            continue
        optional = stripped.startswith("!")
        raw = stripped[1:] if optional else stripped
        parsed = parse_rule(raw, i + 1)
        parsed.update(
            {
                "comments": "\n".join(pending),
                "raw": raw,
                "optional": optional,
                "vendor": current_vendor,
                "line_no": i + 1,
                "source": "strict-extras",
            }
        )
        items.append(parsed)
        pending = []
    return items


def replace_strict_comments(text: str) -> str:
    for old, new in STRICT_REPLACEMENTS:
        text = text.replace(old, new)
    return text


def map_evidence(text: str) -> str:
    if text.startswith("Assumption") or "Assumption" in text.split(";")[0]:
        return "assumption"
    for needle, value in EVIDENCE_ENUM.items():
        if needle in text:
            return value
    return "assumption"


def slug(value: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", value.lower()).strip("-")


def toml_string(value: str) -> str:
    """Serialize a one-line TOML basic string."""
    out = ['"']
    for ch in value:
        code = ord(ch)
        if ch == "\\":
            out.append("\\\\")
        elif ch == '"':
            out.append('\\"')
        elif ch == "\n":
            out.append("\\n")
        elif ch == "\r":
            out.append("\\r")
        elif ch == "\t":
            out.append("\\t")
        elif code < 0x20 or code == 0x7F:
            out.append(f"\\u{code:04x}")
        else:
            out.append(ch)
    out.append('"')
    return "".join(out)


def toml_text(value: str) -> str:
    """Serialize multi-line text with TOML multiline literal strings when safe."""
    if "'''" not in value and not any(ord(c) < 0x20 and c not in "\n\t" for c in value):
        return "'''\n" + value + "'''"
    # Fallback: multiline basic string with escapes.
    escaped = value.replace("\\", "\\\\").replace('"""', '\\"\\"\\"')
    return '"""\n' + escaped + '"""'


def build_db(baseline_dir: Path, audit_matrix: Path, original_commit: str, current_commit: str) -> str:
    std_path = baseline_dir / "blocklist.txt"
    strict_path = baseline_dir / "blocklist-strict.txt"
    std_text = std_path.read_text()
    strict_text = strict_path.read_text()
    std_lines = std_text.splitlines()
    strict_lines = strict_text.splitlines()

    version_match = VERSION_RE.search(std_text)
    if not version_match:
        raise RuntimeError("could not find version header in baseline blocklist.txt")
    version = version_match.group(1).strip()

    header_std, items_std, trailing_std = parse_body(std_lines, SONY_MARK, "standard")
    header_strict, _, _ = parse_body(strict_lines, SONY_MARK, "strict")
    extras = parse_extras(strict_lines)

    # Confirm counts and duplicate absence.
    if sum(1 for x in items_std if x["optional"]) != 94:
        raise RuntimeError(f"unexpected baseline optional count: {sum(1 for x in items_std if x['optional'])}")
    if len(extras) != 27:
        raise RuntimeError(f"unexpected strict extras count: {len(extras)}")
    all_raw = [x["raw"] for x in items_std if not x["optional"]] + [x["raw"] for x in extras]
    if len(all_raw) != len(set(all_raw)):
        raise RuntimeError("duplicate active rules in baseline")

    # Import audit metadata for exceptions.
    audit_rows = {}
    with audit_matrix.open(newline="") as fh:
        for row in csv.DictReader(fh):
            audit_rows[row["host"]] = row
    allow_hosts = [x["value"] for x in items_std if x["action"] == "allow"]
    missing = [h for h in allow_hosts if h not in audit_rows]
    if missing:
        raise RuntimeError(f"exceptions missing from audit matrix: {missing}")
    if len(allow_hosts) != 135:
        raise RuntimeError(f"expected 135 exceptions, found {len(allow_hosts)}")

    # Classify exception classes from block rules and audit conflict columns.
    block_rules = [x for x in items_std + extras if x["action"] == "block"]

    def has_own_block(host: str, match: str) -> bool:
        for b in block_rules:
            if b["match"] == "regex":
                try:
                    if re.fullmatch(b["value"][1:-1], host):
                        return True
                except re.error:
                    pass
            elif b["match"] == "subtree":
                d = b["value"]
                if match == "subtree":
                    if host == d or host.endswith("." + d):
                        return True
                elif host == d:
                    return True
            elif b["match"] == "exact" and host == b["value"]:
                return True
        return False

    def exception_class(item: dict, row: dict) -> str:
        if has_own_block(item["value"], item["match"]):
            return "own_block_punch"
        if row["conflicts"].strip() or row["effective_conflict"].strip():
            return "cross_list_observed"
        if int(float(row["shadowed_subdomain_blocks"] or 0)) > 0:
            return "cross_list_shadow"
        return "cross_list_preventive"

    # Build unified rule order: strict extras inserted before first exception.
    unified = []
    inserted = False
    for item in items_std:
        if not inserted and item["action"] == "allow":
            unified.extend("[EXTRA]" + str(i) for i in range(len(extras)))
            inserted = True
        unified.append(item)
    if not inserted:
        unified.extend("[EXTRA]" + str(i) for i in range(len(extras)))
    if len(unified) != len(items_std) + len(extras):
        raise RuntimeError(f"unified rule count mismatch: {len(unified)} != {len(items_std) + len(extras)}")

    # Deterministic IDs.
    used_ids: dict[str, int] = {}

    def make_id(action: str, match: str, value: str) -> str:
        if match == "regex":
            base = "regex-" + value[1:-1][:24].replace("^", "start").replace("$", "end")
            base = re.sub(r"[^a-z0-9-]+", "-", base.lower()).strip("-")
            if not base or base == "regex-":
                base = "regex-rule"
        else:
            prefix = "allow" if action == "allow" else "block"
            base = f"{prefix}-{slug(value)}"
        count = used_ids.get(base, 0)
        used_ids[base] = count + 1
        return base if count == 0 else f"{base}-{count + 1}"

    def render_rule_fields(item: dict) -> list[str]:
        return [
            f'id = {toml_string(item["id"])}',
            f'order = {item["order"]}',
            f'action = {toml_string(item["action"])}',
            f'match = {toml_string(item["match"])}',
            f'value = {toml_string(item["value"])}',
            f'tiers = [{", ".join(toml_string(t) for t in item["tiers"])}]',
        ]

    # Prepare rule dicts with metadata.
    prepared = []
    extra_idx = 0
    for idx, entry in enumerate(unified):
        if isinstance(entry, str):
            item = dict(extras[extra_idx])
            extra_idx += 1
            item["tiers"] = ["strict"]
            item["standard_absent"] = True
            item["comments"] = item["comments"]
            item["vendor"] = item["vendor"] if item["vendor"] != "unknown" else "unknown"
        else:
            item = dict(entry)
            if item["optional"]:
                item["tiers"] = ["strict"]
                item["standard_commented"] = True
            else:
                item["tiers"] = ["standard", "strict"]
        item["order"] = 10 * (idx + 1)
        item["id"] = make_id(item["action"], item["match"], item["value"])

        if item["action"] == "allow":
            row = audit_rows[item["value"]]
            item["vendor"] = row["vendor"].strip() or "unknown"
            item["service"] = row["purpose"].strip() or "unknown"
            item["category"] = row["category"].strip() or "unknown"
            item["evidence"] = map_evidence(row["evidence"])
            item["decision"] = row["recommendation"].strip() or "NEEDS EVIDENCE"
            item["regression_risk"] = "unknown"
            item["exception_class"] = exception_class(item, row)
            item["important"] = True
            if item["evidence"] not in ("assumption", "unknown"):
                item["evidence_refs"] = ["audit:2026-12-31/exception-matrix.csv"]
            if row["notes"].strip():
                item["notes"] = row["notes"].strip()
        else:
            item["vendor"] = item["vendor"] if item["vendor"] in {
                "Sony", "LG", "Samsung", "Hisense", "Vizio", "Roku",
                "Amazon Fire TV", "Philips", "Xiaomi", "Panasonic", "Apple",
            } else "unknown"
            item["service"] = "unknown"
            item["category"] = "unknown"
            item["evidence"] = "unknown"
            item["decision"] = "KEEP"
            item["regression_risk"] = "unknown"

        # Strict comment overrides only where the legacy build-strict step
        # transformed comment wording.
        if not item.get("standard_absent"):
            old = item["comments"]
            new = replace_strict_comments(old)
            if new != old:
                item["strict_comments"] = new
        prepared.append(item)

    # Verify exception class counts.
    cls_counts = {}
    for item in prepared:
        if item["action"] == "allow":
            cls_counts[item["exception_class"]] = cls_counts.get(item["exception_class"], 0) + 1
    expected_cls = {
        "own_block_punch": 4,
        "cross_list_observed": 27,
        "cross_list_shadow": 2,
        "cross_list_preventive": 102,
    }
    if cls_counts != expected_cls:
        raise RuntimeError(f"exception class count mismatch: {cls_counts} != {expected_cls}")

    # Headers and templates.
    std_header = header_std.rstrip("\n")
    if version not in std_header:
        raise RuntimeError("version not found in standard header")
    std_header = std_header.replace("! Version: " + version, "! Version: {version}", 1)

    strict_header = header_strict.rstrip("\n")
    strict_header = strict_header.replace("! Version: " + version, "! Version: {version}", 1)
    old_edit = "! GENERATED — do not edit by hand. Edit blocklist.txt, then run:\n!   python3 tools/build-strict.py"
    new_edit = "! GENERATED — do not edit by hand. Edit data/rules.toml, then run:\n!   python3 tools/build.py"
    if old_edit not in strict_header:
        raise RuntimeError("strict header edit lines not found")
    strict_header = strict_header.replace(old_edit, new_edit, 1)

    # Derive Pi-hole block header template from baseline default header.
    pblock_text = (baseline_dir / "pihole" / "block.txt").read_text()
    pblock_lines = pblock_text.splitlines()
    sony_idx = next(i for i, l in enumerate(pblock_lines) if l.startswith("# ================= SONY"))
    pblock_header = "\n".join(pblock_lines[:sony_idx])
    pblock_header = pblock_header.replace("(default tier)", "({tier} tier)", 1)
    pblock_header = pblock_header.replace("# Version: " + version, "# Version: {version}", 1)
    pblock_header = pblock_header.replace("# Source: blocklist.txt", "# Source: data/rules.toml", 1)
    pblock_header = pblock_header.replace(
        "Edit blocklist.txt, then run: python3 tools/build-pihole.py",
        "Edit data/rules.toml, then run: python3 tools/build.py",
        1,
    )
    pblock_header = pblock_header.replace("variant of the blocklist.txt list", "variant of the {variant} list", 1)

    # Verify the template matches the strict baseline header after the same
    # documented edits.
    pstrict_text = (baseline_dir / "pihole" / "block-strict.txt").read_text()
    pstrict_lines = pstrict_text.splitlines()
    pstrict_sony = next(i for i, l in enumerate(pstrict_lines) if l.startswith("# ================= SONY"))
    pstrict_header = "\n".join(pstrict_lines[:pstrict_sony])
    expected_pstrict = (
        pstrict_header.replace("# Version: " + version, "# Version: {version}", 1)
        .replace("# Source: blocklist-strict.txt", "# Source: data/rules.toml", 1)
        .replace("Edit blocklist-strict.txt, then run: python3 tools/build-pihole.py", "Edit data/rules.toml, then run: python3 tools/build.py", 1)
    )
    if pblock_header.replace("{tier}", "strict").replace("{variant}", "blocklist-strict.txt") != expected_pstrict:
        raise RuntimeError("Pi-hole block header template does not match strict baseline after documented edits")

    # Derive Pi-hole allow header template.
    allow_text = (baseline_dir / "pihole" / "allow.txt").read_text()
    alines = allow_text.splitlines()
    akeep = next(i for i, l in enumerate(alines) if l.startswith("# ============= KEEP-WORKING"))
    allow_header = "\n".join(alines[:akeep])
    allow_header = allow_header.replace("# Version: " + version, "# Version: {version}", 1)
    allow_header = allow_header.replace("# Source: blocklist.txt (KEEP-WORKING exceptions)", "# Source: data/rules.toml (KEEP-WORKING exceptions)", 1)
    allow_header = allow_header.replace(
        "Run: python3 tools/build-pihole.py", "Run: python3 tools/build.py", 1
    )

    # Validate trailing comments are identical in both tiers (after legacy replacements).
    _, _, trailing_strict = parse_body(strict_lines, SONY_MARK, "strict")
    if replace_strict_comments(trailing_std) != trailing_strict:
        raise RuntimeError("standard/strict trailing comments differ after legacy replacement")
    trailing = trailing_std

    # Serialize TOML.
    lines: list[str] = []
    lines.append("schema_version = 1")
    lines.append(f"dataset_version = {toml_string(version)}")
    lines.append(f"baseline_commit = {toml_string(original_commit)}")
    lines.append(f"current_baseline_commit = {toml_string(current_commit)}")
    lines.append('title = "TV DNS Blocklist — smart-TV telemetry / ads / ACR (curated)"')
    lines.append('homepage = "https://github.com/Okazakee/tv-dns-blocklist"')
    lines.append('license = "MIT"')
    lines.append("")
    lines.append("[import_provenance]")
    lines.append('type = "legacy-import"')
    lines.append(f'ref = {toml_string("git:" + original_commit)}')
    lines.append(f'reconciliation = {toml_string("git:" + current_commit)}')
    lines.append('audit = "tests/fixtures/exception-matrix-20261231.csv"')
    lines.append('note = "Phase 0/1 migrated baseline reconciled with current main; block metadata not yet independently verified."')
    lines.append("")
    lines.append("[headers]")
    lines.append("standard = " + toml_text(std_header))
    lines.append("strict = " + toml_text(strict_header))
    lines.append("pihole_block = " + toml_text(pblock_header))
    lines.append("pihole_allow = " + toml_text(allow_header))
    lines.append("")
    lines.append("[layout]")
    lines.append("trailing_comments = " + toml_text(trailing))
    lines.append(
        "pihole_keep_summary = "
        + toml_text(
            "# ===== KEEP-WORKING EXCEPTIONS ({keep_count}) → moved to "
            "pihole/allow.txt; add it as a subscribed allowlist ====="
        )
    )
    lines.append("")

    for item in prepared:
        lines.append("[[rules]]")
        lines.append(f'id = {toml_string(item["id"])}')
        lines.append(f'order = {item["order"]}')
        lines.append(f'action = {toml_string(item["action"])}')
        lines.append(f'match = {toml_string(item["match"])}')
        lines.append(f'value = {toml_string(item["value"])}')
        tiers = item["tiers"]
        lines.append(f'tiers = [{", ".join(toml_string(t) for t in tiers)}]')
        if item.get("optional"):
            lines.append("standard_commented = true")
        if item["action"] == "allow":
            lines.append("important = true")
        lines.append(f'vendor = {toml_string(item["vendor"])}')
        lines.append(f'service = {toml_string(item["service"])}')
        lines.append(f'category = {toml_string(item["category"])}')
        lines.append(f'evidence = {toml_string(item["evidence"])}')
        lines.append(f'decision = {toml_string(item["decision"])}')
        lines.append(f'regression_risk = {toml_string(item["regression_risk"])}')
        if item.get("exception_class"):
            lines.append(f'exception_class = {toml_string(item["exception_class"])}')
        if item.get("evidence_refs"):
            lines.append("evidence_refs = [" + ", ".join(toml_string(x) for x in item["evidence_refs"]) + "]")
        if item.get("notes"):
            lines.append(f'notes = {toml_string(item["notes"])}')
        if item["comments"]:
            lines.append("comments_before = " + toml_text(item["comments"]))
        if item.get("strict_comments"):
            lines.append("strict_comments_before = " + toml_text(item["strict_comments"]))
        lines.append("")
    return "\n".join(lines).rstrip() + "\n"


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--baseline-dir", type=Path, default=Path("tests/fixtures/baseline-ff57c5f"))
    ap.add_argument("--original-baseline-commit", default="e552a9bf4f66dc6760b4ff714e9b73ec95285910")
    ap.add_argument("--current-baseline-commit", default="ff57c5f655391334a495005ff58b556f5b948b0a")
    ap.add_argument("--audit-matrix", type=Path, default=Path("tests/fixtures/exception-matrix-20261231.csv"))
    ap.add_argument("--out", type=Path, default=Path("data/rules.toml"))
    args = ap.parse_args()
    text = build_db(
        args.baseline_dir,
        args.audit_matrix,
        args.original_baseline_commit,
        args.current_baseline_commit,
    )
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(text)
    print(f"wrote {args.out} ({len(text)} bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
