#!/usr/bin/env python3
"""Validate the TV DNS Blocklist repository. Usage: python3 tools/validate.py

Runs entirely offline; executed by CI on every push/PR
(.github/workflows/validate.yml). Checks:

  1. syntax + normalization — every active rule is a valid ||domain^ block, a
     bare exact host, a /regex/ rule or an @@...^$important exception;
     domains are lowercase, well-formed and not IP addresses
  2. no duplicate rules
  3. KEEP protection — no exception host is blocked exactly; KEEP hosts that
     sit under a broad zone block are surfaced as warnings (safe while the
     $important exception outranks plain blocks — AdGuard semantics)
  4. regex rules compile (Python re — a close match of the AdGuard subset)
  5. strict tier ⊇ default tier (blocks, regexes, exceptions) and contains no
     leftover commented OPTIONAL rows
  6. generated files (blocklist-strict.txt, pihole/*) match their sources,
     rule by rule
  7. version headers of all generated files match blocklist.txt

Exit code 0 = OK, 1 = errors (printed with file:line).
"""
from __future__ import annotations

import ipaddress
import json
import re
import sys
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DEFAULT = ROOT / "blocklist.txt"
STRICT = ROOT / "blocklist-strict.txt"
PIHOLE = ROOT / "pihole"

DOMAIN_RE = re.compile(
    r"^[a-z0-9_]([a-z0-9_-]*[a-z0-9_])?(\.[a-z0-9_]([a-z0-9_-]*[a-z0-9_])?)+$"
)
BLOCK_RE = re.compile(r"^\|\|([^|^@$/ ]+)\^$")
EXC_RE = re.compile(r"^@@(\|\|?)([^|^@$/ ]+)\^\$important$")
VERSION_RE = re.compile(r"^[!#] Version: (.+)$", re.M)

errors: list[str] = []
warnings: list[str] = []


def err(path: Path, ln: int | None, msg: str) -> None:
    errors.append(f"{path.name}:{ln}: {msg}" if ln else f"{path.name}: {msg}")


def warn(path: Path, ln: int | None, msg: str) -> None:
    warnings.append(f"{path.name}:{ln}: {msg}" if ln else f"{path.name}: {msg}")


def check_domain(path: Path, ln: int, d: str) -> bool:
    if not DOMAIN_RE.fullmatch(d):
        if d != d.lower():
            err(path, ln, f"domain not normalized (uppercase): {d!r}")
        else:
            err(path, ln, f"invalid hostname: {d!r}")
        return False
    try:
        ipaddress.ip_address(d)
        err(path, ln, f"IP address used as a domain: {d!r}")
        return False
    except ValueError:
        return True


def parse(path: Path) -> dict:
    data = {
        "block_lines": [],   # raw lines: "||d^" or bare host
        "blocks": [],        # (domain, form, line) form in {"wild", "bare"}
        "regexes": [],       # (pattern, line)
        "regex_lines": [],
        "exc_lines": [],
        "exceptions": [],    # (domain, line)
    }
    for ln, raw in enumerate(path.read_text().splitlines(), 1):
        s = raw.strip()
        if not s or s.startswith("!"):
            continue
        if s.startswith("@@"):
            m = EXC_RE.fullmatch(s)
            if not m:
                err(path, ln, f"malformed exception (want @@||domain^$important): {s!r}")
                continue
            d = m.group(2)
            if check_domain(path, ln, d):
                data["exc_lines"].append(s)
                data["exceptions"].append((d, ln))
        elif s.startswith("||"):
            m = BLOCK_RE.fullmatch(s)
            if not m:
                err(path, ln, f"malformed block rule: {s!r}")
                continue
            d = m.group(1)
            if check_domain(path, ln, d):
                data["block_lines"].append(s)
                data["blocks"].append((d, "wild", ln))
        elif s.startswith("/"):
            if len(s) < 3 or not s.endswith("/"):
                err(path, ln, f"malformed regex rule: {s!r}")
                continue
            pattern = s[1:-1]
            try:
                re.compile(pattern)
            except re.error as exc:
                err(path, ln, f"regex does not compile: {exc}")
                continue
            data["regex_lines"].append(s)
            data["regexes"].append((pattern, ln))
        else:
            if check_domain(path, ln, s):
                data["block_lines"].append(s)
                data["blocks"].append((s, "bare", ln))
    return data


def check_file(path: Path, data: dict) -> None:
    # duplicates (exact line repeated)
    counts: dict[str, list[int]] = {}
    for ln, raw in enumerate(path.read_text().splitlines(), 1):
        s = raw.strip()
        if not s or s.startswith("!"):
            continue
        counts.setdefault(s, []).append(ln)
    for rule, lns in counts.items():
        if len(lns) > 1:
            err(path, lns[0], f"duplicate rule (also lines {lns[1:]}) : {rule!r}")

    # redundant wild+bare for the same host
    wild = {d for d, f, _ in data["blocks"] if f == "wild"}
    bare = {d for d, f, _ in data["blocks"] if f == "bare"}
    for d in sorted(wild & bare):
        warn(path, None, f"covered twice: {d!r} blocked as both ||domain^ and bare host")

    # KEEP protection: no exception may be blocked exactly; a KEEP host under a
    # broad zone block is surfaced as a warning (it is safe as long as the
    # $important exception is kept — AdGuard: $important outranks plain rules;
    # Pi-hole: subscribed allowlists outrank subscribed denylists).
    for e, eln in data["exceptions"]:
        for d, form, bln in data["blocks"]:
            if e == d:
                err(path, eln, f"KEEP host {e!r} is blocked exactly by a rule with the same domain (line {bln})")
            elif form == "wild" and e.endswith("." + d):
                warn(path, eln, f"KEEP host {e!r} sits under the zone block {d!r} (line {bln}) — relies on the $important exception outranking plain blocks")
    for pattern, pln in data["regexes"]:
        rx = re.compile(pattern)
        for e, eln in data["exceptions"]:
            if rx.search(e):
                warn(path, eln, f"KEEP host {e!r} matches regex {pattern!r} (line {pln}) — relies on the $important exception outranking plain blocks")


def check_strict(default: dict, strict: dict) -> None:
    missing = (set(default["block_lines"]) | set(default["regex_lines"])) - (
        set(strict["block_lines"]) | set(strict["regex_lines"])
    )
    for rule in sorted(missing):
        err(STRICT, None, f"strict tier is missing a default-tier rule: {rule!r}")
    missing_exc = set(default["exc_lines"]) - set(strict["exc_lines"])
    for rule in sorted(missing_exc):
        err(STRICT, None, f"strict tier is missing a default-tier exception: {rule!r}")
    for ln, raw in enumerate(STRICT.read_text().splitlines(), 1):
        if re.match(r"^![|@A-Za-z0-9]", raw.strip()):
            err(STRICT, ln, f"commented OPTIONAL row still present in strict file: {raw.strip()!r}")


def parse_plain(path: Path) -> list[tuple[str, int]]:
    out = []
    for ln, raw in enumerate(path.read_text().splitlines(), 1):
        s = raw.strip()
        if not s or s.startswith("#"):
            continue
        out.append((s, ln))
    return out


def check_pihole(default: dict, strict: dict) -> None:
    # block.txt
    block = parse_plain(PIHOLE / "block.txt")
    for s, ln in block:
        if not (BLOCK_RE.fullmatch(s) or DOMAIN_RE.fullmatch(s)):
            err(PIHOLE / "block.txt", ln, f"invalid Pi-hole block entry: {s!r}")
    got = {s for s, _ in block}
    want = set(default["block_lines"])
    for s in sorted(want - got):
        err(PIHOLE / "block.txt", None, f"missing from Pi-hole blocklist: {s!r}")
    for s in sorted(got - want):
        err(PIHOLE / "block.txt", None, f"unexpected entry (not in blocklist.txt): {s!r}")

    # block-strict.txt
    block_s = parse_plain(PIHOLE / "block-strict.txt")
    for s, ln in block_s:
        if not (BLOCK_RE.fullmatch(s) or DOMAIN_RE.fullmatch(s)):
            err(PIHOLE / "block-strict.txt", ln, f"invalid Pi-hole block entry: {s!r}")
    got = {s for s, _ in block_s}
    want = set(strict["block_lines"])
    for s in sorted(want - got):
        err(PIHOLE / "block-strict.txt", None, f"missing from Pi-hole strict blocklist: {s!r}")
    for s in sorted(got - want):
        err(PIHOLE / "block-strict.txt", None, f"unexpected entry (not in blocklist-strict.txt): {s!r}")

    # allow.txt
    allow = parse_plain(PIHOLE / "allow.txt")
    for s, ln in allow:
        if not DOMAIN_RE.fullmatch(s):
            err(PIHOLE / "allow.txt", ln, f"invalid allow entry: {s!r}")
    got = {s for s, _ in allow}
    want = {d for d, _ in default["exceptions"]}
    for s in sorted(want - got):
        err(PIHOLE / "allow.txt", None, f"missing KEEP host: {s!r}")
    for s in sorted(got - want):
        err(PIHOLE / "allow.txt", None, f"unexpected allow entry (not an exception): {s!r}")


def check_versions(default_text: str) -> None:
    m = VERSION_RE.search(default_text)
    if not m:
        err(DEFAULT, None, "no '! Version:' header found")
        return
    version = m.group(1).strip()
    for path in (STRICT, PIHOLE / "block.txt", PIHOLE / "block-strict.txt", PIHOLE / "allow.txt"):
        m2 = VERSION_RE.search(path.read_text())
        if not m2:
            err(path, None, "no Version header found")
        elif m2.group(1).strip() != version:
            err(path, None, f"version {m2.group(1).strip()!r} != blocklist.txt {version!r}")


def counts_line(name: str, data: dict) -> str:
    wild = sum(1 for _, f, _ in data["blocks"] if f == "wild")
    bare = sum(1 for _, f, _ in data["blocks"] if f == "bare")
    return (
        f"{name}: {len(data['blocks'])} blocks ({wild} wild + {bare} exact) · "
        f"{len(data['regexes'])} regex · {len(data['exceptions'])} exceptions"
    )


def check_exports(root: Path, default: dict, strict: dict) -> None:
    """Validate conservative domains exports and the deterministic manifest."""
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    import exports  # noqa: PLC0415
    import build  # noqa: PLC0415

    domain_paths = {
        "domains/blocklist.txt": default["exceptions"],
        "domains/blocklist-strict.txt": strict["exceptions"],
    }
    for rel, exceptions in domain_paths.items():
        path = root / rel
        if not path.exists():
            err(path, None, "domains export missing")
            continue
        entries: list[str] = []
        for ln, raw in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            if raw != raw.strip() or not raw:
                err(path, ln, f"domains export must contain only bare hostnames: {raw!r}")
                continue
            if not DOMAIN_RE.fullmatch(raw) or raw != raw.lower():
                err(path, ln, f"invalid or non-normalized domain export entry: {raw!r}")
                continue
            entries.append(raw)
        if len(set(entries)) != len(entries):
            err(path, None, "duplicate domains export entry")
        for entry in entries:
            for exc, _ in exceptions:
                if exports.is_dns_equal_or_ancestor(entry, exc):
                    err(path, None, f"domains export entry {entry!r} blocks exception host {exc!r}")
        if not entries:
            err(path, None, "domains export is empty")

    regex_path = root / exports.PIHOLE_REGEX_PATH
    if not regex_path.exists():
        err(regex_path, None, "Pi-hole regex export missing")
    else:
        regex_lines: list[str] = []
        for ln, raw in enumerate(regex_path.read_text(encoding="utf-8").splitlines(), 1):
            if not raw or raw != raw.strip() or raw.startswith("#"):
                err(regex_path, ln, f"Pi-hole regex export must contain only patterns: {raw!r}")
                continue
            if "(?:" in raw or "(?" in raw:
                err(regex_path, ln, f"non-POSIX (? construct in Pi-hole regex: {raw!r}")
            try:
                re.compile(raw)
            except re.error as exc:
                err(regex_path, ln, f"Pi-hole regex does not compile: {exc}")
            regex_lines.append(raw)
        if len(set(regex_lines)) != len(regex_lines):
            err(regex_path, None, "duplicate Pi-hole regex pattern")
        if not regex_lines:
            err(regex_path, None, "Pi-hole regex export is empty")

    manifest_path = root / "exports" / "manifest.json"
    if not manifest_path.exists():
        err(manifest_path, None, "export manifest missing")
        return
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        err(manifest_path, None, f"manifest cannot be parsed: {exc}")
        return
    db_path = root / "data" / "rules.toml"
    if db_path.exists():
        source = manifest.get("source") or {}
        if source.get("path") != "data/rules.toml":
            err(manifest_path, None, "manifest source.path must be data/rules.toml")
        if source.get("sha256") != exports.sha256_text(db_path.read_text(encoding="utf-8")):
            err(manifest_path, None, "manifest source sha256 does not match data/rules.toml")
    exports_list = manifest.get("exports")
    if not isinstance(exports_list, list) or not exports_list:
        err(manifest_path, None, "manifest exports list missing")
        return
    by_path = {entry.get("path"): entry for entry in exports_list if isinstance(entry, dict)}
    for entry in exports_list:
        if not isinstance(entry, dict):
            continue
        rel = entry.get("path")
        if rel not in {p for p, _ in exports.DOMAIN_EXPORT_SPECS} | {exports.PIHOLE_REGEX_PATH}:
            err(manifest_path, None, f"manifest has unknown export path: {rel!r}")
            continue
        artifact = root / rel
        if artifact.exists():
            content = artifact.read_text(encoding="utf-8")
            if entry.get("sha256") != exports.sha256_text(content):
                err(manifest_path, None, f"manifest sha256 mismatch for {rel}")
            if entry.get("entry_count") != len(content.splitlines()):
                err(manifest_path, None, f"manifest entry_count mismatch for {rel}")
        else:
            err(manifest_path, None, f"manifest export artifact missing: {rel}")
    for rel, tier in exports.DOMAIN_EXPORT_SPECS:
        entry = by_path.get(rel)
        if not isinstance(entry, dict):
            err(manifest_path, None, f"manifest missing export entry for {rel}")
            continue
        if entry.get("tier") != tier or entry.get("consumer_semantics") != "subtree":
            err(manifest_path, None, f"manifest metadata mismatch for {rel}")
        accounting = entry.get("accounting") or {}
        omissions = entry.get("omissions") or {}
        blocks = omissions.get("block_rules") or []
        exceptions = omissions.get("exceptions") or []
        for omitted in blocks:
            if omitted.get("reason") not in {
                "requires_exception",
                "regex_not_representable",
                "exact_scope_not_representable",
                "unsupported_match",
            }:
                err(manifest_path, None, f"manifest omission has unknown reason for {rel}: {omitted}")
        if accounting.get("included_block_rules") != entry.get("entry_count"):
            err(manifest_path, None, f"manifest accounting included count mismatch for {rel}")
        if accounting.get("omitted_block_rules") != len(blocks):
            err(manifest_path, None, f"manifest accounting omitted block count mismatch for {rel}")
        if accounting.get("omitted_exception_rules") != len(exceptions):
            err(manifest_path, None, f"manifest accounting omitted exception count mismatch for {rel}")
        if accounting.get("balanced") is not True:
            err(manifest_path, None, f"manifest accounting not balanced for {rel}")
    regex_entry = by_path.get(exports.PIHOLE_REGEX_PATH)
    if not isinstance(regex_entry, dict):
        err(manifest_path, None, "manifest missing pihole/regex.txt entry")
    else:
        if regex_entry.get("kind") != "pihole-regex":
            err(manifest_path, None, "manifest pihole regex kind mismatch")
        regex_artifact = root / exports.PIHOLE_REGEX_PATH
        if regex_artifact.exists() and regex_entry.get("entry_count") != len(regex_artifact.read_text(encoding="utf-8").splitlines()):
            err(manifest_path, None, "manifest pihole regex entry_count mismatch")
        if regex_entry.get("accounting", {}).get("converted_regex_rules") != regex_entry.get("entry_count"):
            err(manifest_path, None, "manifest pihole regex accounting mismatch")


def check_database(root: Path) -> None:
    """Validate the canonical TOML database and its consistency with artifacts."""
    db_path = root / "data" / "rules.toml"
    if not db_path.exists():
        err(db_path, None, "canonical database missing")
        return
    try:
        with db_path.open("rb") as fh:
            db = tomllib.load(fh)
    except (OSError, tomllib.TOMLDecodeError) as exc:
        err(db_path, None, f"database cannot be parsed: {exc}")
        return
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    import build  # local import avoids a module cycle; build imports validate lazily

    db_errors = build.validate_db(db)
    for message in db_errors:
        err(db_path, None, f"database: {message}")
    if db_errors:
        return
    try:
        expected = build.render_all(db)
    except Exception as exc:  # noqa: BLE001
        err(db_path, None, f"database render failed: {exc}")
        return
    for rel, content in expected.items():
        artifact = root / rel
        if not artifact.exists():
            err(artifact, None, f"artifact missing: {rel}")
        elif artifact.read_text(encoding="utf-8") != content:
            err(artifact, None, f"artifact does not match data/rules.toml output for {rel}")


class ValidationResult:
    def __init__(self, errors: list[str], warnings: list[str], default: dict, strict: dict):
        self.errors = errors
        self.warnings = warnings
        self.default = default
        self.strict = strict

    @property
    def ok(self) -> bool:
        return not self.errors


def run_validation(root: Path | None = None, quiet: bool = False) -> ValidationResult:
    """Run all artifact checks against `root` (default: repository root).

    `quiet` suppresses the human-readable report; errors/warnings are returned.
    """
    global ROOT, DEFAULT, STRICT, PIHOLE, errors, warnings
    previous = (ROOT, DEFAULT, STRICT, PIHOLE, errors, warnings)
    try:
        if root is not None:
            ROOT = Path(root)
            DEFAULT = ROOT / "blocklist.txt"
            STRICT = ROOT / "blocklist-strict.txt"
            PIHOLE = ROOT / "pihole"
        errors = []
        warnings = []

        for path in (DEFAULT, STRICT, PIHOLE / "block.txt", PIHOLE / "block-strict.txt", PIHOLE / "allow.txt"):
            if not path.exists():
                err(path, None, "file missing")

        default = parse(DEFAULT)
        strict = parse(STRICT)
        check_file(DEFAULT, default)
        check_file(STRICT, strict)
        check_strict(default, strict)
        check_pihole(default, strict)
        check_versions(DEFAULT.read_text())
        check_exports(ROOT, default, strict)
        check_database(ROOT)

        # sanity ranges
        if len(default["blocks"]) < 100:
            warn(DEFAULT, None, f"suspiciously few block rules ({len(default['blocks'])})")
        if len(default["exceptions"]) < 50:
            warn(DEFAULT, None, f"suspiciously few exceptions ({len(default['exceptions'])})")
        if len(strict["blocks"]) < len(default["blocks"]):
            err(STRICT, None, "strict tier has fewer block rules than the default tier")

        result = ValidationResult(list(errors), list(warnings), default, strict)
        if not quiet:
            print("== TV DNS Blocklist validation ==")
            print(counts_line("default", default))
            print(counts_line("strict ", strict))
            print(
                f"pihole : block {len(parse_plain(PIHOLE / 'block.txt'))} · "
                f"block-strict {len(parse_plain(PIHOLE / 'block-strict.txt'))} · "
                f"allow {len(parse_plain(PIHOLE / 'allow.txt'))}"
            )
            for w in warnings:
                print(f"WARN  {w}")
            for e in errors:
                print(f"ERROR {e}")
            if errors:
                print(f"FAILED — {len(errors)} error(s), {len(warnings)} warning(s)")
            else:
                print(f"OK — 0 errors, {len(warnings)} warning(s)")
        return result
    finally:
        ROOT, DEFAULT, STRICT, PIHOLE, errors, warnings = previous


def main() -> int:
    result = run_validation()
    return 0 if result.ok else 1


if __name__ == "__main__":
    sys.exit(main())
