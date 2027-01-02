#!/usr/bin/env python3
"""Deterministic generator for TV DNS Blocklist artifacts.

The single source of truth is data/rules.toml. This script validates the
database, renders every published artifact in memory, validates the rendered
tree in a temporary staging directory, and only then replaces the committed
files atomically. It is offline and uses only the Python 3.12 standard library.

Usage:
    python3 tools/build.py
"""
from __future__ import annotations

import hashlib
import ipaddress
import os
import re
import sys
import tempfile
import tomllib
from pathlib import Path

import exports as exporters

ROOT = Path(__file__).resolve().parent.parent
DB_PATH = ROOT / "data" / "rules.toml"

DOMAIN_RE = re.compile(r"^[a-z0-9_](?:[a-z0-9_.-]*[a-z0-9_])?$")
ALLOWED_ACTIONS = {"block", "allow"}
ALLOWED_MATCHES = {"subtree", "exact", "regex"}
ALLOWED_TIERS = {"standard", "strict"}
ALLOWED_EVIDENCE = {
    "device-tested-functional",
    "device-session-resolution",
    "community-reported",
    "project-documentation",
    "assumption",
    "unknown",
}
ALLOWED_DECISIONS = {"KEEP", "NARROW", "REMOVE IMPORTANT", "REMOVE", "NEEDS EVIDENCE"}
ALLOWED_EXCEPTION_CLASSES = {
    "own_block_punch",
    "cross_list_observed",
    "cross_list_shadow",
    "cross_list_preventive",
}
ALLOWED_RISKS = {"low", "medium", "high", "unknown"}

REQUIRED_RULE_FIELDS = {
    "id",
    "order",
    "action",
    "match",
    "value",
    "tiers",
    "vendor",
    "service",
    "category",
    "evidence",
    "decision",
    "regression_risk",
}
ALLOWED_RULE_FIELDS = REQUIRED_RULE_FIELDS | {
    "standard_commented",
    "important",
    "exception_class",
    "evidence_refs",
    "notes",
    "comments_before",
    "strict_comments_before",
    "provenance",
    "platform_overrides",
    "platform_override_reason",
    "portable_children",
}


class BuildError(Exception):
    """Validation or generation failure; no published artifact is replaced."""


def _err(errors: list[str], msg: str) -> None:
    errors.append(msg)


def validate_db(db: dict) -> list[str]:
    """Validate the canonical TOML database structurally and semantically."""
    errors: list[str] = []
    if db.get("schema_version") != 1:
        _err(errors, "schema_version must be 1")
    for key in ("dataset_version", "baseline_commit", "current_baseline_commit", "title", "homepage", "license"):
        if not isinstance(db.get(key), str) or not db.get(key):
            _err(errors, f"missing or empty top-level field: {key}")
    import_prov = db.get("import_provenance")
    if not isinstance(import_prov, dict):
        _err(errors, "missing [import_provenance] table")
    else:
        for key in ("type", "ref", "reconciliation", "audit", "note"):
            if not isinstance(import_prov.get(key), str) or not import_prov.get(key):
                _err(errors, f"missing or empty import_provenance.{key}")
    headers = db.get("headers")
    if not isinstance(headers, dict):
        _err(errors, "missing [headers] table")
    else:
        for key in ("standard", "strict", "pihole_block", "pihole_allow"):
            if not isinstance(headers.get(key), str) or not headers.get(key):
                _err(errors, f"missing headers.{key}")
        for key in ("standard", "strict", "pihole_block", "pihole_allow"):
            if isinstance(headers.get(key), str) and "{version}" not in headers[key]:
                _err(errors, f"headers.{key} must contain {{version}} placeholder")
        for placeholder in ("{tier}", "{variant}"):
            if isinstance(headers.get("pihole_block"), str) and placeholder not in headers["pihole_block"]:
                _err(errors, f"headers.pihole_block must contain {placeholder} placeholder")
    layout = db.get("layout")
    if not isinstance(layout, dict):
        _err(errors, "missing [layout] table")
    else:
        if not isinstance(layout.get("trailing_comments"), str):
            _err(errors, "missing layout.trailing_comments")
        keep_summary = layout.get("pihole_keep_summary")
        if not isinstance(keep_summary, str) or "{keep_count}" not in keep_summary:
            _err(errors, "layout.pihole_keep_summary must be a string containing {keep_count}")

    rules = db.get("rules")
    if not isinstance(rules, list) or not rules:
        _err(errors, "missing [[rules]] entries")
        return errors

    ids: set[str] = set()
    orders: set[int] = set()
    for index, rule in enumerate(rules, 1):
        prefix = f"rule #{index}"
        if not isinstance(rule, dict):
            _err(errors, f"{prefix}: not a table")
            continue
        if not isinstance(rule.get("id"), str) or not rule.get("id"):
            _err(errors, f"{prefix}: missing id")
        elif rule["id"] in ids:
            _err(errors, f"{prefix}: duplicate id {rule['id']}")
        else:
            ids.add(rule["id"])
            prefix = f"rule {rule['id']}"
        missing = REQUIRED_RULE_FIELDS - set(rule)
        if missing:
            _err(errors, f"{prefix}: missing fields {sorted(missing)}")
        unknown = set(rule) - ALLOWED_RULE_FIELDS
        if unknown:
            _err(errors, f"{prefix}: unknown fields {sorted(unknown)}")

        order = rule.get("order")
        if not isinstance(order, int) or isinstance(order, bool):
            _err(errors, f"{prefix}: order must be an integer")
        elif order in orders:
            _err(errors, f"{prefix}: duplicate order {order}")
        else:
            orders.add(order)

        action = rule.get("action")
        if action not in ALLOWED_ACTIONS:
            _err(errors, f"{prefix}: invalid action {action!r}")
        match = rule.get("match")
        if match not in ALLOWED_MATCHES:
            _err(errors, f"{prefix}: invalid match {match!r}")
        value = rule.get("value")
        if not isinstance(value, str) or not value:
            _err(errors, f"{prefix}: value must be a non-empty string")
        elif match == "regex":
            if not (value.startswith("/") and value.endswith("/") and len(value) > 2):
                _err(errors, f"{prefix}: regex value must be wrapped in /.../")
            else:
                try:
                    re.compile(value[1:-1])
                except re.error as exc:
                    _err(errors, f"{prefix}: invalid regex: {exc}")
        elif match in {"subtree", "exact"}:
            if not DOMAIN_RE.fullmatch(value):
                _err(errors, f"{prefix}: invalid domain {value!r}")
            else:
                try:
                    ipaddress.ip_address(value)
                except ValueError:
                    pass
                else:
                    _err(errors, f"{prefix}: domain must not be an IP address")

        tiers = rule.get("tiers")
        if not isinstance(tiers, list) or not tiers or any(t not in ALLOWED_TIERS for t in tiers):
            _err(errors, f"{prefix}: invalid tiers {tiers!r}")
        elif len(set(tiers)) != len(tiers):
            _err(errors, f"{prefix}: duplicate tiers")
        elif "standard" in tiers and "strict" not in tiers:
            _err(errors, f"{prefix}: standard rules must also be in strict")
        elif tiers not in (["standard", "strict"], ["strict"]):
            _err(errors, f"{prefix}: tiers must be ['standard','strict'] or ['strict']")

        commented = rule.get("standard_commented", False)
        if not isinstance(commented, bool):
            _err(errors, f"{prefix}: standard_commented must be boolean")
        elif commented and tiers != ["strict"]:
            _err(errors, f"{prefix}: standard_commented only valid for strict-only rules")

        if action == "allow":
            if match == "regex":
                _err(errors, f"{prefix}: allow rules cannot be regex in Phase 1")
            important = rule.get("important", False)
            if not isinstance(important, bool):
                _err(errors, f"{prefix}: important must be boolean")
            elif important is not True:
                _err(errors, f"{prefix}: existing exceptions must keep important = true")
            if rule.get("exception_class") not in ALLOWED_EXCEPTION_CLASSES:
                _err(errors, f"{prefix}: invalid or missing exception_class")
        else:
            if "exception_class" in rule:
                _err(errors, f"{prefix}: exception_class only valid on allow rules")
            if rule.get("important"):
                _err(errors, f"{prefix}: important only valid on allow rules")

        for field, allowed in (
            ("evidence", ALLOWED_EVIDENCE),
            ("decision", ALLOWED_DECISIONS),
            ("regression_risk", ALLOWED_RISKS),
        ):
            if rule.get(field) not in allowed:
                _err(errors, f"{prefix}: invalid {field} {rule.get(field)!r}")
        for field in ("vendor", "service", "category"):
            if not isinstance(rule.get(field), str) or not rule.get(field):
                _err(errors, f"{prefix}: {field} must be a non-empty string")

        refs = rule.get("evidence_refs")
        if refs is not None:
            if not isinstance(refs, list) or any(not isinstance(x, str) or not x for x in refs):
                _err(errors, f"{prefix}: evidence_refs must be a list of non-empty strings")
        if rule.get("evidence") not in ("assumption", "unknown") and not refs:
            _err(errors, f"{prefix}: non-assumption evidence requires evidence_refs")

        for field in ("comments_before", "strict_comments_before", "notes"):
            if field in rule and not isinstance(rule[field], str):
                _err(errors, f"{prefix}: {field} must be a string")
        if "provenance" in rule:
            prov = rule["provenance"]
            if not isinstance(prov, list):
                _err(errors, f"{prefix}: provenance must be a list")
            else:
                for pidx, entry in enumerate(prov, 1):
                    if not isinstance(entry, dict):
                        _err(errors, f"{prefix}: provenance[{pidx}] must be a table")
                        continue
                    if not isinstance(entry.get("type"), str) or not entry.get("type"):
                        _err(errors, f"{prefix}: provenance[{pidx}].type must be a non-empty string")
                    url = entry.get("url")
                    ref = entry.get("ref")
                    if not isinstance(url, str) and not isinstance(ref, str):
                        _err(errors, f"{prefix}: provenance[{pidx}] needs url or ref")
                    elif isinstance(url, str) and not url and not (isinstance(ref, str) and ref):
                        _err(errors, f"{prefix}: provenance[{pidx}] needs non-empty url or ref")
                    if "retrieved" in entry and not isinstance(entry["retrieved"], str):
                        _err(errors, f"{prefix}: provenance[{pidx}].retrieved must be a string")
        if "platform_overrides" in rule:
            if not isinstance(rule["platform_overrides"], dict):
                _err(errors, f"{prefix}: platform_overrides must be a table")
            elif not rule.get("platform_override_reason"):
                _err(errors, f"{prefix}: platform_overrides requires platform_override_reason")
        if "platform_override_reason" in rule:
            if "platform_overrides" not in rule:
                _err(errors, f"{prefix}: platform_override_reason requires platform_overrides")
            if not isinstance(rule["platform_override_reason"], str) or not rule["platform_override_reason"]:
                _err(errors, f"{prefix}: platform_override_reason must be a non-empty string")
        if "portable_children" in rule:
            children = rule["portable_children"]
            if not isinstance(children, list) or any(not isinstance(x, str) or not DOMAIN_RE.fullmatch(x) for x in children):
                _err(errors, f"{prefix}: portable_children must be a list of valid domains")
    return errors


def render_rule(rule: dict) -> str:
    action = rule["action"]
    match = rule["match"]
    value = rule["value"]
    if action == "block":
        if match == "subtree":
            return f"||{value}^"
        if match == "exact":
            return value
        return value
    if match == "subtree":
        body = f"@@||{value}^"
    elif match == "exact":
        body = f"@@|{value}^"
    else:
        raise BuildError("regex allow rules are not supported in Phase 1")
    if rule.get("important"):
        body += "$important"
    return body


def comments_for(rule: dict, tier: str) -> str:
    if tier == "strict" and rule.get("strict_comments_before") is not None:
        return rule["strict_comments_before"]
    return rule.get("comments_before", "")


def render_adguard(db: dict, tier: str) -> str:
    """Render blocklist.txt (standard) or blocklist-strict.txt (strict)."""
    if tier not in {"standard", "strict"}:
        raise BuildError(f"unknown tier {tier}")
    version = db["dataset_version"]
    header = db["headers"][tier].replace("{version}", version)
    out = header + ("\n\n" if tier == "standard" else "\n")

    ordered = sorted(db["rules"], key=lambda r: r["order"])
    previous_absent = False
    for rule in ordered:
        absent = rule["tiers"] == ["strict"] and not rule.get("standard_commented", False)
        if tier == "standard":
            if absent:
                continue
            comments = comments_for(rule, tier)
            if comments:
                out += comments + "\n"
            line = render_rule(rule)
            if rule.get("standard_commented"):
                line = "!" + line
            out += line + "\n"
        else:
            if absent and not previous_absent and not out.endswith("\n\n"):
                out += "\n"
            comments = comments_for(rule, tier)
            if comments:
                out += comments + "\n"
            out += render_rule(rule) + "\n"
            previous_absent = absent
    trailing = db["layout"].get("trailing_comments", "")
    if trailing:
        out += trailing + "\n"
    return out


def _transform_comment_lines(comments: str, *, summary_for_first: str | None = None) -> list[str]:
    """Convert a rule's leading comments into Pi-hole comment lines."""
    out: list[str] = []
    summary_done = summary_for_first is None
    for line in comments.split("\n") if comments else []:
        s = line.strip()
        if not s:
            out.append("")
        elif not summary_done:
            out.append(summary_for_first)
            summary_done = True
        elif s.startswith("!"):
            out.append("#" + s[1:])
        else:
            out.append(s)
    return out


def _pihole_block_body(db: dict, tier: str) -> list[str]:
    version = db["dataset_version"]
    del version  # kept for symmetry; header rendering handles the version placeholder
    ordered = sorted(db["rules"], key=lambda r: r["order"])
    include_tiers = {"standard", "strict"} if tier == "default" else {"strict"}
    keep_count = sum(1 for r in ordered if r["action"] == "allow" and set(r["tiers"]) & include_tiers)
    summary_template = db["layout"]["pihole_keep_summary"]
    summary = summary_template.replace("{keep_count}", str(keep_count))
    out: list[str] = []
    first_allow_seen = False
    previous_absent = False
    for rule in ordered:
        absent = rule["tiers"] == ["strict"] and not rule.get("standard_commented", False)
        if tier == "default" and absent:
            continue
        if tier == "strict" and absent and not previous_absent:
            if out and out[-1] != "":
                out.append("")
        comments = comments_for(rule, "standard" if tier == "default" else "strict")
        first_allow_here = rule["action"] == "allow" and not first_allow_seen
        if comments:
            out.extend(
                _transform_comment_lines(
                    comments,
                    summary_for_first=summary if first_allow_here else None,
                )
            )
        previous_absent = absent
        if rule["action"] == "allow":
            first_allow_seen = True
            continue
        if rule["match"] == "regex":
            out.append(f"# [pi-hole] AdGuard-only regex rule omitted: {render_rule(rule)}")
            continue
        line = render_rule(rule)
        if tier == "default" and rule.get("standard_commented"):
            out.append("#" + line)
        else:
            out.append(line)
    trailing = db["layout"].get("trailing_comments", "")
    if trailing:
        out.extend(_transform_comment_lines(trailing))
    return out


def render_pihole(db: dict) -> dict[str, str]:
    version = db["dataset_version"]
    out: dict[str, str] = {}
    for name, tier, variant in (
        ("pihole/block.txt", "default", "blocklist.txt"),
        ("pihole/block-strict.txt", "strict", "blocklist-strict.txt"),
    ):
        header = (
            db["headers"]["pihole_block"]
            .replace("{version}", version)
            .replace("{tier}", tier)
            .replace("{variant}", variant)
        ) + "\n"
        body_lines = _pihole_block_body(db, tier)
        out[name] = header + "\n".join(body_lines) + "\n"

    # Exact-domain allowlist for the current KEEP-WORKING exceptions.
    ordered = sorted(db["rules"], key=lambda r: r["order"])
    allow_lines: list[str] = []
    seen: set[str] = set()
    first_allow = True
    for rule in ordered:
        if rule["action"] != "allow":
            continue
        comments = comments_for(rule, "standard")
        if first_allow and comments:
            # The allowlist starts at the KEEP-WORKING heading; drop the
            # blank separator that precedes it in blocklist.txt.
            comment_lines = comments.split("\n")
            while comment_lines and not comment_lines[0].strip():
                comment_lines.pop(0)
            comments = "\n".join(comment_lines)
        if comments:
            allow_lines.extend(_transform_comment_lines(comments))
        first_allow = False
        if rule["value"] not in seen:
            seen.add(rule["value"])
            allow_lines.append(rule["value"])
    # The legacy allowlist slice ended just before the OPTIONAL heading and
    # therefore retained the blank separator line that precedes it.
    for rule in ordered:
        if rule["tiers"] == ["strict"] and rule.get("standard_commented"):
            leading = 0
            for line in rule.get("comments_before", "").split("\n"):
                if not line.strip():
                    leading += 1
                else:
                    break
            allow_lines.extend([""] * leading)
            break
    header = db["headers"]["pihole_allow"].replace("{version}", version) + "\n"
    out["pihole/allow.txt"] = header + "\n".join(allow_lines) + "\n"
    return out


def render_all(db: dict, source_db_sha256: str | None = None) -> dict[str, str]:
    standard = render_adguard(db, "standard")
    strict = render_adguard(db, "strict")
    files = {
        "blocklist.txt": standard,
        "blocklist-strict.txt": strict,
    }
    files.update(render_pihole(db))
    files.update(exporters.render_domains_exports(db))
    files.update(exporters.render_pihole_regex(db))
    if source_db_sha256 is None:
        source_db_sha256 = hashlib.sha256(DB_PATH.read_bytes()).hexdigest() if DB_PATH.exists() else ""
    files["exports/manifest.json"] = exporters.render_manifest(db, files, source_db_sha256)
    return files


def _write_temp(path: Path, content: str) -> str:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=path.name + ".", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="") as fh:
            fh.write(content)
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp_name, 0o644)
    except BaseException:
        try:
            os.unlink(tmp_name)
        except FileNotFoundError:
            pass
        raise
    return tmp_name


def replace_all(root: Path, files: dict[str, str]) -> None:
    """Replace all artifacts transactionally for ordinary errors.

    All temp files are written first. If a later replacement fails, already
    replaced files are restored from in-memory originals. This is not crash
    safe against power loss, but avoids partial updates for normal errors.
    """
    prepared: list[tuple[Path, str, str]] = []
    originals: dict[str, bytes | None] = {}
    try:
        for rel, content in files.items():
            target = root / rel
            originals[rel] = target.read_bytes() if target.exists() else None
            prepared.append((target, _write_temp(target, content), rel))
        replaced: list[str] = []
        try:
            for target, tmp_name, rel in prepared:
                os.replace(tmp_name, target)
                replaced.append(rel)
        except BaseException:
            for rel in reversed(replaced):
                target = root / rel
                original = originals[rel]
                if original is None:
                    try:
                        target.unlink()
                    except FileNotFoundError:
                        pass
                else:
                    restore_tmp = _write_temp(target, original.decode("utf-8"))
                    os.replace(restore_tmp, target)
            raise
        finally:
            for _, tmp_name, _ in prepared:
                if os.path.exists(tmp_name):
                    try:
                        os.unlink(tmp_name)
                    except FileNotFoundError:
                        pass
    finally:
        for _, tmp_name, _ in prepared:
            if os.path.exists(tmp_name):
                try:
                    os.unlink(tmp_name)
                except FileNotFoundError:
                    pass


def build(db_path: Path = DB_PATH, root: Path = ROOT, apply: bool = True) -> dict[str, str]:
    """Build all artifacts. Raises BuildError without touching files on failure."""
    try:
        db_bytes = db_path.read_bytes()
        with db_path.open("rb") as fh:
            db = tomllib.load(fh)
    except (OSError, tomllib.TOMLDecodeError) as exc:
        raise BuildError(f"cannot read database {db_path}: {exc}") from exc

    db_errors = validate_db(db)
    if db_errors:
        raise BuildError("database validation failed:\n  - " + "\n  - ".join(db_errors))

    files = render_all(db, hashlib.sha256(db_bytes).hexdigest())

    # Validate the rendered tree in a staging directory before replacing files.
    with tempfile.TemporaryDirectory(prefix="tv-dns-build-") as tmp:
        stage = Path(tmp)
        for rel, content in files.items():
            target = stage / rel
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(content, encoding="utf-8", newline="")
        # Copy the database too so validate can sanity-check the tree if needed.
        (stage / "data").mkdir(parents=True, exist_ok=True)
        (stage / "data" / "rules.toml").write_bytes(db_path.read_bytes())

        # Use the repository validator against the staged tree.
        sys.path.insert(0, str(Path(__file__).resolve().parent))
        import validate as artifact_validator  # noqa: PLC0415

        result = artifact_validator.run_validation(stage, quiet=True)
        if result.errors:
            raise BuildError(
                "generated artifacts failed validation; nothing replaced:\n  - "
                + "\n  - ".join(result.errors)
            )

    if apply:
        replace_all(root, files)
    return files


def main() -> int:
    try:
        files = build()
    except BuildError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    except Exception as exc:  # keep failures clean and non-partial
        print(f"error: unexpected build failure: {exc}", file=sys.stderr)
        return 1
    for rel, content in files.items():
        print(f"wrote {rel}: {len(content.splitlines())} lines")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
