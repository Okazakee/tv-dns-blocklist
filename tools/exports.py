"""Conservative portable exports and deterministic manifest (stdlib only).

Renders domains-only subtree exports, the Pi-hole manual POSIX ERE regex
export and the deterministic manifest. Keep all selection logic here so build,
validation and tests share one implementation.
"""
from __future__ import annotations

import hashlib
import json
import re

DOMAIN_EXPORT_SPECS = (
    ("domains/blocklist.txt", "standard"),
    ("domains/blocklist-strict.txt", "strict"),
)
PIHOLE_REGEX_PATH = "pihole/regex.txt"


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def is_dns_equal_or_ancestor(parent: str, child: str) -> bool:
    """True when parent equals child or is a DNS-label ancestor of child.

    Uses a dot boundary, so ``example.com`` is not an ancestor of
    ``notexample.com`` and ``example.com.evil`` is not a descendant.
    """
    parent = parent.lower()
    child = child.lower()
    return child == parent or child.endswith("." + parent)


def subtree_rules_intersect(a: str, b: str) -> bool:
    """Two subtree domains intersect if either is equal to/ancestor of the other."""
    return is_dns_equal_or_ancestor(a, b) or is_dns_equal_or_ancestor(b, a)


def _regex_matches(regex_rule: dict, allow_rule: dict) -> bool:
    """Conservative overlap check for a regex block vs an allow rule.

    Regexes are unsupported in the domains export; this only determines whether
    a dependency is recorded in the manifest. Regex-vs-regex overlap is flagged
    conservatively for manual review.
    """
    if allow_rule.get("match") == "regex":
        return True
    try:
        rx = re.compile(regex_rule["value"][1:-1])
    except (KeyError, re.error):
        return True
    candidates = [allow_rule["value"]]
    if allow_rule.get("match") == "subtree":
        candidates.append("probe." + allow_rule["value"])
    return any(rx.search(candidate) for candidate in candidates)


def scopes_intersect(block_rule: dict, allow_rule: dict) -> bool:
    """Return True when a block rule's scope intersects an allow rule's scope.

    Scope intersection is symmetric for subtree/subtree rules. Exact/subtree
    combinations are checked in both directions.
    """
    bmatch = block_rule["match"]
    amatch = allow_rule["match"]
    if bmatch == "regex":
        return _regex_matches(block_rule, allow_rule)
    if amatch == "regex":
        return True
    b = block_rule["value"].lower()
    a = allow_rule["value"].lower()
    if bmatch == "subtree" and amatch == "subtree":
        return subtree_rules_intersect(b, a)
    if bmatch == "subtree" and amatch == "exact":
        # Exact allow host is inside the blocked subtree.
        return is_dns_equal_or_ancestor(b, a)
    if bmatch == "exact" and amatch == "subtree":
        # Exact block host is inside the allowed subtree.
        return is_dns_equal_or_ancestor(a, b)
    if bmatch == "exact" and amatch == "exact":
        return b == a
    return False


def requires_exceptions(block_rule: dict, allow_rules: list[dict]) -> list[str]:
    """Return IDs of allow rules whose scope intersects this block rule."""
    return [allow["id"] for allow in allow_rules if scopes_intersect(block_rule, allow)]


def tier_rules(db: dict, tier: str) -> list[dict]:
    if tier not in {"standard", "strict"}:
        raise ValueError(f"unknown tier: {tier!r}")
    return [r for r in sorted(db["rules"], key=lambda x: x["order"]) if tier in r["tiers"]]


def domain_export_plan(db: dict, tier: str) -> dict:
    """Plan one conservative domains-only subtree export for a tier."""
    rules = tier_rules(db, tier)
    blocks = [r for r in rules if r["action"] == "block"]
    allows = [r for r in rules if r["action"] == "allow"]
    included: list[dict] = []
    omitted_blocks: list[dict] = []
    for rule in blocks:
        deps = requires_exceptions(rule, allows)
        reasons: list[str] = []
        if deps:
            reasons.append("requires_exception")
        if rule["match"] == "regex":
            reasons.append("regex_not_representable")
        elif rule["match"] == "exact":
            reasons.append("exact_scope_not_representable")
        elif rule["match"] != "subtree":
            reasons.append("unsupported_match")
        if reasons:
            primary = reasons[0]
            entry = {
                "rule_id": rule["id"],
                "value": rule["value"],
                "match": rule["match"],
                "reason": primary,
            }
            if len(reasons) > 1:
                entry["reasons"] = reasons
            if deps:
                entry["exception_ids"] = deps
            omitted_blocks.append(entry)
        else:
            if rule["value"] not in {r["value"] for r in included}:
                included.append(rule)

    # A plan must never emit a block whose scope covers an exception host.
    for rule in included:
        if requires_exceptions(rule, allows):
            raise AssertionError(f"unsafe domains export rule: {rule['id']}")

    omitted_exceptions = [
        {
            "rule_id": rule["id"],
            "value": rule["value"],
            "match": rule["match"],
            "exception_class": rule.get("exception_class", "unknown"),
            "reason": "exceptions_not_representable",
        }
        for rule in allows
    ]
    content = "\n".join(rule["value"] for rule in included)
    if included:
        content += "\n"
    return {
        "tier": tier,
        "content": content,
        "included_rules": included,
        "omitted_blocks": omitted_blocks,
        "omitted_exceptions": omitted_exceptions,
        "accounting": {
            "included_block_rules": len(included),
            "omitted_block_rules": len(omitted_blocks),
            "omitted_exception_rules": len(omitted_exceptions),
            "total_tier_rules": len(rules),
            "balanced": len(included) + len(omitted_blocks) + len(omitted_exceptions) == len(rules),
        },
    }


def convert_adguard_regex(value: str) -> str:
    """Convert a /regex/ AdGuard rule to a conservative POSIX ERE pattern.

    Only the subset verified in Phase 2B is accepted: non-capturing groups are
    converted to ordinary groups; lookarounds, backreferences, named groups and
    JavaScript-only escape classes are rejected instead of silently altered.
    """
    if not (isinstance(value, str) and value.startswith("/") and value.endswith("/") and len(value) > 2):
        raise ValueError(f"invalid AdGuard regex value: {value!r}")
    body = value[1:-1]
    if re.search(r"\(\?(?!:)", body):
        raise ValueError(f"unsupported (? construct in regex: {value}")
    if re.search(r"\\[1-9]", body):
        raise ValueError(f"backreference is not POSIX ERE compatible: {value}")
    if re.search(r"\\[dDwWsSbBAzZ]", body):
        raise ValueError(f"non-POSIX escape class in regex: {value}")
    converted = body.replace("(?:", "(")
    if "(?" in converted:
        raise ValueError(f"unconverted (? construct in regex: {value}")
    try:
        re.compile(converted)
    except re.error as exc:
        raise ValueError(f"converted regex does not compile: {value}: {exc}") from exc
    return converted


def pihole_regex_plan(db: dict) -> dict:
    """Plan the Pi-hole manual POSIX ERE regex export (shared by both tiers)."""
    standard = [r for r in tier_rules(db, "standard") if r["action"] == "block" and r["match"] == "regex"]
    strict = [r for r in tier_rules(db, "strict") if r["action"] == "block" and r["match"] == "regex"]
    if [(r["id"], r["value"]) for r in standard] != [(r["id"], r["value"]) for r in strict]:
        raise ValueError("standard and strict regex rule sets differ; Phase 2B emits one shared pihole/regex.txt")
    converted = [
        {
            "rule_id": rule["id"],
            "adguard": rule["value"],
            "pihole_ere": convert_adguard_regex(rule["value"]),
        }
        for rule in standard
    ]
    content = "\n".join(item["pihole_ere"] for item in converted)
    if converted:
        content += "\n"
    return {
        "content": content,
        "converted_rules": converted,
        "accounting": {
            "converted_regex_rules": len(converted),
            "standard_regex_rules": len(standard),
            "strict_regex_rules": len(strict),
        },
    }


def render_pihole_regex(db: dict) -> dict[str, str]:
    plan = pihole_regex_plan(db)
    if not plan["converted_rules"]:
        raise ValueError("refusing to publish an empty Pi-hole regex export")
    return {PIHOLE_REGEX_PATH: plan["content"]}


def render_domains_exports(db: dict) -> dict[str, str]:
    files: dict[str, str] = {}
    for rel, tier in DOMAIN_EXPORT_SPECS:
        plan = domain_export_plan(db, tier)
        if not plan["accounting"]["balanced"]:
            raise AssertionError(f"domains export accounting mismatch for {rel}")
        files[rel] = plan["content"]
    return files


def render_manifest(db: dict, rendered: dict[str, str], source_db_sha256: str) -> str:
    """Render deterministic JSON manifest for all new exports."""
    exports = []
    for rel, tier in DOMAIN_EXPORT_SPECS:
        if rel not in rendered:
            raise KeyError(f"manifest artifact not rendered: {rel}")
        plan = domain_export_plan(db, tier)
        exports.append(
            {
                "path": rel,
                "kind": "domains",
                "tier": tier,
                "consumer_semantics": "subtree",
                "entry_count": len(plan["included_rules"]),
                "sha256": sha256_text(rendered[rel]),
                "accounting": plan["accounting"],
                "omissions": {
                    "block_rules": plan["omitted_blocks"],
                    "exceptions": plan["omitted_exceptions"],
                },
            }
        )
    regex_plan = pihole_regex_plan(db)
    if PIHOLE_REGEX_PATH not in rendered:
        raise KeyError(f"manifest artifact not rendered: {PIHOLE_REGEX_PATH}")
    exports.append(
        {
            "path": PIHOLE_REGEX_PATH,
            "kind": "pihole-regex",
            "tier": "standard+strict",
            "consumer_semantics": "manual POSIX ERE denylist; not a subscribed list",
            "entry_count": len(regex_plan["converted_rules"]),
            "sha256": sha256_text(rendered[PIHOLE_REGEX_PATH]),
            "accounting": regex_plan["accounting"],
            "converted_rules": regex_plan["converted_rules"],
            "omissions_note": "Auxiliary regex-only manual import; block and exception omissions are fully accounted in the domains export entries.",
        }
    )
    manifest = {
        "schema_version": 1,
        "dataset_version": db["dataset_version"],
        "source": {"path": "data/rules.toml", "sha256": source_db_sha256},
        "exports": exports,
        "consumer_requirements": {
            "domains": "plain domain blocks the hostname and all subdomains; exact-only parsers are not compatible",
            "pihole-regex": "manual POSIX ERE denylist; not a subscribed list",
        },
    }
    return json.dumps(manifest, indent=2, sort_keys=True) + "\n"
