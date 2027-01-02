"""Phase 0/1 migration and current-main reconciliation tests (offline, stdlib only)."""
from __future__ import annotations

import copy
import hashlib
import shutil
import sys
import tempfile
import tomllib
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))

import build  # noqa: E402
import validate  # noqa: E402

BASELINE = ROOT / "tests" / "fixtures" / "baseline-e552a9b"
BASELINE_COMMIT = "e552a9bf4f66dc6760b4ff714e9b73ec95285910"
CURRENT = ROOT / "tests" / "fixtures" / "baseline-ff57c5f"
CURRENT_COMMIT = "ff57c5f655391334a495005ff58b556f5b948b0a"
REMOVED_RULE = "||mistat.intl.miui.com.edgesuite.net^"


def active_rules(text: str) -> list[str]:
    return [line.strip() for line in text.splitlines() if line.strip() and not line.strip().startswith("!")]


def plain_entries(text: str) -> list[str]:
    return [line.strip() for line in text.splitlines() if line.strip() and not line.strip().startswith("#")]


def load_generated(rel: str) -> str:
    return (ROOT / rel).read_text()


def load_baseline(rel: str) -> str:
    return (BASELINE / rel).read_text()


def load_current(rel: str) -> str:
    return (CURRENT / rel).read_text()


def check_fixture_hashes(fixture: Path) -> None:
    expected = {}
    for line in (fixture / "SHA256SUMS").read_text().splitlines():
        digest, rel = line.split(maxsplit=1)
        expected[rel] = digest
    if len(expected) != 5:
        raise AssertionError(f"expected 5 fixture hashes in {fixture}, found {len(expected)}")
    for rel, digest in expected.items():
        got = hashlib.sha256((fixture / rel).read_bytes()).hexdigest()
        if got != digest:
            raise AssertionError(f"fixture hash mismatch: {fixture / rel}")


# Only these header-comment lines differ from the current-main baseline: the
# generator path moved from the old scripts to data/rules.toml + build.py.
HEADER_NORMALIZATION = {
    "blocklist-strict.txt": [
        (
            "! GENERATED — do not edit by hand. Edit data/rules.toml, then run:",
            "! GENERATED — do not edit by hand. Edit blocklist.txt, then run:",
        ),
        ("!   python3 tools/build.py", "!   python3 tools/build-strict.py"),
    ],
    "pihole/block.txt": [
        ("# Source: data/rules.toml", "# Source: blocklist.txt"),
        (
            "# GENERATED — do not edit. Edit data/rules.toml, then run: python3 tools/build.py",
            "# GENERATED — do not edit. Edit blocklist.txt, then run: python3 tools/build-pihole.py",
        ),
    ],
    "pihole/block-strict.txt": [
        ("# Source: data/rules.toml", "# Source: blocklist-strict.txt"),
        (
            "# GENERATED — do not edit. Edit data/rules.toml, then run: python3 tools/build.py",
            "# GENERATED — do not edit. Edit blocklist-strict.txt, then run: python3 tools/build-pihole.py",
        ),
    ],
    "pihole/allow.txt": [
        (
            "# Source: data/rules.toml (KEEP-WORKING exceptions)",
            "# Source: blocklist.txt (KEEP-WORKING exceptions)",
        ),
        (
            "# GENERATED — do not edit. Run: python3 tools/build.py",
            "# GENERATED — do not edit. Run: python3 tools/build-pihole.py",
        ),
    ],
}


class TestBaselineFreeze(unittest.TestCase):
    def test_database_declares_both_baselines(self):
        db = tomllib.loads((ROOT / "data" / "rules.toml").read_text())
        self.assertEqual(db["baseline_commit"], BASELINE_COMMIT)
        self.assertEqual(db["current_baseline_commit"], CURRENT_COMMIT)
        self.assertEqual(db["dataset_version"], "2027.01.01")
        self.assertEqual(db["import_provenance"]["ref"], f"git:{BASELINE_COMMIT}")
        self.assertEqual(db["import_provenance"]["reconciliation"], f"git:{CURRENT_COMMIT}")

    def test_historical_and_current_fixture_integrity(self):
        check_fixture_hashes(BASELINE)
        check_fixture_hashes(CURRENT)

    def test_fixture_historical_counts_retained(self):
        self.assertEqual(len(active_rules(load_baseline("blocklist.txt"))), 358)
        self.assertEqual(len(active_rules(load_baseline("blocklist-strict.txt"))), 479)
        self.assertIn(REMOVED_RULE, active_rules(load_baseline("blocklist.txt")))
        self.assertIn(REMOVED_RULE, active_rules(load_baseline("blocklist-strict.txt")))

    def test_current_main_counts(self):
        self.assertEqual(len(active_rules(load_current("blocklist.txt"))), 357)
        self.assertEqual(len(active_rules(load_current("blocklist-strict.txt"))), 478)
        self.assertNotIn(REMOVED_RULE, active_rules(load_current("blocklist.txt")))
        self.assertNotIn(REMOVED_RULE, active_rules(load_current("blocklist-strict.txt")))
        self.assertEqual(len(plain_entries(load_current("pihole/block.txt"))), 213)
        self.assertEqual(len(plain_entries(load_current("pihole/block-strict.txt"))), 334)
        self.assertEqual(len(plain_entries(load_current("pihole/allow.txt"))), 135)


class TestRuleByRuleEquivalence(unittest.TestCase):
    def test_standard_equivalence_current_main_357_rules(self):
        base = active_rules(load_current("blocklist.txt"))
        got = active_rules(load_generated("blocklist.txt"))
        self.assertEqual(len(got), 357)
        self.assertEqual(got, base)

    def test_strict_equivalence_current_main_478_rules(self):
        base = active_rules(load_current("blocklist-strict.txt"))
        got = active_rules(load_generated("blocklist-strict.txt"))
        self.assertEqual(len(got), 478)
        self.assertEqual(got, base)

    def test_reconciliation_removes_only_mistat_and_preserves_all_other_rules(self):
        for rel in ("blocklist.txt", "blocklist-strict.txt"):
            old = active_rules(load_baseline(rel))
            new = active_rules(load_current(rel))
            self.assertEqual([r for r in old if r != REMOVED_RULE], new)
            self.assertEqual(sorted(set(old) - set(new)), [REMOVED_RULE])
            self.assertEqual(sorted(set(new) - set(old)), [])
            generated = active_rules(load_generated(rel))
            self.assertNotIn(REMOVED_RULE, generated)
            self.assertTrue(set(new) <= set(generated))
            self.assertEqual(sorted(set(generated) - set(new)), [])

    def test_exceptions_preserved_with_modifiers_and_scopes(self):
        for rel in ("blocklist.txt", "blocklist-strict.txt"):
            base = [r for r in active_rules(load_current(rel)) if r.startswith("@@")]
            got = [r for r in active_rules(load_generated(rel)) if r.startswith("@@")]
            self.assertEqual(len(got), 135)
            self.assertEqual(got, base)
            self.assertTrue(all(r.endswith("$important") for r in got))
        self.assertIn("@@|lgtvsdp.com^$important", active_rules(load_generated("blocklist.txt")))

    def test_regex_preserved(self):
        for rel in ("blocklist.txt", "blocklist-strict.txt"):
            base = [r for r in active_rules(load_current(rel)) if r.startswith("/")]
            got = [r for r in active_rules(load_generated(rel)) if r.startswith("/")]
            self.assertEqual(len(got), 9)
            self.assertEqual(got, base)

    def test_strict_is_superset_and_preserves_default_order(self):
        standard = active_rules(load_generated("blocklist.txt"))
        strict = active_rules(load_generated("blocklist-strict.txt"))
        self.assertTrue(set(standard) <= set(strict))
        self.assertEqual(len(set(strict) - set(standard)), 121)
        positions = [strict.index(rule) for rule in standard if rule in strict]
        self.assertEqual(positions, sorted(positions))

    def test_pihole_artifacts_preserved(self):
        cases = {
            "pihole/block.txt": 213,
            "pihole/block-strict.txt": 334,
            "pihole/allow.txt": 135,
        }
        for rel, count in cases.items():
            base = plain_entries(load_current(rel))
            got = plain_entries(load_generated(rel))
            self.assertEqual(len(got), count, rel)
            self.assertEqual(got, base, rel)
        for rel in ("pihole/block.txt", "pihole/block-strict.txt"):
            entries = plain_entries(load_generated(rel))
            self.assertFalse(any(e.startswith("@@") for e in entries), rel)
            self.assertFalse(any(e.startswith("/") for e in entries), rel)
            self.assertNotIn(REMOVED_RULE[2:-1], entries, rel)


class TestTextualDiffAndValidation(unittest.TestCase):
    def test_standard_file_byte_identical_to_current_main(self):
        self.assertEqual(
            (ROOT / "blocklist.txt").read_bytes(),
            (CURRENT / "blocklist.txt").read_bytes(),
        )

    def test_other_artifacts_differ_only_in_documented_header_lines(self):
        for rel, replacements in HEADER_NORMALIZATION.items():
            baseline = load_current(rel)
            generated = load_generated(rel)
            self.assertNotEqual(generated, baseline, rel)
            normalized = generated
            for new, old in replacements:
                self.assertIn(new, normalized, rel)
                normalized = normalized.replace(new, old)
            self.assertEqual(normalized, baseline, rel)
            b_lines = baseline.splitlines()
            g_lines = generated.splitlines()
            self.assertEqual(len(b_lines), len(g_lines), rel)
            differing = [i for i, (a, b) in enumerate(zip(b_lines, g_lines)) if a != b]
            self.assertEqual(len(differing), 2, (rel, differing))

    def test_existing_validator_passes(self):
        result = validate.run_validation(ROOT, quiet=True)
        self.assertEqual(result.errors, [])
        self.assertEqual(len(result.warnings), 8)


class TestDatabaseSchemaAndDeterminism(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.db = tomllib.loads((ROOT / "data" / "rules.toml").read_text())

    def test_schema_validation_passes(self):
        self.assertEqual(build.validate_db(self.db), [])

    def test_rule_counts_and_tier_membership(self):
        rules = self.db["rules"]
        self.assertEqual(len(rules), 478)
        self.assertEqual(sum(1 for r in rules if "standard" in r["tiers"]), 357)
        self.assertEqual(sum(1 for r in rules if r["tiers"] == ["strict"] and r.get("standard_commented")), 94)
        self.assertEqual(sum(1 for r in rules if r["tiers"] == ["strict"] and not r.get("standard_commented")), 27)
        self.assertEqual(sum(1 for r in rules if r["action"] == "allow"), 135)
        self.assertEqual(len({r["id"] for r in rules}), 478)
        self.assertEqual(len({r["order"] for r in rules}), 478)
        self.assertTrue(all(r.get("important") is True for r in rules if r["action"] == "allow"))
        self.assertFalse(any(r["value"] == "mistat.intl.miui.com.edgesuite.net" for r in rules))

    def test_exception_classes_match_audit(self):
        counts: dict[str, int] = {}
        for rule in self.db["rules"]:
            if rule["action"] == "allow":
                counts[rule["exception_class"]] = counts.get(rule["exception_class"], 0) + 1
        self.assertEqual(
            counts,
            {
                "own_block_punch": 4,
                "cross_list_observed": 27,
                "cross_list_shadow": 2,
                "cross_list_preventive": 102,
            },
        )

    def test_unknown_fields_remain_explicit(self):
        blocks = [r for r in self.db["rules"] if r["action"] == "block"]
        self.assertTrue(any(r["evidence"] == "unknown" for r in blocks))
        self.assertTrue(any(r["vendor"] == "unknown" for r in blocks))
        self.assertTrue(all(r["regression_risk"] == "unknown" for r in blocks))

    def test_build_is_deterministic(self):
        first = build.build(apply=False)
        second = build.build(apply=False)
        self.assertEqual(first, second)
        for name, content in first.items():
            self.assertNotIn("Last modified", content, name)
            self.assertNotIn("generated at", content.lower(), name)

    def test_invalid_database_fails_without_touching_artifacts(self):
        text = (ROOT / "data" / "rules.toml").read_text()
        self.assertIn("order = 10\n", text)
        bad_text = text.replace("order = 10\n", "order = 20\n", 1)
        with tempfile.TemporaryDirectory() as td:
            db_path = Path(td) / "rules.toml"
            db_path.write_text(bad_text)
            out_root = Path(td) / "out"
            out_root.mkdir()
            with self.assertRaises(build.BuildError):
                build.build(db_path=db_path, root=out_root, apply=True)
            self.assertEqual(list(out_root.iterdir()), [])

    def test_schema_requires_import_provenance_and_platform_reason_pair(self):
        no_prov = copy.deepcopy(self.db)
        del no_prov["import_provenance"]
        self.assertTrue(any("import_provenance" in e for e in build.validate_db(no_prov)))
        bad_reason = copy.deepcopy(self.db)
        bad_reason["rules"][0]["platform_override_reason"] = "orphan"
        self.assertTrue(any("platform_override_reason requires platform_overrides" in e for e in build.validate_db(bad_reason)))
        bad_override = copy.deepcopy(self.db)
        bad_override["rules"][0]["platform_overrides"] = {"hosts": "omit"}
        self.assertTrue(any("platform_overrides requires platform_override_reason" in e for e in build.validate_db(bad_override)))

    def test_rendering_survives_comment_heading_edits(self):
        edited = copy.deepcopy(self.db)
        for rule in edited["rules"]:
            comments = rule.get("comments_before", "")
            if comments:
                rule["comments_before"] = comments.replace("SONY BRAVIA", "SONY EDITED").replace(
                    "KEEP-WORKING EXCEPTIONS", "KEEP-WORKING EDITED"
                )
            if rule.get("strict_comments_before"):
                rule["strict_comments_before"] = rule["strict_comments_before"].replace(
                    "OPTIONAL / HIGHER-TRADEOFF", "OPTIONAL EDITED"
                )
        files = build.render_all(edited)
        self.assertTrue(
            {
                "blocklist.txt",
                "blocklist-strict.txt",
                "pihole/block.txt",
                "pihole/block-strict.txt",
                "pihole/allow.txt",
                "domains/blocklist.txt",
                "domains/blocklist-strict.txt",
                "pihole/regex.txt",
                "exports/manifest.json",
            }
            <= set(files)
        )
        self.assertIn("||ndmdhs.com^", files["pihole/block.txt"])
        self.assertEqual(plain_entries(files["pihole/allow.txt"]), plain_entries(load_generated("pihole/allow.txt")))

    def test_validator_detects_artifact_database_mismatch(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            for rel in (
                "blocklist.txt",
                "blocklist-strict.txt",
                "pihole/block.txt",
                "pihole/block-strict.txt",
                "pihole/allow.txt",
                "domains/blocklist.txt",
                "domains/blocklist-strict.txt",
                "exports/manifest.json",
                "data/rules.toml",
            ):
                (root / rel).parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(ROOT / rel, root / rel)
            target = root / "blocklist.txt"
            target.write_text(target.read_text().replace("||ndmdhs.com^", "||example.com^", 1))
            result = validate.run_validation(root, quiet=True)
            self.assertTrue(any("does not match data/rules.toml output" in e for e in result.errors))

    def test_validator_does_not_leave_globals_pointing_at_staging(self):
        before = (validate.ROOT, validate.DEFAULT, validate.STRICT, validate.PIHOLE)
        result = validate.run_validation(ROOT, quiet=True)
        self.assertTrue(result.ok)
        self.assertEqual((validate.ROOT, validate.DEFAULT, validate.STRICT, validate.PIHOLE), before)


if __name__ == "__main__":
    unittest.main()
