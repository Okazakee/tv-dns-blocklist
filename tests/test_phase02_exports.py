"""Phase 2A domains exports, subtree intersection and manifest tests (offline)."""
from __future__ import annotations

import copy
import hashlib
import json
import shutil
import sys
import tempfile
import tomllib
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))

import build  # noqa: E402
import exports  # noqa: E402
import validate  # noqa: E402

PHASE01_ARTIFACT_SHA256 = {
    "blocklist.txt": "b3af2406ac1fee4d74c1fe459cd1d00a6531a6950cdc7057199fd61f02a77828",
    "blocklist-strict.txt": "591dab21926ece1e97676c0cdb66781388b5ab33fb69b2900b4ee18e1942ea84",
    "pihole/block.txt": "4637b748d4a7a138475e7d6327b114e90aa87a6609383b3d91d0746d949d4872",
    "pihole/block-strict.txt": "73d6b6c5b322b6c637536cb6868fad88473c0df621bd80dbb92cd152e9220590",
    "pihole/allow.txt": "ddb93d09ad0aea2f5ea07113400cd206973d89655dd0e11d9708368ab77b731c",
}


def rule(rid: str, action: str, match: str, value: str, *, tiers=None, order=None, exc_class=None) -> dict:
    data = {
        "id": rid,
        "action": action,
        "match": match,
        "value": value,
        "tiers": tiers or ["standard", "strict"],
        "order": order if order is not None else 1,
    }
    if action == "allow":
        data["exception_class"] = exc_class or "cross_list_preventive"
    return data


def tiny_db(*rules: dict) -> dict:
    ordered = []
    for idx, r in enumerate(rules, 1):
        item = dict(r)
        item["order"] = idx
        ordered.append(item)
    return {"dataset_version": "test", "rules": ordered}


def manifest_for(db: dict) -> dict:
    rendered = exports.render_domains_exports(db)
    rendered.update(exports.render_pihole_regex(db))
    return json.loads(exports.render_manifest(db, rendered, exports.sha256_text("source")))


class TestSubtreeIntersection(unittest.TestCase):
    def test_equal_domains(self):
        self.assertTrue(exports.is_dns_equal_or_ancestor("example.com", "example.com"))
        self.assertTrue(exports.subtree_rules_intersect("example.com", "example.com"))

    def test_block_ancestor_of_exception(self):
        self.assertTrue(exports.is_dns_equal_or_ancestor("example.com", "sub.example.com"))
        self.assertTrue(exports.subtree_rules_intersect("example.com", "sub.example.com"))
        self.assertTrue(exports.subtree_rules_intersect("sub.example.com", "example.com"))

    def test_exception_ancestor_of_block(self):
        self.assertTrue(exports.is_dns_equal_or_ancestor("example.com", "deep.sub.example.com"))
        self.assertTrue(exports.subtree_rules_intersect("deep.sub.example.com", "example.com"))

    def test_unrelated_sibling_domains(self):
        self.assertFalse(exports.subtree_rules_intersect("a.example.com", "b.example.com"))
        self.assertFalse(exports.subtree_rules_intersect("example.com", "example.net"))
        self.assertFalse(exports.subtree_rules_intersect("foo.example.com", "foo.example.org"))

    def test_false_textual_suffix_without_label_boundary(self):
        self.assertFalse(exports.is_dns_equal_or_ancestor("example.com", "notexample.com"))
        self.assertFalse(exports.is_dns_equal_or_ancestor("example.com", "fooexample.com"))
        self.assertFalse(exports.is_dns_equal_or_ancestor("example.com", "example.com.evil"))
        self.assertFalse(exports.is_dns_equal_or_ancestor("ample.com", "example.com"))
        self.assertFalse(exports.subtree_rules_intersect("notexample.com", "example.com"))
        self.assertFalse(exports.subtree_rules_intersect("example.com.evil", "example.com"))

    def test_exact_subtree_combinations_both_directions(self):
        block_exact_child = rule("b1", "block", "exact", "sub.example.com")
        allow_subtree_parent = rule("a1", "allow", "subtree", "example.com")
        self.assertTrue(exports.scopes_intersect(block_exact_child, allow_subtree_parent))

        block_exact_parent = rule("b2", "block", "exact", "example.com")
        allow_subtree_child = rule("a2", "allow", "subtree", "sub.example.com")
        self.assertFalse(exports.scopes_intersect(block_exact_parent, allow_subtree_child))

        block_subtree_parent = rule("b3", "block", "subtree", "example.com")
        allow_exact_child = rule("a3", "allow", "exact", "sub.example.com")
        self.assertTrue(exports.scopes_intersect(block_subtree_parent, allow_exact_child))

        block_subtree_child = rule("b4", "block", "subtree", "sub.example.com")
        allow_exact_parent = rule("a4", "allow", "exact", "example.com")
        self.assertFalse(exports.scopes_intersect(block_subtree_child, allow_exact_parent))

        self.assertTrue(
            exports.scopes_intersect(
                rule("b5", "block", "exact", "sub.example.com"),
                rule("a5", "allow", "subtree", "sub.example.com"),
            )
        )
        self.assertTrue(
            exports.scopes_intersect(
                rule("b6", "block", "exact", "sub.example.com"),
                rule("a6", "allow", "exact", "sub.example.com"),
            )
        )
        self.assertFalse(
            exports.scopes_intersect(
                rule("b7", "block", "exact", "sub.example.com"),
                rule("a7", "allow", "exact", "other.example.com"),
            )
        )

    def test_dependency_uses_symmetric_subtree_and_ignores_suffix_collision(self):
        block = rule("b1", "block", "subtree", "example.com")
        allows = [
            rule("a1", "allow", "subtree", "sub.example.com"),
            rule("a2", "allow", "subtree", "notexample.com"),
            rule("a3", "allow", "exact", "other.example.net"),
            rule("a4", "allow", "subtree", "example.com.evil"),
        ]
        self.assertEqual(exports.requires_exceptions(block, allows), ["a1"])

    def test_exception_ancestor_omits_child_block_in_plan(self):
        db = tiny_db(
            rule("b-child", "block", "subtree", "sub.example.com"),
            rule("a-parent", "allow", "subtree", "example.com"),
        )
        plan = exports.domain_export_plan(db, "standard")
        self.assertEqual(plan["included_rules"], [])
        self.assertEqual([x["rule_id"] for x in plan["omitted_blocks"]], ["b-child"])
        self.assertEqual(plan["omitted_blocks"][0]["reason"], "requires_exception")
        self.assertEqual(plan["content"], "")

    def test_unrelated_sibling_and_boundary_not_omitted_in_plan(self):
        db = tiny_db(
            rule("b1", "block", "subtree", "a.example.com"),
            rule("b2", "block", "subtree", "example.com"),
            rule("a1", "allow", "subtree", "example.com.evil"),
            rule("a2", "allow", "subtree", "notexample.com"),
        )
        plan = exports.domain_export_plan(db, "standard")
        self.assertEqual([r["id"] for r in plan["included_rules"]], ["b1", "b2"])
        self.assertEqual(len(plan["omitted_blocks"]), 0)


class TestCurrentDomainsExports(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.db = tomllib.loads((ROOT / "data" / "rules.toml").read_text())
        cls.standard = exports.domain_export_plan(cls.db, "standard")
        cls.strict = exports.domain_export_plan(cls.db, "strict")

    def test_current_expected_counts(self):
        self.assertEqual(len(self.standard["included_rules"]), 210)
        self.assertEqual(len(self.strict["included_rules"]), 328)
        self.assertEqual(
            self.standard["accounting"],
            {
                "included_block_rules": 210,
                "omitted_block_rules": 12,
                "omitted_exception_rules": 135,
                "total_tier_rules": 357,
                "balanced": True,
            },
        )
        self.assertEqual(
            self.strict["accounting"],
            {
                "included_block_rules": 328,
                "omitted_block_rules": 15,
                "omitted_exception_rules": 135,
                "total_tier_rules": 478,
                "balanced": True,
            },
        )

    def test_omission_reasons_distinguish_scope_syntax_and_exceptions(self):
        for plan, exact_count in ((self.standard, 2), (self.strict, 5)):
            reasons: dict[str, int] = {}
            for item in plan["omitted_blocks"]:
                reasons[item["reason"]] = reasons.get(item["reason"], 0) + 1
            self.assertEqual(reasons["requires_exception"], 1)
            self.assertEqual(reasons["exact_scope_not_representable"], exact_count)
            self.assertEqual(reasons["regex_not_representable"], 9)
            self.assertEqual(sum(reasons.values()), exact_count + 10)
            self.assertTrue(all(x["reason"] == "exceptions_not_representable" for x in plan["omitted_exceptions"]))
            self.assertEqual(len(plan["omitted_exceptions"]), 135)
            self.assertEqual({x["value"] for x in plan["omitted_exceptions"]}, {r["value"] for r in self.db["rules"] if r["action"] == "allow"})

    def test_exception_dependent_zone_and_protected_hosts_omitted(self):
        for plan in (self.standard, self.strict):
            values = [r["value"] for r in plan["included_rules"]]
            self.assertNotIn("myhomescreen.tv", values)
            self.assertNotIn("mhc-ajax-eu.myhomescreen.tv", values)
            for value in values:
                for allow in self.db["rules"]:
                    if allow["action"] == "allow":
                        self.assertFalse(exports.is_dns_equal_or_ancestor(value, allow["value"]), (value, allow["value"]))
            dep = [x for x in plan["omitted_blocks"] if x["reason"] == "requires_exception"]
            self.assertEqual([x["rule_id"] for x in dep], ["block-myhomescreen-tv"])
            self.assertEqual(len(dep[0]["exception_ids"]), 4)

    def test_generated_files_match_plans(self):
        for rel, plan in (
            ("domains/blocklist.txt", self.standard),
            ("domains/blocklist-strict.txt", self.strict),
        ):
            content = (ROOT / rel).read_text()
            self.assertEqual(content, plan["content"])
            lines = content.splitlines()
            self.assertEqual(len(lines), len(plan["included_rules"]))
            self.assertTrue(all(line and line == line.strip() and line == line.lower() for line in lines))
            self.assertFalse(any(line.startswith(("!", "@@", "/", "||")) for line in lines))
            self.assertEqual([line.strip() for line in lines], [r["value"] for r in plan["included_rules"]])

    def test_existing_public_artifacts_byte_identical_to_phase01_baseline(self):
        for rel, expected in PHASE01_ARTIFACT_SHA256.items():
            got = hashlib.sha256((ROOT / rel).read_bytes()).hexdigest()
            self.assertEqual(got, expected, rel)

    def test_render_all_preserves_existing_artifacts(self):
        before = {rel: (ROOT / rel).read_text() for rel in PHASE01_ARTIFACT_SHA256}
        files = build.render_all(self.db)
        for rel, content in before.items():
            self.assertEqual(files[rel], content, rel)



class TestPiholeRegexExport(unittest.TestCase):
    EXPECTED_PATTERNS = [
        r"^ad[0-9a-f]{32}\.ssm[123]\.internet\.sony\.tv$",
        r"^[a-z0-9]{2,4}-ad-lgsmartad-com\.aws-prd\.net$",
        r"^[a-z0-9]{2,4}-info-lgsmartad-com\.aws-prd\.net$",
        r"^[a-z0-9]{2,4}-rdx2-lgtvsdp-com\.aws-prd\.net$",
        r"^acr[0-9]+\.samsungcloudsolution\.com$",
        r"^acr-[a-z0-9]{2,4}-prd\.samsungcloud\.tv$",
        r"^[a-z]pu\.samsungelectronics\.com$",
        r"^(policy|ter|exc)-jrnl(-[a-z]{2})?\.vidaahub\.com$",
        r"^(ams|ind|mos|sgp)-howl\.api\.intl\.miui\.com$",
    ]

    def test_conversion_replaces_non_capturing_groups_only(self):
        self.assertEqual(
            exports.convert_adguard_regex("/^(?:policy|ter)-jrnl(?:-[a-z]{2})?\\.example$ /".replace(" ", "")),
            "^(policy|ter)-jrnl(-[a-z]{2})?\\.example$",
        )
        self.assertEqual(exports.convert_adguard_regex("/^acr[0-9]+\\.example\\.com$/"), r"^acr[0-9]+\.example\.com$")

    def test_conversion_rejects_non_posix_constructs(self):
        for bad in (
            "/^foo(?=bar)\\.example$/",
            "/^foo(?!bar)\\.example$/",
            "/^(?<=x)foo\\.example$/",
            "/^(?P<name>foo)\\.example$/",
            r"/^foo\d+\.example$/",
            r"/^(foo)\1\.example$/",
        ):
            with self.assertRaises(ValueError, msg=bad):
                exports.convert_adguard_regex(bad)

    def test_generated_pihole_regex_matches_plan_and_explicit_patterns(self):
        db = tomllib.loads((ROOT / "data" / "rules.toml").read_text())
        plan = exports.pihole_regex_plan(db)
        self.assertEqual(len(plan["converted_rules"]), 9)
        self.assertEqual(plan["accounting"], {"converted_regex_rules": 9, "standard_regex_rules": 9, "strict_regex_rules": 9})
        self.assertEqual([x["pihole_ere"] for x in plan["converted_rules"]], self.EXPECTED_PATTERNS)
        self.assertEqual((ROOT / "pihole" / "regex.txt").read_text(), plan["content"])
        lines = (ROOT / "pihole" / "regex.txt").read_text().splitlines()
        self.assertEqual(lines, self.EXPECTED_PATTERNS)
        self.assertTrue(all(line and line == line.strip() and not line.startswith("#") for line in lines))
        self.assertFalse(any("(?:" in line or "(?" in line for line in lines))

    def test_regex_manifest_entry_is_complete(self):
        db = tomllib.loads((ROOT / "data" / "rules.toml").read_text())
        manifest = json.loads((ROOT / "exports" / "manifest.json").read_text())
        entry = {e["path"]: e for e in manifest["exports"]}["pihole/regex.txt"]
        self.assertEqual(entry["kind"], "pihole-regex")
        self.assertEqual(entry["tier"], "standard+strict")
        self.assertEqual(entry["entry_count"], 9)
        self.assertEqual(entry["sha256"], exports.sha256_text((ROOT / "pihole" / "regex.txt").read_text()))
        self.assertEqual(len(entry["converted_rules"]), 9)
        self.assertTrue(all("adguard" in x and "pihole_ere" in x for x in entry["converted_rules"]))
        self.assertEqual(entry["accounting"], exports.pihole_regex_plan(db)["accounting"])
        self.assertIn("omissions_note", entry)


class TestManifestAndValidation(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.db = tomllib.loads((ROOT / "data" / "rules.toml").read_text())
        cls.manifest = json.loads((ROOT / "exports" / "manifest.json").read_text())

    def test_manifest_is_deterministic_and_has_no_time_fields(self):
        first = build.build(apply=False)
        second = build.build(apply=False)
        self.assertEqual(first, second)
        text = first["exports/manifest.json"]
        self.assertNotIn("timestamp", text.lower())
        self.assertNotIn("generated at", text.lower())
        parsed = json.loads(text)
        self.assertEqual(parsed["schema_version"], 1)
        self.assertEqual(parsed["dataset_version"], self.db["dataset_version"])
        self.assertEqual(parsed["source"]["path"], "data/rules.toml")
        self.assertEqual(
            parsed["source"]["sha256"],
            hashlib.sha256((ROOT / "data" / "rules.toml").read_bytes()).hexdigest(),
        )

    def test_manifest_hashes_and_complete_omissions(self):
        by_path = {e["path"]: e for e in self.manifest["exports"]}
        self.assertEqual(set(by_path), {"domains/blocklist.txt", "domains/blocklist-strict.txt", "pihole/regex.txt"})
        for rel, tier in exports.DOMAIN_EXPORT_SPECS:
            entry = by_path[rel]
            plan = exports.domain_export_plan(self.db, tier)
            content = (ROOT / rel).read_text()
            self.assertEqual(entry["sha256"], exports.sha256_text(content))
            self.assertEqual(entry["entry_count"], len(content.splitlines()))
            self.assertEqual(entry["accounting"], plan["accounting"])
            self.assertEqual(entry["omissions"]["block_rules"], plan["omitted_blocks"])
            self.assertEqual(entry["omissions"]["exceptions"], plan["omitted_exceptions"])
            included_ids = {r["id"] for r in plan["included_rules"]}
            omitted_block_ids = {x["rule_id"] for x in entry["omissions"]["block_rules"]}
            omitted_exc_ids = {x["rule_id"] for x in entry["omissions"]["exceptions"]}
            tier_rules = {r["id"] for r in exports.tier_rules(self.db, tier)}
            self.assertEqual(included_ids | omitted_block_ids | omitted_exc_ids, tier_rules)
            self.assertEqual(included_ids & omitted_block_ids, set())
            self.assertEqual(included_ids & omitted_exc_ids, set())
        regex_entry = by_path["pihole/regex.txt"]
        self.assertEqual(regex_entry["entry_count"], len((ROOT / "pihole" / "regex.txt").read_text().splitlines()))
        self.assertEqual(regex_entry["sha256"], exports.sha256_text((ROOT / "pihole" / "regex.txt").read_text()))

    def test_validator_rejects_tampered_domains_and_manifest(self):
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
                "pihole/regex.txt",
                "exports/manifest.json",
                "data/rules.toml",
            ):
                (root / rel).parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(ROOT / rel, root / rel)
            domain_file = root / "domains" / "blocklist.txt"
            lines = domain_file.read_text().splitlines()
            lines[0] = "mhc-ajax-eu.myhomescreen.tv"
            domain_file.write_text("\n".join(lines) + "\n")
            result = validate.run_validation(root, quiet=True)
            self.assertTrue(any("blocks exception host" in e for e in result.errors))
            self.assertTrue(any("does not match data/rules.toml output" in e for e in result.errors))

            shutil.copy2(ROOT / "domains" / "blocklist.txt", domain_file)
            manifest = json.loads((root / "exports" / "manifest.json").read_text())
            manifest["exports"][0]["entry_count"] = 1
            (root / "exports" / "manifest.json").write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n")
            result = validate.run_validation(root, quiet=True)
            self.assertTrue(any("entry_count mismatch" in e for e in result.errors))

            shutil.copy2(ROOT / "exports" / "manifest.json", root / "exports" / "manifest.json")
            regex_file = root / "pihole" / "regex.txt"
            regex_file.write_text(regex_file.read_text() + "^extra\\.example$\n")
            result = validate.run_validation(root, quiet=True)
            self.assertTrue(any("does not match data/rules.toml output" in e for e in result.errors))

    def test_synthetic_plan_accounting_complete(self):
        db = tiny_db(
            rule("b-sub", "block", "subtree", "example.com"),
            rule("b-exact", "block", "exact", "exact.example.com"),
            rule("b-regex", "block", "regex", "/^ad[0-9]+[.]example[.]com$/"),
            rule("a-child", "allow", "subtree", "sub.example.com"),
        )
        plan = exports.domain_export_plan(db, "standard")
        self.assertTrue(plan["accounting"]["balanced"])
        self.assertEqual(plan["accounting"]["included_block_rules"], 0)
        self.assertEqual(plan["accounting"]["omitted_block_rules"], 3)
        self.assertEqual(plan["accounting"]["omitted_exception_rules"], 1)
        reasons = {x["rule_id"]: x["reason"] for x in plan["omitted_blocks"]}
        self.assertEqual(reasons["b-sub"], "requires_exception")
        self.assertEqual(reasons["b-exact"], "exact_scope_not_representable")
        self.assertEqual(reasons["b-regex"], "regex_not_representable")
        manifest = manifest_for(db)
        self.assertEqual(manifest["exports"][0]["omissions"]["exceptions"][0]["rule_id"], "a-child")


if __name__ == "__main__":
    unittest.main()
