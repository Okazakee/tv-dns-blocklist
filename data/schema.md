# Canonical rule database schema

`data/rules.toml` is the single source of truth for every published artifact.
It is read with Python 3.12's standard-library `tomllib`; no YAML parser, no
external package, no network access. The database records both the original
immutable baseline (`e552a9b`) and the current-main acceptance baseline
(`ff57c5f`); see `docs/phase-01-migration.md`.

Build and check:

```bash
python3 tools/build.py                 # validates DB, stages, validates output, atomically writes artifacts
python3 tools/validate.py             # artifact validation report
python3 -m unittest discover -s tests -v
```

Edit only `data/rules.toml`. Never hand-edit `blocklist.txt`,
`blocklist-strict.txt` or `pihole/*.txt`.

## Top level

| Key | Required | Meaning |
|---|---|---|
| `schema_version` | yes | Integer; currently `1`. |
| `dataset_version` | yes | Version string copied into generated headers. Update explicitly when publishing. |
| `baseline_commit` | yes | Original immutable historical baseline commit (`e552a9bf...`). |
| `current_baseline_commit` | yes | Current-main acceptance baseline commit (`ff57c5f...`) reconciled against the historical baseline. |
| `title`, `homepage`, `license` | yes | Subscription metadata. |
| `[import_provenance]` | yes | How the initial data was imported and reconciled. Required non-empty keys: `type`, `ref`, `reconciliation`, `audit`, `note`. Dataset-level provenance avoids duplicating the same baseline source on every rule. |
| `[headers]` | yes | Templates for `standard`, `strict`, `pihole_block`, `pihole_allow`. Placeholders: `{version}` for all; `{tier}` and `{variant}` in `pihole_block`. |
| `[layout]` | yes | `trailing_comments`: exact comment block appended after the last rule in both AdGuard files. `pihole_keep_summary`: template with `{keep_count}` for the KEEP-WORKING summary comment in Pi-hole block files. |

## Rule fields

Each rule is a `[[rules]]` table. Required fields:

| Field | Type | Meaning |
|---|---|---|
| `id` | string | Stable unique identifier. Keep it when editing metadata; do not recycle it. |
| `order` | integer | Unique deterministic sort key. Generation emits rules in ascending `order`. Migration preserves baseline file order. |
| `action` | `block` or `allow` | Rule intent. |
| `match` | `subtree`, `exact` or `regex` | Scope. `subtree` means the domain and its subdomains; `exact` means the single hostname only; `regex` means an AdGuard `/.../` regular expression. |
| `value` | string | Domain for `subtree`/`exact`; full `/pattern/` for `regex`. Must be lowercase; no IP addresses. |
| `tiers` | array | `["standard", "strict"]` for default rules, or `["strict"]` for strict-only rules. Standard rules are always in strict too. |
| `vendor` | string | Vendor/brand; `"unknown"` when not established. |
| `service` | string | Service or function description; `"unknown"` when not established. |
| `category` | string | Category; `"unknown"` when not established. |
| `evidence` | enum | `device-tested-functional`, `device-session-resolution`, `community-reported`, `project-documentation`, `assumption`, `unknown`. |
| `decision` | enum | `KEEP`, `NARROW`, `REMOVE IMPORTANT`, `REMOVE`, `NEEDS EVIDENCE`. `KEEP` means preserve current behavior pending stronger evidence; it is not confirmation of functional necessity. |
| `regression_risk` | enum | `low`, `medium`, `high`, `unknown`. |

Optional fields:

| Field | Meaning |
|---|---|
| `standard_commented = true` | Strict-only optional row: rendered as `!<rule>` in `blocklist.txt` and as an active rule in `blocklist-strict.txt`. Only valid with `tiers = ["strict"]`. |
| `important = true` | Adds `$important` to an allow rule. All imported exceptions keep this set. |
| `exception_class` | Required on allow rules: `own_block_punch`, `cross_list_observed`, `cross_list_shadow`, `cross_list_preventive`. |
| `evidence_refs` | List of non-empty strings (URLs or `test:`/`audit:` references). Required when `evidence` is not `assumption` or `unknown`. |
| `notes` | Additional rationale or audit note. Keep concise; long rationale belongs in `comments_before`. |
| `comments_before` | Exact comment and blank lines emitted immediately before the rule in both tiers. Preserves existing human-readable sections and rationale byte-for-byte. |
| `strict_comments_before` | Optional strict-only override when legacy strict generation changed comment wording; omit when identical. |
| `provenance` | Optional list of tables; each needs `type` and a non-empty `url` or `ref` (optional `retrieved`). Dataset-level import provenance covers the baseline import; add per-rule entries when verified metadata is added. |
| `platform_overrides`, `platform_override_reason`, `portable_children` | Reserved for Phase 2 exporters; validated only if present, unused by Phase 1 generation. |

### Unknown values

Phase 1 is a behavior-preserving migration. Do not invent vendor, service,
evidence, or risk information. Block rules imported from the baseline use
`vendor = "unknown"` where the section did not establish it, and
`evidence = "unknown"`, `service = "unknown"`, `category = "unknown"`,
`regression_risk = "unknown"`. Block-rule `vendor` values that were populated
during import are heuristic values derived from legacy section/comment labels;
treat them as approximate, not verified evidence. The 135 exceptions carry the
classification imported from the 2026-12-31 audit matrix. Later phases may
upgrade these values only with real evidence.

## Comment and layout preservation

`comments_before` includes all comment lines and blank lines preceding a rule.
The generator prints that text verbatim, then the rendered rule line. This is
how the migration keeps existing sections, rationale, blank spacing and
subscription metadata intact without a separate template per section.

The only intentional textual differences in generated files are documented in
`docs/phase-01-migration.md`: the source/generator path instructions and
source metadata in the strict and Pi-hole headers now point to
`data/rules.toml` and `tools/build.py` (two comment lines per affected file).

Pi-hole files are rendered directly from the rule list, not sliced from the
AdGuard text, so editing section headings in `comments_before` does not break
generation. The Pi-hole block summary uses
`layout.pihole_keep_summary`; edit that key to change the summary text.

## Validation rules enforced by `tools/build.py`

- `schema_version` and all required top-level/rule fields are present.
- IDs and `order` values are unique; unknown fields are rejected.
- Domains are lowercase, valid hostnames, not IP addresses; regexes compile.
- Tier membership is consistent; `standard_commented` only on strict-only rules.
- Allow rules keep `important = true` and a valid `exception_class`; block rules
  cannot carry allow-only fields.
- Evidence, decision and risk enums are valid; non-assumption evidence requires
  `evidence_refs`.
- Rendering is deterministic: no timestamps, random values, environment input
  or network access. Build validates in a temporary staging directory using
  `tools/validate.py` before replacing any committed artifact.
