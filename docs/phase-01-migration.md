# Phase 0/1 migration, reconciliation and rollback

## Baselines

- Original immutable historical baseline: `e552a9bf4f66dc6760b4ff714e9b73ec95285910`
  (`tests/fixtures/baseline-e552a9b/`, tag `baseline-pre-phase01`)
- Current-main acceptance baseline: `ff57c5f655391334a495005ff58b556f5b948b0a`
  (`tests/fixtures/baseline-ff57c5f/`, tag `v2027.01.01`)
- Both fixtures have `SHA256SUMS` and stay immutable.
- Current branch: `phase-01-canonical-toml` (isolated worktree; not merged or pushed)
- Scope: Phase 0 and Phase 1 only. No exception narrowing, removals, `$important`
  changes, new subscription formats, or platform integration work.

The migration was reconciled onto `ff57c5f`, which removed
`mistat.intl.miui.com.edgesuite.net` and bumped the dataset version to
`2027.01.01`. All other rules, exceptions, regexes, comments and tiers from
`e552a9b` are retained. The historical fixture remains as evidence of the
original baseline; the current fixture is the acceptance baseline.

## Behaviour preservation

Current-main baseline and generated artifacts were compared rule by rule, not
only by aggregate counts:

- Standard `blocklist.txt`: 357 active rules, byte-identical to current main.
- Strict `blocklist-strict.txt`: 478 active rules, 121 strict-only additions,
  default rules retain their relative order.
- Historical baseline counts remain covered by tests: 358 standard and 479
  strict rules, with `||mistat.intl.miui.com.edgesuite.net^` present there and
  absent from generated current artifacts.
- All 135 exceptions preserved with their exact `$important` modifiers and
  subtree/exact scopes.
- All 9 regex rules preserved verbatim.
- Pi-hole artifacts: 213 default blocks, 334 strict blocks, 135 exact allow
  entries; rule entries match current main in order and content.
- The existing validator reports 0 errors and the same 8 baseline warnings
  (four KEEP hosts under `myhomescreen.tv` in each tier).

### Intentional textual differences

Only header comment lines differ from current main. All rule/body lines are
unchanged. The diff is caused by moving generation instructions from the old
scripts to `data/rules.toml` and `tools/build.py`.

| Artifact | Line changes |
|---|---|
| `blocklist.txt` | None; byte-identical to current main |
| `blocklist-strict.txt` | `Edit blocklist.txt` to `Edit data/rules.toml`; `python3 tools/build-strict.py` to `python3 tools/build.py` |
| `pihole/block.txt` | `Source: blocklist.txt` to `Source: data/rules.toml`; `Edit blocklist.txt ... build-pihole.py` to `Edit data/rules.toml ... build.py` |
| `pihole/block-strict.txt` | `Source: blocklist-strict.txt` to `Source: data/rules.toml`; `Edit blocklist-strict.txt ... build-pihole.py` to `Edit data/rules.toml ... build.py` |
| `pihole/allow.txt` | `Source: blocklist.txt ...` to `Source: data/rules.toml ...`; `Run: python3 tools/build-pihole.py` to `Run: python3 tools/build.py` |

These are comment-only changes (two comment lines per affected file). The
regression tests normalize only these documented lines and then assert exact
byte identity with the current-main baseline fixture. No active rule, comment
rationale, section heading, or subscription metadata value changed.

## Engine-level equivalence evidence

Testing used throwaway containers on non-production loopback ports, separate
from the VPS DNS stack. The retained optional suite is
`tests/integration/engine_equivalence.py`; see `tests/integration/README.md`.
Pinned images:

- AdGuard Home: `adguard/adguardhome@sha256:e2e1b48c832f7705be915873f95de0d5114de573736441d7f2923a8a6293027c` (v0.107.80)
- Pi-hole: `pihole/pihole@sha256:dfc42061ef48df869b8ac128ff7a5d4af021d113419ac1458995f100f870d026` (FTL v6.9.1)

### AdGuard Home

- Method: loaded each baseline and generated AdGuard artifact as AGH user
  rules, then queried probe names covering every active block rule (apex plus
  synthetic subdomain for subtree rules), every exception (plus synthetic
  subdomain for subtree exceptions), and synthetic probes for every regex.
- Current-main result:
  - Standard: 357 rules, 702 probes, 0 mismatches, 0 expected violations.
  - Strict: 478 rules, 941 probes, 0 mismatches, 0 expected violations.
- Exceptions under `myhomescreen.tv` remained allowed; `myhomescreen.tv`
  subdomains remained blocked; regex probes were blocked.

### Pi-hole

- Method: subscribed baseline and generated blocklists plus their respective
  baseline/generated allowlists in `adlist` (block type 0, allow type 1), ran
  `pihole -g`, compared engine gravity and antigravity domain sets, restarted
  FTL and queried every active block rule plus exact allow entries for each
  variant.
- Current-main result:
  - Standard: gravity 213 base and 213 generated; domain sets equal;
    antigravity 135 both; 559 probes each, 0 mismatches, 0 unexpected outcomes.
  - Strict: gravity 334 base and 334 generated; domain sets equal;
    antigravity 135 both; 798 probes each, 0 mismatches, 0 unexpected outcomes.
  - Pi-hole regex rules remain absent by design (the generated list comments
    their AdGuard-only originals); this matches baseline.

## Migration procedure performed

1. Froze baseline files from `e552a9b` into `tests/fixtures/baseline-e552a9b/`.
2. Ran `python3 tools/import_legacy.py` to create `data/rules.toml`, preserving
   comments/layout and importing the 135 audit exception metadata rows.
3. Added regression tests, CI, schema docs and optional engine integration suite.
4. Removed old generator scripts to keep one source of truth.
5. Reconciled onto current main `ff57c5f`: froze `tests/fixtures/baseline-ff57c5f/`,
   updated the canonical database version and removed the pruned mistat rule,
   then regenerated all artifacts.
6. Re-ran offline tests, Python 3.12 CI-equivalent build/validation/tests and
   real engine comparisons against the current-main baseline.

`tools/import_legacy.py` defaults to the committed current-main fixture
`tests/fixtures/baseline-ff57c5f/` and `tests/fixtures/exception-matrix-20261231.csv`
and records both baseline commits; historical reproduction can pass
`--baseline-dir tests/fixtures/baseline-e552a9b`.

## Build safety and determinism

- `tools/build.py` loads and validates `data/rules.toml` before any output is
  written.
- Rendered files are written to a temporary staging tree and validated with
  `tools/validate.py`; published files are replaced only after validation.
- All temp files are prepared first and replaced transactionally with in-memory
  originals restored if a normal replacement error occurs.
- No timestamps, network access, random IDs or environment-dependent ordering
  are used. Repeated builds produce identical bytes.
- Python 3.12 execution of the full build, validation and test suite is
  documented in the final closure evidence.

## Rollback procedure

Preferred: revert the single Phase 1 commit on the branch:

```bash
git revert <phase-01-commit>
```

Equivalent manual rollback restores tracked paths to current main and removes
Phase 1-only files:

```bash
git checkout ff57c5f655391334a495005ff58b556f5b948b0a -- \
  blocklist.txt blocklist-strict.txt pihole tools README.md .github/workflows/validate.yml
rm -rf data tests docs .gitignore tools/build.py tools/import_legacy.py
git status
```

Both baseline fixtures are part of the Phase 1 commit; they remain available in
git history at `e552a9b`, `ff57c5f` and the Phase 1 commit. Existing
subscription URLs are unchanged, so reverting generated files restores previous
published content without URL changes.

## Maintenance after migration

Edit only `data/rules.toml`; run `python3 tools/build.py`, `python3 tools/validate.py`
and `python3 -m unittest discover -s tests -v`. The optional engine comparison
is documented in `tests/integration/README.md`; it is not part of the offline
unit test suite. The one-time importer is retained for reproducibility and is
not run by CI or the normal build.
