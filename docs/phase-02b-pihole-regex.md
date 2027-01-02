# Phase 2B: Pi-hole manual POSIX ERE regex export

## Artifact

- `pihole/regex.txt`: 9 POSIX ERE patterns, one per line, LF, no comments or
  blanks. It is a manual-import auxiliary file, not a subscribed Pi-hole URL
  and not a replacement for `pihole/block*.txt` or `pihole/allow.txt`.
- `exports/manifest.json` gains a `pihole-regex` entry with hash, entry count,
  accounting and per-rule conversion details (`adguard` and `pihole_ere`).
- The five existing public artifacts remain byte-for-byte unchanged from the
  Phase 0/1 closure baseline (`69a34b1`).

The standard and strict tiers currently have the same 9 regex rules. The
exporter refuses to publish if those sets diverge in the future rather than
silently dropping or duplicating strict-only patterns.

## Conversion rules

Each canonical AdGuard rule `/pattern/` is converted as follows:

1. Strip the surrounding `/` delimiters.
2. Replace non-capturing groups `(?:...)` with ordinary POSIX ERE groups
   `(...)`. There are no backreferences, so matching semantics are preserved.
3. Reject lookaheads/lookbehinds, named groups, backreferences and
   JavaScript-only escape classes (`\d`, `\w`, `\s`, `\b`, etc.) instead of
   producing a silently different pattern.
4. Validate the converted pattern compiles, and verify it against real Pi-hole
   FTL before approval.

The 9 resulting patterns are:

```text
^ad[0-9a-f]{32}\.ssm[123]\.internet\.sony\.tv$
^[a-z0-9]{2,4}-ad-lgsmartad-com\.aws-prd\.net$
^[a-z0-9]{2,4}-info-lgsmartad-com\.aws-prd\.net$
^[a-z0-9]{2,4}-rdx2-lgtvsdp-com\.aws-prd\.net$
^acr[0-9]+\.samsungcloudsolution\.com$
^acr-[a-z0-9]{2,4}-prd\.samsungcloud\.tv$
^[a-z]pu\.samsungelectronics\.com$
^(policy|ter|exc)-jrnl(-[a-z]{2})?\.vidaahub\.com$
^(ams|ind|mos|sgp)-howl\.api\.intl\.miui\.com$
```

## Real FTL acceptance evidence

Mandatory gate run against pinned `pihole/pihole@sha256:dfc42061ef48df869b8ac128ff7a5d4af021d113419ac1458995f100f870d026`
(FTL v6.9.1) in a throwaway container with a local mock upstream:

- All 9 converted patterns tested with positive, negative and boundary probes
  through both `pihole-FTL -q regex-test` and actual DNS queries: 54 cases, 0
  failures.
- All 135 existing allowlist hosts queried while the regex denylist was loaded:
  all remained allowed, 0 failures.
- Synthetic allowlist precedence test: a temporary regex matching the existing
  allowlist host `market.xiaomi.com` was loaded; the host remained allowed,
  confirming Pi-hole allowlist precedence over regex denylist in this setup.
- The synthetic regex was removed; only the 9 public patterns remain generated.

Evidence: `phase2b-pihole-engine.log` and `pihole-regex-evidence.json` in the
Phase 2 evidence directory. The integration script prints `pihole-regex: ...`
and only exits success when all cases pass.

Run:

```bash
python3 tests/integration/engine_equivalence.py --engine pihole
```

The same run keeps the existing AdGuard/Pi-hole block/allow equivalence checks,
so Phase 2 changes are verified not to alter existing behavior.

## Observed differences from native AdGuard regex behavior

- **Syntax engine:** AdGuard rules use AdGuard/JavaScript regex with `/.../`
  delimiters and non-capturing groups; Pi-hole uses POSIX ERE and has no
  non-capturing-group syntax. Conversion removes `(?:...)` only. Lookarounds,
  backreferences and JavaScript escape classes are rejected rather than
  approximated.
- **Delivery and modifiers:** Pi-hole regexes must be imported manually; there
  is no subscribed regex URL, no `$important`, no per-rule exception syntax and
  no tier membership. The file is shared and identical for both tiers today.
- **Allowlist precedence:** in the tested FTL configuration an exact allowlist
  entry overrides a matching regex denylist rule (`market.xiaomi.com` stayed
  allowed with a synthetic matching regex). This matches the observable native
  behavior where the `$important` exception outranks a plain regex block, though
  Pi-hole has no `$important` keyword. No divergence was observed for the
  current data.
- **Boundary behavior:** all 9 patterns are anchored and FTL rejected suffix
  boundaries such as `<probe>.evilcheck.org` and `<probe>netx`. Tests avoid
  `.invalid` because FTL returns NXDOMAIN for that special-use TLD
  independently of regex state.
- **Regex test CLI vs DNS:** `pihole-FTL -q regex-test` and real DNS queries
  agreed on every positive, negative and boundary case.

## Validation and rollback

- Offline tests cover conversion, unsupported-construct rejection, exact
  pattern list, deterministic manifest entry, validator tamper detection and
  Phase 0/1/2A regression behavior.
- Validator checks `pihole/regex.txt` is non-empty, has no comments/blank
  lines, has no `(?:`/`(?` constructs, compiles, has no duplicates, and matches
  both the database render and manifest hash/count.
- Rollback is `git revert` of the Phase 2B commit; existing subscription
  artifacts and URLs are untouched.
