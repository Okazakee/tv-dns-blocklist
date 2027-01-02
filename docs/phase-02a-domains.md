# Phase 2A: conservative domains exports and manifest

## Artifacts

- `domains/blocklist.txt`: 210 safe subtree hostnames for the standard tier.
- `domains/blocklist-strict.txt`: 328 safe subtree hostnames for the strict tier.
- `exports/manifest.json`: deterministic metadata, hashes, counts, omission
  reasons and exception dependency map.

These are new opt-in artifacts. The five existing public subscription artifacts
are byte-for-byte unchanged from the Phase 0/1 closure baseline (`69a34b1`).

## Consumer contract

Each line is a lowercase hostname and means: block the hostname and every
subdomain. The artifacts are for subtree-by-default consumers only. They are not
valid for hosts files, Pi-hole plain-domain lists, AdGuard domains-only parsers,
or any exact-only consumer.

Verified consumer status is recorded in `docs/export-compatibility.md`; do not
claim support for another consumer without a concrete ingestion and matching
check.

## Selection and safety

1. Include only `block` rules with `match == "subtree"` in the target tier.
2. Compute exception dependencies symmetrically: two subtree rules intersect
   whenever either domain is equal to or a DNS-label ancestor of the other.
   Exact/subtree combinations are checked in both directions with strict DNS
   label boundaries, not textual suffix matching.
3. Omit any block rule whose scope intersects any allow rule. The current
   `myhomescreen.tv` zone is omitted because the four `mhc-*` exceptions would
   otherwise be blocked; all 135 exceptions remain intact in the native lists.
4. Omit exact-scope block rules to avoid broadening them to a subtree.
5. Omit regex rules as unsupported syntax for domains-only consumers.
6. Emit in canonical database `order`, with no comments, blanks, wildcards or
   modifiers.

Current accounting per artifact:

| Export | Included blocks | Omitted blocks | Omitted exceptions | Total tier rules |
|---|---:|---:|---:|---:|
| `domains/blocklist.txt` | 210 | 12 (1 exception-dependent, 2 exact, 9 regex) | 135 | 357 |
| `domains/blocklist-strict.txt` | 328 | 15 (1 exception-dependent, 5 exact, 9 regex) | 135 | 478 |

The manifest lists every omitted block rule with a reason
(`requires_exception`, `exact_scope_not_representable`,
`regex_not_representable`) and every non-exported exception with reason
`exceptions_not_representable`, so covered and omitted rules account for the
full tier. It also records SHA-256 hashes, dataset version, source database
hash, and consumer requirements. It has no timestamps or absolute paths.

## RethinkDNS conformance evidence

`tests/integration/rethink_conformance.py` is the reproducible, optional
integration gate. It runs actual pinned RethinkDNS ingestion and matching, not
just a parser extraction:

- `serverless-dns/blocklists` `download.py` (`d93e0b380dd74dcb7fd48d8f4525536d4cdf9c2d`)
  downloads the generated artifact from a local loopback HTTP server and
  extracts domains.
- `serverless-dns/blocklists` `src/build.js` builds the production succinct
  radix trie using pinned `@serverless-dns/trie` v0.0.14
  (`38755d3afabdf7e593dda82bcf012f36d3e5c802`).
- `serverless-dns` `BlocklistFilter` (`b0b7fe52ecc053562d1fc425f9c5c6f984d37e11`)
  with `@serverless-dns/trie` v0.0.17
  (`6a67356a6856a4173b646112fb90e763fc3156c2`) performs actual matching.

The check covers all 210 standard and all 328 strict generated domains at apex
and synthetic subdomain, DNS-label boundary false suffixes (`not<domain>` and
`<domain>.invalid`), omitted `myhomescreen.tv` and all four `mhc-*` Panasonic
hosts, omitted exact-scope rules where not covered by another rule, an omitted
regex probe, and actual generated artifact ingestion into the trie. Standard
and strict both returned zero failures. Multi-label strict cases such as the
Sony exact hosts are still blocked by separate emitted
`ssm1/ssm2/ssm3.internet.sony.tv` subtree rules, which is intentional tier
behavior; the exact rules themselves are absent and listed in the manifest.

Run it with a prepared aiohttp Python and pinned checkouts (or let it clone
pinned revisions into an empty directory):

```bash
python3 tests/integration/rethink_conformance.py \
  --upstream-dir /path/to/pinned-checkouts \
  --aiohttp-python /path/to/venv/bin/python \
  --evidence-out /tmp/rethink-conformance.json
```

## Verification and rollback

- Offline suite: `python3 -m unittest discover -s tests -v`; includes synthetic
  subtree-intersection cases (equal, either ancestor direction, siblings,
  false textual suffixes, exact/subtree both ways), plan/manifest accounting,
  deterministic builds, validation tamper checks and Phase 0/1 regression tests.
- Python 3.12 build/validation/tests are required before approval.
- Rollback is `git revert` of the Phase 2A commit; existing artifacts and URLs
  are unaffected.
- `hosts/` remains intentionally unpublished: only 2 standard / 5 strict exact
  rules exist, which is not a meaningful conservative export.
