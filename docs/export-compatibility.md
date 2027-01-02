# Export compatibility matrix

This matrix records what has actually been verified for Phase 2 artifacts. A
"verified" row requires an ingestion and matching check, not only format
inspection.

| Consumer | Plain domain semantics | Phase 2A status | Evidence / gate |
|---|---|---|---|
| RethinkDNS | subtree/wildcard trie | **VERIFIED** | Actual pinned `blocklists` download/build and `serverless-dns` `BlocklistFilter` matching; see `tests/integration/rethink_conformance.py` and `docs/phase-02a-domains.md`. Standard 210 and strict 328 artifacts tested at apex, subdomain, label boundaries and omissions. |
| Generic subtree consumer | blocks host and all subdomains | Contract only | File contract documented; no generic platform claim. |
| NextDNS | native domain entry matches host and subdomains | Not verified | No custom URL upload path; no external integration action in Phase 2. |
| Control D | custom rule matches host and subdomains | Not verified | No custom URL subscription path; no external integration action in Phase 2. |
| Pi-hole plain-domain list | plain domain is exact only | Rejected for `domains/` | Pi-hole continues using `pihole/block*.txt` with `||domain^` subtree syntax. |
| AdGuard domains-only parser | exact-scope in domains-capable contexts | Rejected for `domains/` | AdGuard continues using native `blocklist*.txt` with full semantics. |
| Hosts-file consumers | exact hostname only | Not published | Deferred: only 2 standard / 5 strict exact rules are safe; no meaningful export. |

## Pi-hole regex status

`pihole/regex.txt` is a **VERIFIED** manual POSIX ERE denylist, not a subscribed
Pi-hole list. Real Pi-hole FTL v6.9.1 testing (pinned image digest) passed all
9 patterns across 54 positive, negative and boundary cases, kept all 135
existing allowlist hosts allowed, and confirmed allowlist precedence in a
synthetic regex collision test. Details and observed differences from native
AdGuard regex behavior are in `docs/phase-02b-pihole-regex.md`.

No external issues, pull requests, curator contacts or platform submissions are
part of Phase 2.
