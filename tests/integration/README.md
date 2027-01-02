# Optional engine equivalence tests

These checks are optional and are not part of the offline unit test suite.
They reproduce the Phase 0/1 semantic equivalence checks against the real
AdGuard Home and Pi-hole DNS engines in throwaway Docker containers.

## Requirements

- Docker CLI and daemon
- Network access for first-time image pull and Pi-hole initial gravity list
  (and optional default upstream bootstrap)
- Python 3.12 standard library only for the driver script

Images are pinned by digest:

- AdGuard Home: `adguard/adguardhome@sha256:e2e1b48c832f7705be915873f95de0d5114de573736441d7f2923a8a6293027c` (v0.107.80)
- Pi-hole: `pihole/pihole@sha256:dfc42061ef48df869b8ac128ff7a5d4af021d113419ac1458995f100f870d026` (FTL v6.9.1)

The script uses loopback ephemeral ports, throwaway container names with a
`tvbl-` prefix, temporary volumes and a local mock UDP upstream that answers
`203.0.113.1`. It never touches `/home/debian/services`, the production
AdGuard/Pi-hole stack, or any real DNS client traffic.

## Run

From the repository root:

```bash
python3 tests/integration/engine_equivalence.py --engine all
```

Run only one engine:

```bash
python3 tests/integration/engine_equivalence.py --engine agh
python3 tests/integration/engine_equivalence.py --engine pihole
```

Compare against the historical immutable baseline instead of the current-main
baseline:

```bash
python3 tests/integration/engine_equivalence.py \
  --engine all \
  --baseline-dir tests/fixtures/baseline-e552a9b
```

Save raw probe JSON for review:

```bash
python3 tests/integration/engine_equivalence.py \
  --engine all \
  --evidence-dir /tmp/tv-engine-evidence
```

The script exits nonzero if any baseline/generated probe mismatch occurs or if
any expected block/allow behavior is violated. It prints one summary line per
tier and `PASS`/`FAIL` at the end. Cleanup runs in `finally`; leftover
containers named `tvbl-agh-*` or `tvbl-pihole-*` can be removed with
`docker rm -f`.

## What is compared

- AdGuard Home: baseline and generated `blocklist.txt` / `blocklist-strict.txt`
  loaded as AGH user rules; every active block rule is queried at apex and a
  synthetic subdomain, every exception at apex and a synthetic subdomain, and
  every regex rule with a matching probe.
- Pi-hole: baseline and generated `pihole/block*.txt` subscribed as block lists
  and their respective `pihole/allow.txt` as a type 1 allowlist; gravity and
  antigravity domain sets are compared and the DNS engine is queried for every
  active block entry plus every exact allow entry.

## Pi-hole regex verification (Phase 2B mandatory gate)

When running `--engine pihole` or `--engine all`, the same throwaway Pi-hole
container also verifies `pihole/regex.txt` through real FTL v6.9.1:

- all 9 converted POSIX ERE patterns, each with positive, negative and boundary
  probes (54 cases total), using both `pihole-FTL -q regex-test` and real DNS
  queries through the container;
- all 135 existing allowlist entries while the regex denylist is loaded;
- a synthetic regex matching an existing allow host (`market.xiaomi.com`) to
  confirm allowlist precedence.

Results are written to `pihole-regex-evidence.json` in the evidence directory.
The container and temporary volumes are removed in `finally`; production DNS is
never touched. Details are in `docs/phase-02b-pihole-regex.md`.

The standardized offline suite (`python3 -m unittest discover -s tests -v`)
does not invoke Docker, the network or these scripts.


## RethinkDNS conformance (Phase 2A mandatory gate)

`tests/integration/rethink_conformance.py` verifies generated `domains/` artifacts
through actual pinned RethinkDNS ingestion and matching:

- `serverless-dns/blocklists` `download.py` and `src/build.js`
  (`d93e0b380dd74dcb7fd48d8f4525536d4cdf9c2d`) plus `@serverless-dns/trie`
  v0.0.14 (`38755d3afabdf7e593dda82bcf012f36d3e5c802`);
- `serverless-dns` `BlocklistFilter`
  (`b0b7fe52ecc053562d1fc425f9c5c6f984d37e11`) plus `@serverless-dns/trie`
  v0.0.17 (`6a67356a6856a4173b646112fb90e763fc3156c2`);
- pinned `lfu-cache` `41ab26202166e8a9ebee8e7d1e9da3a7293f3f5d` and
  `dns-parser` `b7d73b3d7aca64575887758cb75de599fa3e4c01`.

Requirements: git, Node.js, a Python interpreter with `aiohttp` for the
upstream `download.py`, and network only when preparing missing pinned
checkouts. The script starts a loopback HTTP server for artifact ingestion and
never touches production DNS. It exits nonzero if ingestion, trie building,
matching or any required assertion fails.

```bash
python3 tests/integration/rethink_conformance.py \
  --upstream-dir /path/to/pinned-checkouts \
  --aiohttp-python /path/to/venv/bin/python \
  --evidence-out /tmp/rethink-conformance.json
```

Alternatively omit `--upstream-dir` to clone the pinned commits into a temporary
directory. The test covers all generated domains at apex and synthetic
subdomain, DNS-label boundary cases, omitted exception-dependent zones and
protected Panasonic hosts, omitted exact/regex rules, and actual generated
artifact ingestion into the trie. It is not part of the offline unit suite.
