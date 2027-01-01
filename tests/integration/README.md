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

The standardized offline suite (`python3 -m unittest discover -s tests -v`)
does not invoke Docker, the network or these scripts.
