# TV DNS Blocklist

A curated DNS blocklist for smart-TV telemetry, advertising, and ACR (automatic
content recognition) tracking. It is designed to be non-breaking: it blocks
first-party analytics, viewing-data collection, and home-screen ad endpoints
while updates, app stores, DRM and playback, second screen, EPG, and voice
search keep working.

Two tiers ship in this repository:

- `blocklist.txt`: the default, non-breaking list. Recommended.
- `blocklist-strict.txt`: the aggressive, opt-in list with extra rules and
  optional hosts enabled.

Generated Pi-hole variants are included for setups that cannot consume full
Adblock/AdGuard rules.

## Supported platforms

- Sony BRAVIA
- LG webOS
- Samsung Tizen
- Hisense VIDAA
- Vizio SmartCast (Inscape)
- Roku
- Amazon Fire TV
- Philips (Titan OS and Net TV)
- Xiaomi Mi TV
- Panasonic VIERA

It also covers ACR partners such as Samba TV, Alphonso, Inscape, Roku ACR,
Amazon ACR, and Samsung Ads, plus broadcast and HbbTV tracking endpoints.

The list is device-verified on real Sony BRAVIA and LG webOS TVs. The other
platforms are verified at resolution level; see [Verification](#verification).

## Usage

Start with `blocklist.txt`. Choose `blocklist-strict.txt` only if you accept
degraded features such as missing notices, recommendations, store thumbnails,
or legacy services.

### AdGuard Home

Open *Filters* > *DNS blocklists* > *Add blocklist* > *Add a custom list* and
add one of these URLs:

```text
# default tier, recommended and non-breaking
https://raw.githubusercontent.com/Okazakee/tv-dns-blocklist/main/blocklist.txt

# strict tier, opt-in and may degrade features
https://raw.githubusercontent.com/Okazakee/tv-dns-blocklist/main/blocklist-strict.txt
```

### Pi-hole

Use the generated Pi-hole files. Do not use the AdGuard files in Pi-hole:
gravity only understands plain domains and `||domain^` rules, so exceptions,
`$important`, and regex rules would be ignored.

```text
# blocklist, default tier
https://raw.githubusercontent.com/Okazakee/tv-dns-blocklist/main/pihole/block.txt

# blocklist, strict tier (choose this or the default, not both)
https://raw.githubusercontent.com/Okazakee/tv-dns-blocklist/main/pihole/block-strict.txt

# allowlist, add this too (requires Pi-hole v6+)
https://raw.githubusercontent.com/Okazakee/tv-dns-blocklist/main/pihole/allow.txt
```

In *Settings* > *Lists*, add the blocklist URL as a blocklist and the allowlist
URL as an allowlist, then run `pihole -g`.

The regex rules cannot live in a subscribed Pi-hole list. Add them manually
from `pihole/regex.txt` to Pi-hole's regex denylist if you want that coverage.
The file contains 9 POSIX ERE patterns, one per line; see
[`docs/phase-02b-pihole-regex.md`](docs/phase-02b-pihole-regex.md).

### Other DNS filters

`blocklist.txt` uses Adblock/AdGuard syntax: `||domain^` blocks,
`@@...$important` exceptions, and regex rules. Use it with a filter engine
that implements the full semantics, such as AdGuard Home. Engines with partial
Adblock support should use the generated `pihole/` files instead.

### Conservative domains export

`domains/blocklist.txt` and `domains/blocklist-strict.txt` contain plain
hostnames for subtree-by-default consumers only: a plain entry must mean block
the host and all subdomains. Do not use these files in hosts-file parsers,
Pi-hole plain-domain lists, or AdGuard domains-only parsers, where plain
entries are exact. Exact-scope rules, regex rules, and exception-dependent zones
(such as `myhomescreen.tv`) are intentionally omitted. See
[`docs/phase-02a-domains.md`](docs/phase-02a-domains.md) and
[`docs/export-compatibility.md`](docs/export-compatibility.md). `exports/manifest.json`
records counts, hashes and every omission with its reason.

A hosts export is not published: only a few exact-scope rules exist, so a hosts
file would not be a meaningful representation of this list.

## What it blocks

- **Sony BRAVIA:** telemetry and config backends, Samba TV ACR, device-hashed
  ad hosts, and legacy ad and promo endpoints.
- **LG webOS:** ad servers, Alphonso ACR, the CDP tracking platform,
  telemetry uploads, per-country AWS backends, content-store beacons, and
  recommendation workers. The Content Store hosts are kept reachable.
- **Samsung Tizen:** the ACR pipeline, Samsung Ads and AdGear delivery,
  on-device logs and crash dumps, TV Plus beacons, InfoLink, and third-party
  tracking hosts.
- **Hisense VIDAA:** telemetry and diagnostic journals, monetization backends,
  ad hosts, home-screen promos, and FAST beacons.
- **Vizio SmartCast:** the Inscape ACR zone, ad and telemetry hosts, and
  SmartCast ad and telemetry subdomains, blocked per host so the rest of the
  zone stays functional.
- **Roku:** log endpoints, the ad framework, Roku ACR, and shared ad
  measurement hosts.
- **Amazon Fire TV:** device telemetry, ACR, crash reporting, and third-party
  SDK hosts. Amazon's shared ad system and undocumented hosts live in the
  optional section.
- **Philips:** Titan OS ad and promo endpoints, plus legacy Saphi and Net TV
  ad endpoints.
- **Xiaomi Mi TV:** tracking and telemetry ingest, PatchWall backends, and ad
  endpoints.
- **Panasonic VIERA:** the `myhomescreen.tv` telemetry platform (with
  app-start hosts excepted) and Vindico ad measurement hosts.
- **Broadcast and HbbTV:** Red Button front-ends, broadcaster HbbTV services,
  audience measurement (INFOnline, AT Internet, Nielsen), and connected-TV app
  telemetry.

## What never gets blocked

Updates, app installs, authentication, DRM, and playback depend on specific
hosts. They are protected with `$important` exceptions, which also take
priority over other subscribed lists that block those hosts incorrectly.

Key categories:

- **Updates and OTA:** Sony update hosts, LG software update hosts, Samsung
  OTN endpoints, Hisense update hosts, Vizio OS update hosts, Roku TV update
  hosts, Fire TV software updates, and Xiaomi OTA hosts.
- **App stores and installs:** Samsung Apps, LG app and Content Store hosts,
  Roku channels, Fire TV app store and `msh`, and Xiaomi Market.
- **Playback, DRM, and EPG:** Roku playback detail, Vizio WatchFree EPG,
  Xiaomi TV EPG, Samsung TV Plus EPG and UI images, and Widevine/PlayReady
  licence paths.
- **Accounts, time sync, second screen, voice, and boot checks:** per-brand
  endpoints plus required boot connectivity checks.

The exact list lives in the KEEP-WORKING section of `blocklist.txt`. A
commented OPTIONAL section at the bottom contains higher-tradeoff entries such
as ThinQ/IoT, Amazon's ad system, ZEASN, and legacy hosts. Uncomment those only
if you accept the consequences documented there.

## Tiers

### `blocklist.txt` (default, recommended)

Blocks telemetry, ads, and ACR while keeping updates, app stores, DRM and
playback, second screen, voice, and EPG working. This is the tier verified on
real Sony BRAVIA and LG webOS TVs.

### `blocklist-strict.txt` (opt-in)

Contains the default list plus every OPTIONAL row and extra rules: dead HbbTV
entries, measurement zones, app telemetry, generic ad networks, and
unknown-risk hosts.

Expect degraded features such as notices, ThinQ and IoT extras, store
thumbnails, recommendations, legacy services, and some app keepalives. Updates,
DRM and playback, boot connectivity, app stores, and accounts remain protected.
A list that bricks the TV is a bug, not a tier.

The strict file is generated. Edit `data/rules.toml`, then run:

```bash
python3 tools/build.py
```

CI fails if a generated file is out of sync with its source. See
[`data/schema.md`](data/schema.md) for the canonical database schema and
[`docs/phase-01-migration.md`](docs/phase-01-migration.md) for the migration
and rollback notes.

## Repository layout

```text
tv-dns-blocklist/
├── data/
│   ├── rules.toml         # canonical machine-readable rule database
│   └── schema.md          # field and validation reference
├── blocklist.txt          # default tier (generated)
├── blocklist-strict.txt   # strict tier (generated)
├── pihole/
│   ├── block.txt          # default tier, Pi-hole variant (generated)
│   ├── block-strict.txt   # strict tier, Pi-hole variant (generated)
│   ├── allow.txt          # KEEP-WORKING hosts as allowlist (generated)
│   └── regex.txt          # manual POSIX ERE denylist (generated)
├── domains/
│   ├── blocklist.txt      # conservative subtree-only default export (generated)
│   └── blocklist-strict.txt  # conservative subtree-only strict export (generated)
├── exports/
│   └── manifest.json      # deterministic hashes, counts and omissions (generated)
├── tools/
│   ├── build.py           # deterministic generator; validates before writing
│   ├── exports.py         # conservative export selection and manifest
│   ├── import_legacy.py   # one-time baseline importer (not run by CI)
│   └── validate.py        # validation, run in CI
├── tests/
│   ├── fixtures/
│   │   ├── baseline-e552a9b/       # immutable historical snapshot
│   │   ├── baseline-ff57c5f/       # current-main acceptance snapshot
│   │   └── exception-matrix-20261231.csv
│   ├── integration/       # optional engine and consumer conformance checks
│   ├── test_phase01.py    # Phase 0/1 regression and equivalence tests
│   └── test_phase02_exports.py  # Phase 2 export tests
├── docs/
│   ├── phase-01-migration.md
│   ├── phase-02a-domains.md
│   ├── phase-02b-pihole-regex.md
│   └── export-compatibility.md
├── .github/workflows/validate.yml
├── SOURCES.md             # sources and credits
├── CHANGELOG.md           # per-release changes and audit notes
├── README.md
└── LICENSE                # MIT
```

## Breakage policy

Documented breakage beats coverage.

- A host with documented breakage never enters the default list.
- If a host must stay reachable, it gets an `$important` exception.
- Anything that turns out to break gets narrowed to the exact subdomain or
  removed, with the reason documented in `data/rules.toml`.
- Higher-tradeoff entries go to the strict tier instead of the default list.

## Limitations

- Some TVs ignore DHCP DNS and use their own DoH/DoT resolvers, and some
  services use hardcoded IPs. DNS filtering cannot block those. For Tizen,
  SmartCast, and VIDAA, redirect port 53 to your DNS server on the TV VLAN and
  block 443 and 853 to public resolvers for real coverage.
- LG's OTA fallback IP `156.147.69.32:8080` cannot be blocked through DNS.
- Some zones are mixed. Never block `samsungcloudsolution.com`,
  `samsungcloudsolution.net`, `samsungqbe.com`, `samsungcloud.tv`,
  `smartcasttv.com`, `vizio.com`, `roku.com`, `vidaahub.com`, `hismarttv.com`,
  or `titanos.tv` wholesale. This breaks features such as YouTube, TV Plus,
  the app store, or SmartCast. The list blocks per host instead.
- `h4g3z1-native*` hosts under `*.web.app` appear in some public lists but are
  a false-positive canary, not trackers. Keep them out. Both dotted and hyphen
  forms stay excluded because upstream renames them occasionally.

## Verification

- **Sony BRAVIA and LG webOS (2026-09-22):** device-verified on a live AdGuard
  Home instance with real traffic. Blocked entries returned `0.0.0.0`, the
  device-hash regex matched synthetic hashes, and updates, app stores, second
  screen, and voice endpoints kept resolving and working.
- **Other brands (2026-09-23):** verified at resolution level. Every blocked
  and KEEP host resolved before enabling; all rules and exceptions parsed; zone
  safety reviewed host by host against documented breakage reports. Device
  verification on real sets is still pending, so treat these sections as
  evidence-based.
- **Strict tier (2026-09-23):** generated from the canonical rule set, checked
  for malformed rules and block/exception overlap, and load-tested in a
  throwaway AdGuard Home instance.
- **Automated:** CI runs `tools/build.py`, the unit/regression test suite, and
  `tools/validate.py` on every push and pull request. It checks rule syntax
  and normalization, duplicates, KEEP protection, database schema rules,
  deterministic regeneration, and a rule-by-rule diff of every generated file
  against the committed artifacts and the `e552a9b` baseline fixture.

Detailed per-release audit notes and host counts are in
[CHANGELOG.md](CHANGELOG.md).

## Sources

All community blocklists, investigations, vendor documents, breakage reports,
and enumeration tooling are linked in [SOURCES.md](SOURCES.md).

## License

MIT. See [LICENSE](LICENSE).
