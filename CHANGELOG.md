# Changelog

Releases use tags in the form `vYYYY.MM.DD`, and the same version appears in
the header of every published list. Generated files (`blocklist-strict.txt`
and `pihole/*`) are rebuilt from `blocklist.txt` with the scripts in `tools/`.

## v2027.01.01: dead-host prune

- **Pruned (default and strict):** removed
  `mistat.intl.miui.com.edgesuite.net`, NXDOMAIN on three consecutive liveness
  runs (2026-12-30, 2026-12-31, 2027-01-01; confirmed with Google DoH status 3),
  absent from every watched upstream list and never seen in the AdGuard query
  log. The parent `data.mistat.intl.miui.com` was pruned on 2026-12-31.
- **Kept as candidates:** the other 10 NXDOMAIN hosts stay (still carried
  upstream); 20 NODATA hosts stay (not proof of death).
- **Upstream review:** hagezi-pro delta +3/-1 (`ayxitirioai.shop`,
  `exchange.maleviziotis.gr`, `unllcvntubiah.site` added;
  `skyprep-filepicker-uploads.s3.amazonaws.com` dropped, never carried by us):
  generic scam/malware zones, none TV-device scoped, so no additions.
- **Querylog review (11 Dec 2026 - 1 Jan 2027):** no new device-side telemetry
  family beyond what is already blocked. VIDAA hosts still uncovered
  (`layout-ui-eu`, `ccd-az`, `voice-eu`, `delivery-ccd*`, `dualstack-common`)
  are launcher/UI, voice and app-boot paths with documented breakage risk; left
  out as before.
- Counts: default 213 blocks + 9 regex + 135 exceptions (357 rules); strict
  334 blocks + 9 regex + 135 exceptions (478 rules). Generated files rebuilt;
  validation clean (0 errors, 8 expected KEEP warnings).

## v2026.12.31: HaGeZi mirror move and dead-host prune

- **Sources:** the `hagezi/dns-blocklists` GitHub repository was removed (raw
  and API return 404 for every list). The maintained upstream is the GitLab
  mirror `gitlab.com/hagezi/mirror` (`dns-blocklists/adblock/*.txt`). Watch
  script URLs and `SOURCES.md` credits were updated. Added the ipanalytics
  Hisense/VIDAA AdGuard list to the watched sources.
- **Pruned (default and strict):** removed 2 hosts that returned NXDOMAIN on
  two consecutive liveness runs (2026-12-30 and 2026-12-31, confirmed with
  Google DoH status 3), are absent from every watched upstream list, and had
  0 hits in the AdGuard query log: `ad-eng-bl.prod.rpay.int.roku.com`,
  `data.mistat.intl.miui.com`. The other 11 NXDOMAIN hosts stay (still carried
  upstream); 20 NODATA hosts stay (not proof of death).
- **Upstream review:** hagezi-pro delta +21/-2 (21 not covered by us): generic
  ad-exchange and tracking ELB hosts (`adx-vpc-winners-*`, `jads`,
  `telemetry-collector-*`, `sas-ads-*`, `us-ad-ssp-tracker-*`) and random
  DGA-looking zones. None are TV-device scoped, so no additions.
- Counts: default 214 blocks + 9 regex + 135 exceptions (358 rules); strict
  335 blocks + 9 regex + 135 exceptions (479 rules). Generated files rebuilt;
  validation clean (0 errors, 8 expected KEEP warnings).

## v2026.12.30: pruned dead hosts

- **Pruned (default and strict):** removed 5 hosts dead on two consecutive
  liveness runs (2026-12-29 and 2026-12-30, NXDOMAIN confirmed via public DoH),
  absent from every watched upstream list and unseen in the AdGuard query
  log: `ads-portal-cdn.vidaatv.net`, `rlog_sem.vizio.com`,
  `promotions-prod.smartcasttv.com`, `digitalhomeservices.yahoo.com`,
  `beacon-partner.web.roku.com`.
- **Kept as candidates:** other NXDOMAIN hosts stay because they are still
  carried upstream (`amoeba-plus.web.roku.com`,
  `gamespromotion.samsungcloudsolution.com`, `musicid.samsungcloudsolution.com`,
  `notify.firetv.bugsnag.appstore.a2z.com`, `rdx2.nextlgsdp.com`,
  `track.sr.roku.com`, `mistat.intl.miui.com.edgesuite.net`) or are today's
  first-seen NXDOMAIN hosts. 20 NODATA hosts stayed (not proof of death).
- **Upstream review:** hagezi-pro added 4 entries, none TV-device scoped
  (`measurement.us.lg.com` is LG.com website analytics; two generic S3
  buckets; one random `.cfd` NXDOMAIN). No additions.
- Counts: default 216 blocks + 9 regex + 135 exceptions (360 rules); strict
  337 blocks + 9 regex + 135 exceptions (481 rules). Generated files rebuilt;
  validation clean (0 errors, expected KEEP warnings).

## v2026.12.29: monthly maintenance

- **Xiaomi (default):** added the HOWL ad-measurement regex
  `/^(?:ams|ind|mos|sgp)-howl\.api\.intl\.miui\.com$/` (4/4 hosts resolve;
  present in hagezi native-xiaomi and pro). Low breakage risk.
- **Optional and strict tier:** added `events.viuing.io`,
  `api.newsfeed.intl.miui.com` (Mi News risk),
  `wb-agora-hydra-crash-dumps-phoenix.s3.amazonaws.com`, `log.lscreenc.com`,
  and `log.himarket.hismarttv.com` as OPTIONAL rows only. The Hisense HiMarket
  log endpoint was added by hagezi-pro and removed again within hours, so it
  stays out of the default tier and is not re-seeded.
- **Watch and liveness:** liveness checks now distinguish NXDOMAIN (dead
  candidate) from NODATA (keep, not proof of death) and follow CNAME-only
  answers. No hosts were pruned in this run.
- **Sources:** removed THectic-NL smart-tv and acr sources from the watch
  script and `SOURCES.md` because the repository returns 404.
- Counts: default 221 blocks + 9 regex + 135 exceptions (365 rules); strict
  342 blocks + 9 regex + 135 exceptions (486 rules). Generated files rebuilt;
  validation clean (0 errors, 8 expected KEEP warnings).

## v2026.12.11: monthly maintenance and research pass

- **Fire TV (default):** added `gateway-ink.amazon.com`, Fire TV's ACR ingest
  server per the Northeastern 2026 "Watching the Watchers" study. ACR only;
  streaming is unaffected.
- **LG (default):** added `lgads.adsmeasurement.com` (LG Ads tenant on the
  shared adsmeasurement.com platform, mirroring the samsungads, vizio, and
  roku rows) and `lg-channelplus-eu-beacons.xumo.com` (LG Channels FAST
  analytics, same family as the other per-brand Xumo beacons). `lgads.tv`
  stays commented because it is a corporate site and was not observed on EU
  sets.
- **Bug fix:** the zone row `||admeasurement.com^` (no "s") blocked an
  unrelated parked domain instead of the `adsmeasurement.com` platform it was
  meant for. Removed; per-tenant rows remain because the zone is shared with
  non-TV tenants and is deliberately not blocked wholesale. Comment corrected
  to Kochava platform, not Nielsen.
- **Hisense (default):** the three `{ter,exc,policy}-jrnl-eu.vidaahub.com`
  rows are now one region-agnostic regex
  `/^(?:policy|ter|exc)-jrnl(?:-[a-z]{2})?\.vidaahub\.com$/`. Roles were
  confirmed by the November 2026 VIDAA teardown, which also confirmed
  `acr.unruly.co` and Nexxen ACR (already blocked).
- **Sources:** added hagezi `native.lgwebos`, furkan-bayrak/lg-tv-blocklist
  SAFE tier, and the Northeastern ACR blocklist to the monthly watch script
  and `SOURCES.md`.
- Counts: default 221 blocks + 8 regex + 135 exceptions (364 rules); strict
  337 blocks + 8 regex + 135 exceptions (480 rules). Generated files rebuilt;
  validation clean (0 errors, 8 expected KEEP warnings).

## v2026.11.01: monthly maintenance

- **Samsung (default):** added `dls.di.atlas.samsung.com` and
  `regi.di.atlas.samsung.com` (Device Insight data ingestion on GCP; the
  `atlas.samsung.com` apex is NODATA, so per-host rules are safe) and
  `samsung-beacons.xumo.com` (Xumo FAST beacon, matching the Hisense and Roku
  entries already in the list).
- **Xumo beacon gap closed (default):** added `vizio-`, `philips-`,
  `panasonic-`, and `android-tv-beacons.xumo.com` to their brand sections. All
  five resolve to the same beacon front-end (136.110.193.66); streaming is
  untouched.
- **Xiaomi (OPTIONAL):** `sdkconfig.xiaomi.com` and the `eu/india/intl/rus`
  variants (ad-SDK and base config) as higher-tradeoff rows. The ad-specific
  `sdkconfig.ad.*` hosts remain in the default tier.
- **Fire TV (OPTIONAL):** `ads.na.prod.channels.firetv.amazon.dev` and
  `ads.eu.prod.channels.firetv.amazon.dev` (Fire TV Channels ad delivery; FAST
  catalogue tradeoff).
- **Sources:** dropped `nextdns/native-tracking-domains` (upstream repo is
  404; its only entry, `logs.roku.com`, is already covered by the Roku
  section) from `SOURCES.md` and the monthly watch script. Liveness checks now
  use 4 workers with retries to avoid resolver rate-limit false positives.
- Counts: default 222 blocks + 7 regex + 135 exceptions (364 rules); strict
  adds 9 OPTIONAL rows (see the `tools/build-strict.py` output). Generated
  files rebuilt; validation clean.

## v2026.10.07: maintenance release

- **LG webOS Content Store fix (device-verified):** `rdx2.lgtvsdp.com`,
  `lgtvonline.lge.com`, `eic-ngfts.lge.com`, and `lgrecommends.lgappstv.com`
  moved from block rules to `$important` KEEP exceptions. On a live webOS set
  the store failed with network error `-102` while they were blocked. The wide
  `*-gfts` and `*-ngfts` workers and per-country AWS backends stay blocked.
  Because they are `$important`, the exceptions also win over other subscribed
  lists that block these hosts.
- Counts: default 215 blocks + 7 regex + 135 exceptions (357 rules); strict
  324 + 7 + 135 (466 rules). Generated files rebuilt; validation clean
  (0 errors).

## v2026.10.01: maintenance release

- **Roku:** added `||ads.rokuapi.net^` (Roku's ad API domain; currently dark,
  no A or CNAME upstream, blocked preventively like the other currently-dark
  Roku hosts).
- **Fire TV (optional, strict only):** `!||aax-ott-sdk.amazon-adsystem.amazon.com^`
  (Amazon OTT ads SDK; live-verified CNAME into the APS ad bid lake
  `s2s-iad.stv.bid-na.ads.aps.amazon-adsystem.com`). The default list is
  unchanged.
- **Docs:** the HaGeZi canary note now covers both dotted and hyphen forms of
  `h4g3z1-native*` hosts, so upstream renames do not trigger re-evaluation.
- Counts: default 219 blocks + 7 regex + 131 exceptions (357 rules); strict
  328 + 7 + 131 (466 rules). Generated files rebuilt; validation clean
  (0 errors).

## v2026.09.23: first tagged release

**Coverage:** telemetry, ads, and ACR endpoints of ten platforms, plus
broadcast and HbbTV trackers:

- **Sony BRAVIA:** `ndmdhs.com` measurement backends, Samba TV ACR,
  device-hashed ad hosts (plus a regex for future hashes), legacy ad and promo
  endpoints.
- **LG webOS:** ad servers (`lgsmartad.com`, `cjpowercast.com`,
  `smartclip.*`, `yumenetworks.com`), Alphonso ACR, CDP (`lgtvcommon.com`),
  `rdx2` telemetry, recommender and AWS backends, store beacons,
  `*-gfts`/`*-ngfts` workers.
- **Samsung Tizen:** full ACR pipeline (`samsungacr.com`, `acr0` plus regex,
  `acr-<cc>-prd`), Samsung Ads and AdGear, logs and error dumps, TV Plus
  beacons, legacy InfoLink, and third-party beacons.
- **Hisense VIDAA:** telemetry journals, monetization backends, ad hosts,
  home-screen promos, FAST beacons.
- **Vizio SmartCast:** Inscape ACR zone, ad and telemetry hosts, SmartCast ad
  subdomains (per host, so the rest of the zone stays functional).
- **Roku:** log fleet, ad framework, Roku ACR (`ravm.tv`), shared measurement
  hosts.
- **Fire TV:** device telemetry, ACR, crash reporting, third-party SDK hosts.
- **Philips:** Titan OS ad and promo surfaces, legacy Saphi and Net TV ad
  endpoints.
- **Xiaomi Mi TV:** tracking ingest, PatchWall and TV backends, GITV ad stack.
- **Panasonic VIERA:** `myhomescreen.tv` telemetry (app-start hosts excepted),
  Vindico suite.
- **Broadcast and HbbTV:** Red Button front-ends, broadcaster HbbTV services,
  audience measurement.

**Tiers:** `blocklist.txt` (default, non-breaking; device-verified on Sony and
LG, resolution-level elsewhere) and `blocklist-strict.txt` (generated; every
OPTIONAL row enabled plus extras). 131 `$important` KEEP exceptions guard
updates and OTA, app stores, DRM and playback, accounts, time sync, second
screen, and voice.

**Pi-hole support:** generated `pihole/block.txt`, `pihole/block-strict.txt`,
and `pihole/allow.txt` (the Pi-hole variant; subscribe the allowlist too,
Pi-hole v6+).

**Automation:** CI validation on every push and pull request checks rule
syntax, duplicates, block and exception collisions, KEEP-host protection, and
generated-file sync with `tools/validate.py`. Versioned list headers; sources
inventory in `SOURCES.md`.
