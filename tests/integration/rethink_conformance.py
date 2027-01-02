#!/usr/bin/env python3
"""Mandatory Phase 2A RethinkDNS end-to-end conformance check.

This optional integration script is not part of the offline unit test suite.
It verifies actual generated domains artifacts through pinned upstream RethinkDNS
ingestion and matching components:

  1. serverless-dns/blocklists `download.py` downloads the generated artifact
     from a local HTTP server and extracts domains.
  2. serverless-dns/blocklists `src/build.js` builds the production succinct
     radix trie using pinned `@serverless-dns/trie` v0.0.14.
  3. serverless-dns `BlocklistFilter` using pinned `@serverless-dns/trie`
     v0.0.17 performs actual end-to-end matching.

All upstream checkouts are pinned by commit SHA. The script never contacts the
network unless it has to clone missing pinned checkouts; it always uses local
loopback HTTP for artifact ingestion and never touches production DNS.

Requirements: git, Node.js, a Python interpreter with `aiohttp` for the
upstream `download.py` (pass --aiohttp-python with a prepared venv), and network
only for initial pinned checkout preparation.
"""
from __future__ import annotations

import argparse
import functools
import http.server
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
PINS = {
    "serverless-dns": {
        "url": "https://github.com/serverless-dns/serverless-dns.git",
        "commit": "b0b7fe52ecc053562d1fc425f9c5c6f984d37e11",
    },
    "blocklists": {
        "url": "https://github.com/serverless-dns/blocklists.git",
        "commit": "d93e0b380dd74dcb7fd48d8f4525536d4cdf9c2d",
    },
    "trie-build": {
        "url": "https://github.com/serverless-dns/trie.git",
        "commit": "38755d3afabdf7e593dda82bcf012f36d3e5c802",
    },
    "trie-match": {
        "url": "https://github.com/serverless-dns/trie.git",
        "commit": "6a67356a6856a4173b646112fb90e763fc3156c2",
    },
    "lfu-cache": {
        "url": "https://github.com/serverless-dns/lfu-cache.git",
        "commit": "41ab26202166e8a9ebee8e7d1e9da3a7293f3f5d",
    },
    "dns-parser": {
        "url": "https://github.com/serverless-dns/dns-parser.git",
        "commit": "b7d73b3d7aca64575887758cb75de599fa3e4c01",
    },
}

MATCHER = r"""
import fs from 'node:fs';
import path from 'node:path';
import { pathToFileURL } from 'node:url';

const [filterPath, ftriePath, resultDir, artifactPath, testPath] = process.argv.slice(2);
const outWrite = process.stdout.write.bind(process.stdout);
console.log = () => {};
console.info = () => {};
console.warn = () => {};
const { BlocklistFilter } = await import(pathToFileURL(filterPath).href);
const { createTrie } = await import(pathToFileURL(ftriePath).href);
const td = fs.readFileSync(path.join(resultDir, 'td.txt'));
const rd = fs.readFileSync(path.join(resultDir, 'rd.txt'));
const bc = JSON.parse(fs.readFileSync(path.join(resultDir, 'basicconfig.json'), 'utf8'));
const ft = JSON.parse(fs.readFileSync(path.join(resultDir, 'filetag.json'), 'utf8'));
const tdbuf = td.buffer.slice(td.byteOffset, td.byteOffset + td.byteLength);
const rdbuf = rd.buffer.slice(rd.byteOffset, rd.byteOffset + rd.byteLength);
const ftrie = createTrie(tdbuf, rdbuf, bc);
const blf = new BlocklistFilter();
blf.load(ftrie, ft);
const tests = JSON.parse(fs.readFileSync(testPath, 'utf8'));
const blocked = (q) => {
  const r = blf.blockstamp(q);
  return r instanceof Map && r.size > 0;
};
const failures = [];
const results = { must_block: 0, must_not_block: 0 };
for (const item of tests.must_block) {
  const ok = blocked(item.query);
  results.must_block += 1;
  if (!ok) failures.push({ kind: 'must_block', ...item });
}
for (const item of tests.must_not_block) {
  const ok = !blocked(item.query);
  results.must_not_block += 1;
  if (!ok) failures.push({ kind: 'must_not_block', ...item });
}
const filetagEntries = Object.values(ft).reduce((n, e) => n + (e.entries || 0), 0);
const out = {
  artifact: path.basename(artifactPath),
  artifact_lines: fs.readFileSync(artifactPath, 'utf8').split(/\r?\n/).filter(Boolean).length,
  trie_nodecount: bc.nodecount,
  filetag_entries: filetagEntries,
  queries: results,
  failures,
};
outWrite(JSON.stringify(out, null, 2) + '\n');
process.exit(failures.length ? 1 : 0);
"""


class QuietHandler(http.server.SimpleHTTPRequestHandler):
    def log_message(self, format, *args):  # noqa: A002
        pass


class LocalServer:
    def __init__(self, directory: Path) -> None:
        handler = functools.partial(QuietHandler, directory=str(directory))
        self.httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
        self.port = self.httpd.server_address[1]
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()

    def close(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()


def run(cmd: list[str], *, cwd: Path, env: dict | None = None, timeout: int = 180) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, cwd=cwd, env=env, capture_output=True, text=True, timeout=timeout)


def git_commit(repo: Path) -> str:
    out = run(["git", "rev-parse", "HEAD"], cwd=repo)
    if out.returncode != 0:
        raise RuntimeError(f"cannot read commit in {repo}: {out.stderr.strip()}")
    return out.stdout.strip()


def ensure_checkout(root: Path, name: str, pin: dict) -> Path:
    repo = root / name
    if not repo.exists():
        repo.mkdir(parents=True)
        for cmd in (
            ["git", "init", "-q"],
            ["git", "remote", "add", "origin", pin["url"]],
            ["git", "fetch", "-q", "--depth=1", "origin", pin["commit"]],
            ["git", "checkout", "-q", "FETCH_HEAD"],
        ):
            result = run(cmd, cwd=repo, timeout=240)
            if result.returncode != 0:
                raise RuntimeError(f"failed to prepare pinned {name}: {' '.join(cmd)}\n{result.stderr}")
    commit = git_commit(repo)
    if commit != pin["commit"]:
        raise RuntimeError(f"{name} revision mismatch: got {commit}, pinned {pin['commit']}")
    return repo


def ensure_symlink(link: Path, target: Path) -> None:
    link.parent.mkdir(parents=True, exist_ok=True)
    if link.is_symlink():
        if link.resolve() == target.resolve():
            return
        link.unlink()
    elif link.exists():
        raise RuntimeError(f"unexpected non-symlink path: {link}")
    link.symlink_to(target.resolve())


def setup_upstream(root: Path) -> dict[str, Path]:
    paths = {name: ensure_checkout(root, name, pin) for name, pin in PINS.items()}
    ensure_symlink(paths["blocklists"] / "node_modules" / "trie", paths["trie-build"])
    ensure_symlink(paths["trie-build"] / "node_modules" / "@serverless-dns" / "lfu-cache", paths["lfu-cache"])
    ensure_symlink(paths["serverless-dns"] / "node_modules" / "@serverless-dns" / "trie", paths["trie-match"])
    ensure_symlink(paths["serverless-dns"] / "node_modules" / "@serverless-dns" / "dns-parser", paths["dns-parser"])
    ensure_symlink(paths["serverless-dns"] / "node_modules" / "@serverless-dns" / "lfu-cache", paths["lfu-cache"])
    ensure_symlink(paths["trie-match"] / "node_modules" / "@serverless-dns" / "lfu-cache", paths["lfu-cache"])
    return paths


def run_artifact(upstream: dict[str, Path], artifact: Path, work: Path, aiohttp_python: str) -> dict:
    work.mkdir(parents=True, exist_ok=True)
    serve = work / "serve"
    serve.mkdir()
    shutil.copy2(artifact, serve / "blocklist.txt")
    server = LocalServer(serve)
    try:
        config = {
            "conf": [
                {
                    "vname": "TV DNS Blocklist Test",
                    "group": "Privacy",
                    "subg": "TVBlocklistTest",
                    "format": ["domains"],
                    "url": [f"http://127.0.0.1:{server.port}/blocklist.txt"],
                    "pack": ["smart-tv"],
                    "level": [0],
                }
            ]
        }
        config_path = work / "config.json"
        config_path.write_text(json.dumps(config))
        env = os.environ.copy()
        env.update({"BLCONFIG": str(config_path), "INDIR": "blocklistfiles"})
        dl = run(
            [aiohttp_python, str(upstream["blocklists"] / "download.py")],
            cwd=work,
            env=env,
            timeout=120,
        )
        if dl.returncode != 0:
            raise RuntimeError(f"upstream download.py failed:\n{dl.stdout[-2000:]}\n{dl.stderr[-2000:]}")
        downloaded = list((work / "blocklistfiles").rglob("*.txt"))
        if len(downloaded) != 1:
            raise RuntimeError(f"expected one ingested file, got {downloaded}")
        expected_domains = [line.strip() for line in artifact.read_text().splitlines() if line.strip()]
        ingested = [line.strip() for line in downloaded[0].read_text().splitlines() if line.strip()]
        if set(ingested) != set(expected_domains):
            raise RuntimeError(
                f"ingested domain set mismatch for {artifact}: {len(ingested)} vs {len(expected_domains)}"
            )

        env2 = os.environ.copy()
        env2.update(
            {
                "BLCONFIG": str(config_path),
                "INDIR": "blocklistfiles",
                "OUTDIR": "result",
                "CODEC": "u6",
                "UNIX_EPOCH_SEC": "1798761600",
            }
        )
        build = run(
            ["node", "--max-old-space-size=2048", str(upstream["blocklists"] / "src" / "build.js")],
            cwd=work,
            env=env2,
            timeout=180,
        )
        if build.returncode != 0:
            raise RuntimeError(f"upstream build.js failed:\n{build.stdout[-2000:]}\n{build.stderr[-2000:]}")
        result_dir = work / "result"

        tier = "strict" if "strict" in artifact.name else "standard"
        must_not_block = [
            "myhomescreen.tv",
            "mhc-ajax-eu.myhomescreen.tv",
            "mhc-ajax-eu-s2.myhomescreen.tv",
            "mhc-xpana-eu.myhomescreen.tv",
            "mhc-xpana-eu-s2.myhomescreen.tv",
            "market.xiaomi.com",
            # Regex rule omitted from domains export; no emitted subtree covers it.
            "acr123.samsungcloudsolution.com",
        ]
        if tier == "standard":
            # These exact-scope rules are omitted and no standard subtree covers them.
            must_not_block += [
                "ad8641f3cff742de893d919add74c2bb.ssm1.internet.sony.tv",
                "ad8641f3cff742de893d919add74c2bb.ssm2.internet.sony.tv",
            ]
        if tier == "strict":
            # The Sony exact rules are also omitted in strict, but that tier
            # separately emits ssm1/ssm2/ssm3.internet.sony.tv subtree rules, so
            # actual matching still blocks those exact hosts by another rule.
            # Test strict exact omissions that are not covered by any subtree.
            must_not_block += [
                "mediaservices.cdn-apple.com",
                "coordinator-production-28516768.us-east-1.elb.amazonaws.com",
                "amazon.dev",
            ]
        # Controlled DNS-label boundary checks on known emitted subtrees.
        for base in ("samsungacr.com", "ndmdhs.com"):
            if base in expected_domains:
                must_not_block += ["not" + base, base + ".invalid"]
        matcher = work / "matcher.mjs"
        matcher.write_text(MATCHER)
        tests_path = work / "tests.json"
        tests = {
            "must_block": [{"query": d, "kind": "apex"} for d in expected_domains]
            + [{"query": "probe." + d, "kind": "subdomain"} for d in expected_domains],
            "must_not_block": [{"query": d, "kind": "omission-or-boundary"} for d in must_not_block],
        }
        tests_path.write_text(json.dumps(tests))
        match = run(
            [
                "node",
                str(matcher),
                str(upstream["serverless-dns"] / "src" / "plugins" / "rethinkdns" / "filter.js"),
                str(upstream["trie-match"] / "src" / "ftrie.js"),
                str(result_dir),
                str(artifact),
                str(tests_path),
            ],
            cwd=work,
            timeout=180,
        )
        if match.returncode != 0:
            raise RuntimeError(f"Rethink matcher failed:\n{match.stdout}\n{match.stderr}")
        evidence = json.loads(match.stdout)
        evidence["ingested_domains"] = len(ingested)
        evidence["tier"] = tier
        return evidence
    finally:
        server.close()


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--upstream-dir", type=Path, default=None, help="directory containing pinned upstream checkouts or where to prepare them")
    ap.add_argument("--aiohttp-python", default=sys.executable, help="Python interpreter with aiohttp for upstream download.py")
    ap.add_argument("--evidence-out", type=Path, default=None)
    args = ap.parse_args()
    check = run([args.aiohttp_python, "-c", "import aiohttp"], cwd=Path.cwd())
    if check.returncode != 0:
        print("ERROR: upstream download.py needs aiohttp; pass --aiohttp-python pointing to a venv with aiohttp", file=sys.stderr)
        return 2
    tmp_root = None
    try:
        if args.upstream_dir:
            upstream_root = args.upstream_dir.resolve()
            upstream_root.mkdir(parents=True, exist_ok=True)
        else:
            tmp_root = Path(tempfile.mkdtemp(prefix="tvbl-rethink-upstream-"))
            upstream_root = tmp_root
        upstream = setup_upstream(upstream_root)
        print("upstream pins:")
        for name, path in upstream.items():
            print(f"  {name}: {git_commit(path)}")
        artifacts = [
            ("standard", REPO / "domains" / "blocklist.txt"),
            ("strict", REPO / "domains" / "blocklist-strict.txt"),
        ]
        work_root = Path(tempfile.mkdtemp(prefix="tvbl-rethink-run-"))
        results = []
        try:
            for tier, artifact in artifacts:
                result = run_artifact(upstream, artifact, work_root / tier, args.aiohttp_python)
                results.append(result)
                print(
                    f"rethink-{tier}: artifact_lines={result['artifact_lines']} ingested={result['ingested_domains']} "
                    f"trie_nodes={result['trie_nodecount']} filetag_entries={result['filetag_entries']} "
                    f"must_block={result['queries']['must_block']} must_not_block={result['queries']['must_not_block']} "
                    f"failures={len(result['failures'])}"
                )
                if result["failures"]:
                    print(json.dumps(result["failures"][:10], indent=2), file=sys.stderr)
        finally:
            shutil.rmtree(work_root, ignore_errors=True)
        if args.evidence_out:
            args.evidence_out.parent.mkdir(parents=True, exist_ok=True)
            args.evidence_out.write_text(
                json.dumps(
                    {
                        "engine": "rethinkdns",
                        "pins": {name: pin["commit"] for name, pin in PINS.items()},
                        "results": results,
                    },
                    indent=2,
                    sort_keys=True,
                )
                + "\n"
            )
        ok = all(not r["failures"] and r["artifact_lines"] == r["ingested_domains"] for r in results)
        print("PASS" if ok else "FAIL")
        return 0 if ok else 1
    except Exception as exc:  # noqa: BLE001
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    finally:
        if tmp_root is not None:
            shutil.rmtree(tmp_root, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
