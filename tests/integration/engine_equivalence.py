#!/usr/bin/env python3
"""Optional Docker-based AdGuard Home / Pi-hole equivalence checks.

This script is NOT part of the offline unit test suite. It is the retained,
reproducible form of the throwaway engine comparisons used during Phase 0/1.
It starts throwaway containers on loopback ephemeral ports, never touches the
production DNS stack, and uses pinned image digests.

Usage (from repository root):
    python3 tests/integration/engine_equivalence.py --engine all
    python3 tests/integration/engine_equivalence.py --engine agh --baseline-dir tests/fixtures/baseline-ff57c5f
    python3 tests/integration/engine_equivalence.py --engine pihole --evidence-dir /tmp/tv-engine-evidence
"""
from __future__ import annotations

import argparse
import base64
import functools
import http.server
import json
import random
import re
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
AGH_IMAGE = "adguard/adguardhome@sha256:e2e1b48c832f7705be915873f95de0d5114de573736441d7f2923a8a6293027c"
PIHOLE_IMAGE = "pihole/pihole@sha256:dfc42061ef48df869b8ac128ff7a5d4af021d113419ac1458995f100f870d026"
AGH_USER = "admin"
AGH_PASSWORD = "offline-review-only"
PIHOLE_PASSWORD = "offline-review-only"

REGEX_PROBES = {
    r"/^ad[0-9a-f]{32}\.ssm[123]\.internet\.sony\.tv$/": "ad0123456789abcdef0123456789abcdef.ssm1.internet.sony.tv",
    r"/^[a-z0-9]{2,4}-ad-lgsmartad-com\.aws-prd\.net$/": "ab-ad-lgsmartad-com.aws-prd.net",
    r"/^[a-z0-9]{2,4}-info-lgsmartad-com\.aws-prd\.net$/": "ab-info-lgsmartad-com.aws-prd.net",
    r"/^[a-z0-9]{2,4}-rdx2-lgtvsdp-com\.aws-prd\.net$/": "ab-rdx2-lgtvsdp-com.aws-prd.net",
    r"/^acr[0-9]+\.samsungcloudsolution\.com$/": "acr123.samsungcloudsolution.com",
    r"/^acr-[a-z0-9]{2,4}-prd\.samsungcloud\.tv$/": "acr-ab-prd.samsungcloud.tv",
    r"/^[a-z]pu\.samsungelectronics\.com$/": "apu.samsungelectronics.com",
    r"/^(?:policy|ter|exc)-jrnl(?:-[a-z]{2})?\.vidaahub\.com$/": "ter-jrnl-eu.vidaahub.com",
    r"/^(?:ams|ind|mos|sgp)-howl\.api\.intl\.miui\.com$/": "ams-howl.api.intl.miui.com",
}


# Positive, negative and boundary probes for every converted Pi-hole POSIX ERE
# pattern. These are verified against real FTL CLI and DNS queries.
PIHOLE_REGEX_CASES = {
    r"^ad[0-9a-f]{32}\.ssm[123]\.internet\.sony\.tv$": {
        "positive": ["ad0123456789abcdef0123456789abcdef.ssm1.internet.sony.tv", "ad0123456789abcdef0123456789abcdef.ssm3.internet.sony.tv"],
        "negative": ["adxyz0123456789abcdef0123456789abcdef.ssm1.internet.sony.tv", "ad0123456789abcdef0123456789abcdef.ssm4.internet.sony.tv"],
        "boundary": ["ad0123456789abcdef0123456789abcdef.ssm1.internet.sony.tv.evilcheck.org", "xad0123456789abcdef0123456789abcdef.ssm1.internet.sony.tv"],
    },
    r"^[a-z0-9]{2,4}-ad-lgsmartad-com\.aws-prd\.net$": {
        "positive": ["ab-ad-lgsmartad-com.aws-prd.net", "abcd-ad-lgsmartad-com.aws-prd.net"],
        "negative": ["a-ad-lgsmartad-com.aws-prd.net", "abcde-ad-lgsmartad-com.aws-prd.net"],
        "boundary": ["ab-ad-lgsmartad-com.aws-prd.net.evilcheck.org", "ab-ad-lgsmartad-com.aws-prd.netx"],
    },
    r"^[a-z0-9]{2,4}-info-lgsmartad-com\.aws-prd\.net$": {
        "positive": ["ab-info-lgsmartad-com.aws-prd.net", "abcd-info-lgsmartad-com.aws-prd.net"],
        "negative": ["a-info-lgsmartad-com.aws-prd.net", "abcde-info-lgsmartad-com.aws-prd.net"],
        "boundary": ["ab-info-lgsmartad-com.aws-prd.net.evilcheck.org", "ab-info-lgsmartad-com.aws-prd.netx"],
    },
    r"^[a-z0-9]{2,4}-rdx2-lgtvsdp-com\.aws-prd\.net$": {
        "positive": ["ab-rdx2-lgtvsdp-com.aws-prd.net", "abcd-rdx2-lgtvsdp-com.aws-prd.net"],
        "negative": ["a-rdx2-lgtvsdp-com.aws-prd.net", "abcde-rdx2-lgtvsdp-com.aws-prd.net"],
        "boundary": ["ab-rdx2-lgtvsdp-com.aws-prd.net.evilcheck.org", "ab-rdx2-lgtvsdp-com.aws-prd.netx"],
    },
    r"^acr[0-9]+\.samsungcloudsolution\.com$": {
        "positive": ["acr123.samsungcloudsolution.com", "acr0.samsungcloudsolution.com"],
        "negative": ["acr.samsungcloudsolution.com", "acr123x.samsungcloudsolution.com"],
        "boundary": ["acr123.samsungcloudsolution.com.evilcheck.org", "xacr123.samsungcloudsolution.com"],
    },
    r"^acr-[a-z0-9]{2,4}-prd\.samsungcloud\.tv$": {
        "positive": ["acr-ab-prd.samsungcloud.tv", "acr-abcd-prd.samsungcloud.tv"],
        "negative": ["acr-a-prd.samsungcloud.tv", "acr-abcde-prd.samsungcloud.tv"],
        "boundary": ["acr-ab-prd.samsungcloud.tv.evilcheck.org", "xacr-ab-prd.samsungcloud.tv"],
    },
    r"^[a-z]pu\.samsungelectronics\.com$": {
        "positive": ["apu.samsungelectronics.com", "zpu.samsungelectronics.com"],
        "negative": ["1pu.samsungelectronics.com", "apu.samsungelectronics.com.example"],
        "boundary": ["apu.samsungelectronics.com.evilcheck.org", "xapu.samsungelectronics.com"],
    },
    r"^(policy|ter|exc)-jrnl(-[a-z]{2})?\.vidaahub\.com$": {
        "positive": ["policy-jrnl.vidaahub.com", "ter-jrnl-eu.vidaahub.com"],
        "negative": ["foo-jrnl.vidaahub.com", "ter-jrnl-x.vidaahub.com"],
        "boundary": ["ter-jrnl-eu.vidaahub.com.evilcheck.org", "xter-jrnl-eu.vidaahub.com"],
    },
    r"^(ams|ind|mos|sgp)-howl\.api\.intl\.miui\.com$": {
        "positive": ["ams-howl.api.intl.miui.com", "sgp-howl.api.intl.miui.com"],
        "negative": ["xyz-howl.api.intl.miui.com", "ams-howl.api.intl.miui.com.example"],
        "boundary": ["ams-howl.api.intl.miui.com.evilcheck.org", "xams-howl.api.intl.miui.com"],
    },
}


def die(msg: str) -> None:
    print(f"ERROR: {msg}", file=sys.stderr)
    raise SystemExit(1)


def run(cmd: list[str], *, check: bool = True, timeout: int = 240) -> str:
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    if check and proc.returncode != 0:
        raise RuntimeError(f"command failed: {' '.join(cmd)}\n{proc.stdout}\n{proc.stderr}")
    return proc.stdout


def docker_rm(name: str) -> None:
    subprocess.run(["docker", "rm", "-f", name], capture_output=True, text=True)


def free_port() -> int:
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def bridge_gateway() -> str:
    out = run(["docker", "network", "inspect", "bridge", "--format", "{{range .IPAM.Config}}{{.Gateway}}{{end}}"]).strip()
    return out or "172.17.0.1"


class MockDNSServer:
    """UDP resolver returning A 203.0.113.1 for every query, on all interfaces."""

    def __init__(self) -> None:
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("0.0.0.0", 0))
        self.port = self.sock.getsockname()[1]
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()

    def _serve(self) -> None:
        while True:
            try:
                data, addr = self.sock.recvfrom(4096)
            except OSError:
                return
            if len(data) < 12:
                continue
            tid = struct.unpack(">H", data[:2])[0]
            i = 12
            while data[i] != 0:
                i += 1 + data[i]
            i += 1 + 4
            question = data[12:i]
            ans = b"\xc0\x0c" + struct.pack(">HHIH", 1, 1, 60, 4) + socket.inet_aton("203.0.113.1")
            resp = struct.pack(">HHHHHH", tid, 0x8180, 1, 1, 0, 0) + question + ans
            self.sock.sendto(resp, addr)

    def close(self) -> None:
        try:
            self.sock.close()
        except OSError:
            pass


class QuietHTTPRequestHandler(http.server.SimpleHTTPRequestHandler):
    def log_message(self, format, *args):  # noqa: A002
        pass


class StaticFileServer:
    def __init__(self, directory: Path) -> None:
        handler = functools.partial(QuietHTTPRequestHandler, directory=str(directory))
        self.httpd = http.server.ThreadingHTTPServer(("0.0.0.0", 0), handler)
        self.port = self.httpd.server_address[1]
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()

    def close(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()


def encode_name(name: str) -> bytes:
    return b"".join(bytes([len(x)]) + x.encode() for x in name.rstrip(".").split(".")) + b"\0"


def dns_query(host: str, port: int) -> tuple[str, list[str]]:
    pkt = struct.pack(">HHHHHH", random.randrange(65536), 0x0100, 1, 0, 0, 0) + encode_name(host) + struct.pack(">HH", 1, 1)
    data = None
    for attempt in range(3):
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(3)
        try:
            sock.sendto(pkt, ("127.0.0.1", port))
            data, _ = sock.recvfrom(4096)
            break
        except socket.timeout:
            if attempt == 2:
                return ("timeout", [])
        finally:
            sock.close()
    if data is None:
        return ("timeout", [])
    _, flags, qd, an, ns, ar = struct.unpack(">HHHHHH", data[:12])
    rcode = flags & 0xF
    offset = 12
    for _ in range(qd):
        if data[offset] & 0xC0 == 0xC0:
            offset += 2
        else:
            while data[offset] != 0:
                offset += 1 + data[offset]
            offset += 1
        offset += 4
    answers = []
    for _ in range(an):
        if data[offset] & 0xC0 == 0xC0:
            offset += 2
        else:
            while data[offset] != 0:
                offset += 1 + data[offset]
            offset += 1
        atype, aclass, ttl, rdlen = struct.unpack(">HHIH", data[offset:offset + 10])
        offset += 10
        rdata = data[offset:offset + rdlen]
        offset += rdlen
        if atype == 1 and rdlen == 4:
            answers.append(".".join(str(b) for b in rdata))
    if answers:
        if all(a == "0.0.0.0" for a in answers):
            return ("blocked", answers)
        if all(a == "203.0.113.1" for a in answers):
            return ("allowed", answers)
        return ("resolved-other", answers)
    return (f"rcode{rcode}", answers)


def active_adguard(text: str) -> list[str]:
    return [line.strip() for line in text.splitlines() if line.strip() and not line.strip().startswith("!")]


def adguard_probes(text: str) -> list[tuple[str, str]]:
    probes = []
    for rule in active_adguard(text):
        if rule.startswith("@@"):
            body = rule[2:]
            if body.endswith("$important"):
                body = body[: -len("$important")]
            if body.startswith("||"):
                dom = body[2:-1]
                probes += [(dom, "allow"), ("probe-allow." + dom, "allow")]
            elif body.startswith("|"):
                probes.append((body[1:-1], "allow"))
        elif rule.startswith("/"):
            match = REGEX_PROBES.get(rule)
            if not match:
                die(f"integration script needs a probe for regex rule: {rule}")
            probes.append((match, "block"))
        elif rule.startswith("||"):
            dom = rule[2:-1]
            probes += [(dom, "block"), ("probe-block." + dom, "block")]
        else:
            probes.append((rule, "block"))
    return probes


def pihole_probes(block_text: str, allow_text: str) -> list[tuple[str, str]]:
    probes = []
    for line in block_text.splitlines():
        rule = line.strip()
        if not rule or rule.startswith("#"):
            continue
        if rule.startswith("||"):
            dom = rule[2:-1]
            probes += [(dom, "block"), ("probe-block." + dom, "block")]
        elif rule.startswith("/"):
            continue
        else:
            probes.append((rule, "block"))
    for line in allow_text.splitlines():
        entry = line.strip()
        if entry and not entry.startswith("#"):
            probes.append((entry, "allow"))
    return probes


def run_probes(probes: list[tuple[str, str]], port: int) -> dict[str, dict]:
    results = {}
    for name, expected in probes:
        if name in results:
            continue
        status, answers = dns_query(name, port)
        results[name] = {"expected": expected, "status": status, "answers": answers}
    return results


def compare_results(tier: str, base: dict, gen: dict) -> tuple[bool, list]:
    mismatches = []
    for name in sorted(set(base) | set(gen)):
        b, g = base.get(name), gen.get(name)
        if (b is None) != (g is None) or (b and g and b["status"] != g["status"]):
            mismatches.append({"name": name, "base": b, "gen": g})
    bad_base = [dict(name=n, **r) for n, r in base.items() if r["status"] != ("blocked" if r["expected"] == "block" else "allowed")]
    bad_gen = [dict(name=n, **r) for n, r in gen.items() if r["status"] != ("blocked" if r["expected"] == "block" else "allowed")]
    print(
        f"{tier}: probes base={len(base)} gen={len(gen)}; mismatches={len(mismatches)}; "
        f"expected_violations base={len(bad_base)} gen={len(bad_gen)}"
    )
    return not mismatches and not bad_base and not bad_gen, {"mismatches": mismatches, "bad_base": bad_base, "bad_gen": bad_gen}


class AGHRunner:
    def __init__(self, baseline_dir: Path, root: Path, evidence_dir: Path | None) -> None:
        self.baseline_dir = baseline_dir
        self.root = root
        self.evidence_dir = evidence_dir
        self.name = f"tvbl-agh-{int(time.time())}"
        self.tmp = Path(tempfile.mkdtemp(prefix="tvbl-agh-"))
        self.mock: MockDNSServer | None = None
        self.dns_port = free_port()
        self.http_port = free_port()
        self.raw: list[dict] = []

    def api(self, path: str, payload: dict | None = None) -> str:
        headers = {"Authorization": "Basic " + base64.b64encode(f"{AGH_USER}:{AGH_PASSWORD}".encode()).decode()}
        data = None
        if payload is not None:
            data = json.dumps(payload).encode()
            headers["Content-Type"] = "application/json"
        req = urllib.request.Request(f"http://127.0.0.1:{self.http_port}{path}", data=data, headers=headers)
        return urllib.request.urlopen(req, timeout=20).read().decode()

    def wait_http(self) -> None:
        for _ in range(60):
            try:
                urllib.request.urlopen(f"http://127.0.0.1:{self.http_port}/", timeout=2)
                return
            except Exception:
                time.sleep(0.5)
        raise RuntimeError("AGH HTTP did not come up")

    def wait_dns(self) -> None:
        for _ in range(60):
            status, _ = dns_query("example.com", self.dns_port)
            if status != "timeout":
                return
            time.sleep(0.5)
        raise RuntimeError("AGH DNS did not come up")

    def edit_config(self, fn) -> None:
        cfg = self.tmp / "edit-AdGuardHome.yaml"
        run(["docker", "cp", f"{self.name}:/opt/adguardhome/conf/AdGuardHome.yaml", str(cfg)])
        cfg.write_text(fn(cfg.read_text()))
        run(["docker", "cp", str(cfg), f"{self.name}:/opt/adguardhome/conf/AdGuardHome.yaml"])
        run(["docker", "restart", self.name])
        self.wait_dns()

    def start(self) -> None:
        self.mock = MockDNSServer()
        work = self.tmp / "work"
        conf = self.tmp / "conf"
        work.mkdir()
        conf.mkdir()
        docker_rm(self.name)
        run([
            "docker", "run", "-d", "--name", self.name,
            "--add-host=host.docker.internal:host-gateway",
            "-p", f"127.0.0.1:{self.dns_port}:53/udp",
            "-p", f"127.0.0.1:{self.dns_port}:53/tcp",
            "-p", f"127.0.0.1:{self.http_port}:3000/tcp",
            "-v", f"{work}:/opt/adguardhome/work",
            "-v", f"{conf}:/opt/adguardhome/conf",
            AGH_IMAGE,
        ])
        self.wait_http()
        req = urllib.request.Request(
            f"http://127.0.0.1:{self.http_port}/control/install/configure",
            data=json.dumps({
                "web": {"ip": "0.0.0.0", "port": 3000},
                "dns": {"ip": "0.0.0.0", "port": 53},
                "username": AGH_USER,
                "password": AGH_PASSWORD,
            }).encode(),
            headers={"Content-Type": "application/json"},
        )
        urllib.request.urlopen(req, timeout=20).read()
        time.sleep(1)
        self.wait_dns()
        upstream = f"host.docker.internal:{self.mock.port}"
        def patch(text: str) -> str:
            text = text.replace("https://dns10.quad9.net/dns-query", upstream)
            text = re.sub(r"(?m)^  ratelimit: \d+$", "  ratelimit: 0", text)
            text = re.sub(r"(?m)^  cache_size: \d+$", "  cache_size: 1", text)
            return text
        self.edit_config(patch)
        status = json.loads(self.api("/control/filtering/status"))
        for entry in status.get("filters") or []:
            self.api("/control/filtering/remove_url", {"url": entry["url"]})

    def load_rules(self, text: str) -> None:
        self.api("/control/filtering/set_rules", {"rules": active_adguard(text)})
        time.sleep(0.3)

    def run_tier(self, filename: str, tier: str) -> bool:
        base_text = (self.baseline_dir / filename).read_text()
        gen_text = (self.root / filename).read_text()
        self.load_rules(base_text)
        base_res = run_probes(adguard_probes(base_text), self.dns_port)
        self.load_rules(gen_text)
        gen_res = run_probes(adguard_probes(gen_text), self.dns_port)
        ok, detail = compare_results(f"agh-{tier}", base_res, gen_res)
        self.raw.append({"engine": "adguard-home", "tier": tier, "base_rules": len(active_adguard(base_text)), "gen_rules": len(active_adguard(gen_text)), "probes": base_res, "gen_probes": gen_res, "detail": detail})
        return ok

    def close(self) -> None:
        try:
            if self.http_port:
                self.api("/control/filtering/set_rules", {"rules": []})
        except Exception:
            pass
        docker_rm(self.name)
        if self.mock:
            self.mock.close()
        shutil.rmtree(self.tmp, ignore_errors=True)


class PiHoleRunner:
    def __init__(self, baseline_dir: Path, root: Path, evidence_dir: Path | None) -> None:
        self.baseline_dir = baseline_dir
        self.root = root
        self.evidence_dir = evidence_dir
        self.name = f"tvbl-pihole-{int(time.time())}"
        self.tmp = Path(tempfile.mkdtemp(prefix="tvbl-pihole-"))
        self.mock: MockDNSServer | None = None
        self.serve: StaticFileServer | None = None
        self.dns_port = free_port()
        self.http_port = free_port()
        self.raw: list[dict] = []
        self.regex_evidence: dict = {}

    def docker_sql(self, query: str) -> str:
        return run(["docker", "exec", self.name, "pihole-FTL", "sqlite3", "/etc/pihole/gravity.db", query]).strip()

    def wait_dns(self) -> None:
        for _ in range(120):
            status, _ = dns_query("example.com", self.dns_port)
            if status != "timeout":
                return
            time.sleep(1)
        raise RuntimeError("Pi-hole DNS did not come up")

    def wait_healthy(self) -> None:
        for _ in range(180):
            out = subprocess.run(["docker", "inspect", "-f", "{{.State.Health.Status}}", self.name], capture_output=True, text=True)
            if out.stdout.strip() == "healthy":
                return
            time.sleep(1)
        raise RuntimeError("Pi-hole container did not become healthy")

    def start(self) -> None:
        self.mock = MockDNSServer()
        serve_dir = self.tmp / "serve"
        serve_dir.mkdir()
        for base in ("blocklist.txt", "blocklist-strict.txt"):
            shutil.copy(self.baseline_dir / "pihole" / ("block.txt" if base == "blocklist.txt" else "block-strict.txt"), serve_dir / ("baseline-" + ("block" if base == "blocklist.txt" else "block-strict") + ".txt"))
            shutil.copy(self.root / "pihole" / ("block.txt" if base == "blocklist.txt" else "block-strict.txt"), serve_dir / ("gen-" + ("block" if base == "blocklist.txt" else "block-strict") + ".txt"))
        shutil.copy(self.baseline_dir / "pihole" / "allow.txt", serve_dir / "baseline-allow.txt")
        shutil.copy(self.root / "pihole" / "allow.txt", serve_dir / "gen-allow.txt")
        self.serve = StaticFileServer(serve_dir)
        etc_pihole = self.tmp / "etc-pihole"
        etc_dnsmasq = self.tmp / "etc-dnsmasq.d"
        etc_pihole.mkdir()
        etc_dnsmasq.mkdir()
        gateway = bridge_gateway()
        docker_rm(self.name)
        run([
            "docker", "run", "-d", "--name", self.name,
            "--add-host=host.docker.internal:host-gateway",
            "-p", f"127.0.0.1:{self.dns_port}:53/udp",
            "-p", f"127.0.0.1:{self.dns_port}:53/tcp",
            "-p", f"127.0.0.1:{self.http_port}:80/tcp",
            "-e", f"FTLCONF_webserver_api_password={PIHOLE_PASSWORD}",
            "-e", f"FTLCONF_dns_upstreams={gateway}#{self.mock.port}",
            "-e", "FTLCONF_dns_listeningMode=all",
            "-v", f"{etc_pihole}:/etc/pihole",
            "-v", f"{etc_dnsmasq}:/etc/dnsmasq.d",
            PIHOLE_IMAGE,
        ])
        self.wait_healthy()
        # Disable per-client query rate limiting for the probe sweep.
        run(["docker", "exec", self.name, "sed", "-i", "s/^    count = 1000$/    count = 0/; s/^    interval = 60$/    interval = 0/", "/etc/pihole/pihole.toml"])
        run(["docker", "restart", self.name])
        self.wait_healthy()
        self.wait_dns()

    def set_lists(self, block_rel: str, allow_rel: str) -> tuple[set[str], set[str], str]:
        self.docker_sql("UPDATE adlist SET enabled=0 WHERE address LIKE 'https://raw.githubusercontent.com/StevenBlack%' OR address LIKE 'http://%';")
        for addr, type_, comment in (
            (f"http://{bridge_gateway()}:{self.serve.port}/{block_rel}", 0, "integration block"),
            (f"http://{bridge_gateway()}:{self.serve.port}/{allow_rel}", 1, "integration allow"),
        ):
            existing = self.docker_sql(f"SELECT id FROM adlist WHERE type={type_} AND address LIKE 'http://%' ORDER BY id LIMIT 1;")
            if existing:
                self.docker_sql(f"UPDATE adlist SET address='{addr}', enabled=1, comment='{comment}' WHERE id={existing};")
            else:
                self.docker_sql(f"INSERT INTO adlist(address,enabled,comment,type) VALUES('{addr}',1,'{comment}',{type_});")
        run(["docker", "exec", self.name, "sh", "-c", "rm -f /etc/pihole/listsCache/*"])
        out = run(["docker", "exec", self.name, "pihole", "-g"], timeout=240)
        if "Done." not in out:
            raise RuntimeError("Pi-hole gravity failed:\n" + out[-2000:])
        run(["docker", "restart", self.name])
        self.wait_healthy()
        self.wait_dns()
        gravity = set(self.docker_sql("SELECT domain FROM vw_gravity;").splitlines())
        allow = set(self.docker_sql("SELECT domain FROM vw_antigravity;").splitlines())
        m = re.search(r"Number of gravity domains: (\d+)", out)
        return gravity, allow, (m.group(1) if m else "?")

    def run_tier(self, tier: str, base_block: str, gen_block: str) -> bool:
        base_allow = "baseline-allow.txt"
        gen_allow = "gen-allow.txt"
        results = {}
        for label, block_rel, allow_rel in (
            ("base", base_block, base_allow),
            ("gen", gen_block, gen_allow),
        ):
            gravity, allow, gcount = self.set_lists(block_rel, allow_rel)
            # Read served files from the temp dir to avoid guessing path mapping.
            served_block = (self.tmp / "serve" / block_rel).read_text()
            served_allow = (self.tmp / "serve" / allow_rel).read_text()
            probe_res = run_probes(pihole_probes(served_block, served_allow), self.dns_port)
            results[label] = {"gravity": gravity, "allow": allow, "gcount": gcount, "probes": probe_res}
        sets_equal = results["base"]["gravity"] == results["gen"]["gravity"] and results["base"]["allow"] == results["gen"]["allow"]
        mismatches = []
        for name in sorted(set(results["base"]["probes"]) | set(results["gen"]["probes"])):
            b = results["base"]["probes"].get(name)
            g = results["gen"]["probes"].get(name)
            if (b is None) != (g is None) or (b and g and b["status"] != g["status"]):
                mismatches.append({"name": name, "base": b, "gen": g})
        bad_base = [dict(name=n, **r) for n, r in results["base"]["probes"].items() if r["status"] != ("blocked" if r["expected"] == "block" else "allowed")]
        bad_gen = [dict(name=n, **r) for n, r in results["gen"]["probes"].items() if r["status"] != ("blocked" if r["expected"] == "block" else "allowed")]
        ok = sets_equal and not mismatches and not bad_base and not bad_gen
        print(
            f"pihole-{tier}: gravity base={results['base']['gcount']} gen={results['gen']['gcount']} sets_equal={sets_equal}; "
            f"allow base={len(results['base']['allow'])} gen={len(results['gen']['allow'])}; "
            f"probes={len(results['base']['probes'])}/{len(results['gen']['probes'])}; "
            f"mismatches={len(mismatches)}; bad_base={len(bad_base)} bad_gen={len(bad_gen)}"
        )
        self.raw.append({"engine": "pihole", "tier": tier, "base_gravity": sorted(results["base"]["gravity"]), "gen_gravity": sorted(results["gen"]["gravity"]), "base_allow": sorted(results["base"]["allow"]), "gen_allow": sorted(results["gen"]["allow"]), "probes": results["base"]["probes"], "gen_probes": results["gen"]["probes"], "mismatches": mismatches, "bad_base": bad_base, "bad_gen": bad_gen})
        return ok

    def run_regex_tests(self) -> bool:
        if not self.serve:
            raise RuntimeError("Pi-hole server not started")
        patterns = [line for line in (self.root / "pihole" / "regex.txt").read_text().splitlines() if line]
        if set(patterns) != set(PIHOLE_REGEX_CASES):
            missing = sorted(set(PIHOLE_REGEX_CASES) - set(patterns))
            extra = sorted(set(patterns) - set(PIHOLE_REGEX_CASES))
            raise RuntimeError(f"regex test cases do not match pihole/regex.txt; missing={missing} extra={extra}")
        # Reuse the generated strict block/allow state already loaded by the
        # preceding run_tier() call; avoid another gravity rebuild.
        gravity = set(self.docker_sql("SELECT domain FROM vw_gravity;").splitlines())
        allow = set(self.docker_sql("SELECT domain FROM vw_antigravity;").splitlines())
        # Load generated regex denylist into the real Pi-hole database.
        self.docker_sql("DELETE FROM domainlist WHERE comment LIKE 'tvbl-regex%';")
        for pattern in patterns:
            value = pattern.replace("'", "''")
            self.docker_sql(f"INSERT INTO domainlist(type,domain,enabled,comment) VALUES(3,'{value}',1,'tvbl-regex');")
        run(["docker", "restart", self.name])
        self.wait_healthy()
        self.wait_dns()
        case_results = []
        ok = True
        for pattern in patterns:
            cases = PIHOLE_REGEX_CASES[pattern]
            entry = {"pattern": pattern, "positive": [], "negative": [], "boundary": []}
            for category, expected_block in (("positive", True), ("negative", False), ("boundary", False)):
                for query in cases[category]:
                    if query in gravity or query in allow:
                        raise RuntimeError(f"regex probe {query!r} collides with block/allow lists")
                    cli = subprocess.run(
                        ["docker", "exec", self.name, "pihole-FTL", "-q", "regex-test", query, pattern],
                        capture_output=True, text=True, timeout=30,
                    )
                    cli_match = cli.returncode == 0
                    status, _ = dns_query(query, self.dns_port)
                    dns_blocked = status == "blocked"
                    dns_allowed = status == "allowed"
                    expected_ok = (cli_match == expected_block) and ((dns_blocked == expected_block) and (dns_allowed != expected_block))
                    ok &= expected_ok
                    entry[category].append(
                        {
                            "query": query,
                            "ftl_cli_rc": cli.returncode,
                            "ftl_cli_match": cli_match,
                            "dns_status": status,
                            "expected_block": expected_block,
                            "ok": expected_ok,
                        }
                    )
            case_results.append(entry)

        # Actual interaction with every existing allowlist entry.
        allow_results = []
        for host in sorted(allow):
            if host in gravity:
                continue
            status, _ = dns_query(host, self.dns_port)
            allowed = status == "allowed"
            ok &= allowed
            allow_results.append({"host": host, "dns_status": status, "ok": allowed})

        # Synthetic precedence test using an existing allow host: add a regex
        # matching it and compare native AdGuard priority (important exception
        # outranks plain regex) with observed Pi-hole behavior.
        precedence = {"host": "market.xiaomi.com", "synthetic_pattern": r"^market\.xiaomi\.com$"}
        if precedence["host"] in allow and precedence["host"] not in gravity:
            value = precedence["synthetic_pattern"].replace("'", "''")
            self.docker_sql(f"INSERT OR IGNORE INTO domainlist(type,domain,enabled,comment) VALUES(3,'{value}',1,'tvbl-regex-synthetic');")
            run(["docker", "restart", self.name])
            self.wait_healthy()
            self.wait_dns()
            status, _ = dns_query(precedence["host"], self.dns_port)
            precedence["dns_status"] = status
            precedence["allowlist_wins"] = status == "allowed"
        self.docker_sql("DELETE FROM domainlist WHERE comment LIKE 'tvbl-regex%';")

        total = sum(len(e["positive"]) + len(e["negative"]) + len(e["boundary"]) for e in case_results)
        bad = sum(1 for e in case_results for cat in ("positive", "negative", "boundary") for x in e[cat] if not x["ok"])
        print(
            f"pihole-regex: patterns={len(patterns)} cases={total} failures={bad}; "
            f"allow_hosts_checked={len(allow_results)} allow_failures={sum(1 for x in allow_results if not x['ok'])}; "
            f"allowlist_precedence={precedence.get('dns_status')}"
        )
        self.regex_evidence = {
            "engine": "pihole-ftl",
            "patterns": patterns,
            "cases": case_results,
            "allowlist": allow_results,
            "precedence": precedence,
        }
        return ok

    def close(self) -> None:
        docker_rm(self.name)
        if self.mock:
            self.mock.close()
        if self.serve:
            self.serve.close()
        shutil.rmtree(self.tmp, ignore_errors=True)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--engine", choices=["agh", "pihole", "all"], default="all")
    ap.add_argument("--baseline-dir", type=Path, default=REPO / "tests" / "fixtures" / "baseline-ff57c5f")
    ap.add_argument("--root", type=Path, default=REPO)
    ap.add_argument("--evidence-dir", type=Path, default=None)
    args = ap.parse_args()
    args.baseline_dir = args.baseline_dir.resolve()
    args.root = args.root.resolve()
    if not args.baseline_dir.exists():
        die(f"baseline dir not found: {args.baseline_dir}")
    if args.evidence_dir:
        args.evidence_dir.mkdir(parents=True, exist_ok=True)
    ok = True
    if args.engine in ("agh", "all"):
        runner = AGHRunner(args.baseline_dir, args.root, args.evidence_dir)
        try:
            runner.start()
            ok &= runner.run_tier("blocklist.txt", "standard")
            ok &= runner.run_tier("blocklist-strict.txt", "strict")
        finally:
            try:
                runner.close()
            except Exception:
                pass
        if args.evidence_dir:
            (args.evidence_dir / "agh-engine-probes.json").write_text(json.dumps(runner.raw, indent=2, sort_keys=True) + "\n")
    if args.engine in ("pihole", "all"):
        runner = PiHoleRunner(args.baseline_dir, args.root, args.evidence_dir)
        try:
            runner.start()
            ok &= runner.run_tier("standard", "baseline-block.txt", "gen-block.txt")
            ok &= runner.run_regex_tests()
            ok &= runner.run_tier("strict", "baseline-block-strict.txt", "gen-block-strict.txt")
        finally:
            try:
                runner.close()
            except Exception:
                pass
        if args.evidence_dir:
            (args.evidence_dir / "pihole-engine-probes.json").write_text(json.dumps(runner.raw, indent=2, sort_keys=True) + "\n")
            (args.evidence_dir / "pihole-regex-evidence.json").write_text(json.dumps(runner.regex_evidence, indent=2, sort_keys=True) + "\n")
    print("PASS" if ok else "FAIL")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
