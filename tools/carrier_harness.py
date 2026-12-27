#!/usr/bin/env python3
"""Carrier-chain regression harness (dev tool, not shipped runtime).

Runs a FIXED pool (42 target-ok nodes + 9 real dead controls) through
four paths — direct, and chained behind each of 3 slow carrier nodes
(the test node's traffic detours through the carrier, so every verdict
is earned on a slow, high-RTT path) — using gozar's own probe code
(runner._probe_socks_port) and the round-13 final tuned parameters.

This is the regression check for restructure/refactor rounds: if a
rename or move broke an import or a verdict path, the counts collapse
here even when unit contracts pass.

    python3 tools/carrier_harness.py --peek        # one direct node, dump raw result
    python3 tools/carrier_harness.py               # all modes -> /tmp/carrier_results/
    python3 tools/carrier_harness.py --modes direct,c2

Pool comes from a state.json produced by a local discover run
(--state, default /tmp/gdata1/state.json). Carriers are the 3 slowest
target-ok nodes in that pool (plain outbounds only; endpoints skip).
Dead controls are real tier=dead records. Exit-IP proof is disabled
(verify_exit=False): through a carrier the exit IP is the node's own,
and the proof is not what this harness measures.
"""
from __future__ import annotations

import argparse
import asyncio
import json
import os
import statistics
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from gozar import parser as gparser            # noqa: E402
from gozar import runner                       # noqa: E402
from gozar.discover import _verdict_category   # noqa: E402
from gozar.config import DEFAULTS              # noqa: E402

UA = (DEFAULTS.get("user_agent")
      or "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
         "(KHTML, like Gecko) Chrome/124.0 Safari/537.36")
TARGETS = list(DEFAULTS.get("targets") or [
    "https://www.gstatic.com/generate_204",
    "https://en.wikipedia.org/wiki/Main_Page",
    "https://api.telegram.org/",
])
ECHO = DEFAULTS.get("echo_url") or "https://www.google.com/generate_204"

# Round-13 final tuned params for a slow line (heavy 19.8s/light 17.0s
# measured on the weakest carrier; floors, not ceilings).
LINE_PARAMS = {
    "target_body_cap_heavy": 51200,
    "target_body_cap_light": 10240,
    "target_deadline_heavy": 20.0,
    "target_deadline_light": 17.0,
    "page_body_cap": 81920,
    "page_deadline": 22.0,
}

CFG_DIR = Path(tempfile.gettempdir()) / "carrier_cfgs"
CFG_DIR.mkdir(exist_ok=True)


def _lat(r):
    v = r.get("latency")
    try:
        return float(v) if v is not None else 10 ** 9
    except (TypeError, ValueError):
        return 10 ** 9


def select_pool(state_path: Path):
    st = json.loads(state_path.read_text(encoding="utf-8"))
    recs = list(st.values()) if isinstance(st, dict) else st
    parsed = []
    for r in recs:
        raw = r.get("raw")
        if not raw:
            continue
        cfg = gparser.parse(raw)
        if not cfg or runner.uses_endpoint(cfg):
            continue
        parsed.append((r, cfg))
    tok = [(r, c) for r, c in parsed
           if r.get("alive_now") and (r.get("target_ok") or 0) >= 1]
    tok.sort(key=lambda rc: _lat(rc[0]))
    # need the 3 slowest as carriers + a pool to test through them; small
    # pools (a short debug run) still get carriers, just a smaller pool.
    carriers = tok[-3:] if len(tok) >= 12 else []
    rest = tok[:-3] if carriers else tok
    pool = rest[:42]
    dead = [(r, c) for r, c in parsed
            if r.get("tier") == "dead" and not r.get("alive_now")][:9]
    return pool, dead, [c for _, c in carriers], [r for r, _ in carriers]


async def run_one(rec, cfg, carrier_cfg, singbox, sem):
    async with sem:
        port = runner.free_port()
        out = runner.build_outbound(cfg, "target")
        outs = [out]
        if carrier_cfg is not None:
            outs.append(runner.build_outbound(carrier_cfg, "carrier"))
            out["detour"] = "carrier"
        conf = {
            "log": {"disabled": True, "timestamp": False},
            "inbounds": [{"type": "mixed", "tag": "in",
                          "listen": "127.0.0.1", "listen_port": port}],
            "outbounds": outs + [{"type": "direct", "tag": "direct"}],
            "route": {"final": "target"},
        }
        cpath = CFG_DIR / f"cfg-{port}.json"
        cpath.write_text(json.dumps(conf), encoding="utf-8")
        proc = subprocess.Popen(
            [str(singbox), "run", "-c", str(cpath)],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        t0 = time.monotonic()
        try:
            ready = await runner._wait_port_ready(port, proc, max_wait=4.0)
            if not ready:
                # one respawn: rapid sing-box churn occasionally loses the race
                try:
                    proc.terminate(); proc.wait(timeout=2)
                except Exception:
                    proc.kill()
                port = runner.free_port()
                conf["inbounds"][0]["listen_port"] = port
                cpath = CFG_DIR / f"cfg-{port}.json"
                cpath.write_text(json.dumps(conf), encoding="utf-8")
                proc = subprocess.Popen(
                    [str(singbox), "run", "-c", str(cpath)],
                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                ready = await runner._wait_port_ready(port, proc, max_wait=4.0)
            if not ready:
                return {"server": rec.get("server"), "type": rec.get("type"),
                        "category": "dead", "alive": False, "target_ok": False,
                        "error": "sing-box did not open the port",
                        "targets": []}
            res = await runner._probe_socks_port(
                port, ECHO, TARGETS, timeout=10, target_timeout=20,
                ua=UA, verify_ssl=True, exit_urls=None, own_ip=None,
                verify_exit=False,
                page_urls=["https://example.com/",
                           "https://en.wikipedia.org/wiki/Main_Page"],
                load_proof=True, load_deadline=35.0, load_min_bytes=100000,
                load_probe_url="https://www.google.com/",
                line_params=LINE_PARAMS)
            cat = _verdict_category(res)
            def _par(key, url, idx):
                v = res.get(key)
                if isinstance(v, dict):
                    return v.get(url)
                if isinstance(v, list) and idx < len(v):
                    return v[idx]
                return None
            tinfo = [{"url": u,
                      "status": _par("target_status", u, i),
                      "ms": _par("target_latency", u, i),
                      "bytes": _par("target_bytes", u, i),
                      "shell": _par("target_shell", u, i)}
                     for i, u in enumerate(TARGETS)]
            return {"server": rec.get("server"), "type": rec.get("type"),
                    "category": cat, "alive": bool(res.get("alive")),
                    "target_ok": cat == "target_ok", "ms": round(
                        (time.monotonic() - t0) * 1000),
                    "raw_result_keys": sorted(res.keys()),
                    "targets": tinfo}
        finally:
            try:
                proc.terminate()
                proc.wait(timeout=3)
            except Exception:
                try:
                    proc.kill()
                except Exception:
                    pass
            cpath.unlink(missing_ok=True)


async def run_mode(mode, pool, dead, carriers, singbox, conc=6):
    carrier_cfg = None
    if mode.startswith("c") and mode[1:].isdigit():
        carrier_cfg = carriers[int(mode[1:]) - 1]
    sem = asyncio.Semaphore(conc)
    items = [(r, c, "pool") for r, c in pool] + [(r, c, "dead") for r, c in dead]
    t0 = time.monotonic()
    results = await asyncio.gather(*(
        run_one(r, c, carrier_cfg, singbox, sem) for r, c, _ in items))
    for (r, c, kind), res in zip(items, results):
        res["kind"] = kind
    wall = time.monotonic() - t0
    return {"mode": mode, "wall_s": round(wall, 1),
            "results": results}


def summarize(data):
    out = {}
    for kind in ("pool", "dead"):
        rows = [r for r in data["results"] if r["kind"] == kind]
        alive = sum(1 for r in rows if r.get("alive"))
        tok = sum(1 for r in rows if r.get("target_ok"))
        cats = {}
        for r in rows:
            cats[r["category"]] = cats.get(r["category"], 0) + 1
        out[kind] = {"n": len(rows), "alive": alive, "target_ok": tok,
                     "categories": cats}
    return out


async def amain() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--state", default="/tmp/gdata1/state.json")
    ap.add_argument("--modes", default="direct,c1,c2,c3")
    ap.add_argument("--out", default="/tmp/carrier_results")
    ap.add_argument("--peek", action="store_true")
    args = ap.parse_args()

    singbox = runner.singbox_path()
    if not singbox or not Path(singbox).exists():
        print("sing-box binary not found", file=sys.stderr)
        return 2
    pool, dead, carriers, carrier_recs = select_pool(Path(args.state))
    print(f"pool={len(pool)} dead={len(dead)} carriers="
          f"{[(r.get('server'), round(_lat(r))) for r in carrier_recs]}")
    if args.peek:
        # one direct pool node, raw result dumped for key inspection
        r, c = pool[0]
        one = await run_one(r, c, None, singbox, asyncio.Semaphore(1))
        print(json.dumps(one, indent=1, ensure_ascii=False)[:3000])
        return 0
    outdir = Path(args.out)
    outdir.mkdir(parents=True, exist_ok=True)
    for mode in args.modes.split(","):
        mode = mode.strip()
        if not mode:
            continue
        data = await run_mode(mode, pool, dead, carriers, singbox)
        (outdir / f"{mode}.json").write_text(
            json.dumps(data, ensure_ascii=False, indent=1), encoding="utf-8")
        s = summarize(data)
        print(f"[{mode}] wall={data['wall_s']}s pool: alive "
              f"{s['pool']['alive']}/{s['pool']['n']} target-ok "
              f"{s['pool']['target_ok']} cats={s['pool']['categories']} | "
              f"dead: target-ok {s['dead']['target_ok']}/{s['dead']['n']}",
              flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(asyncio.run(amain()))
