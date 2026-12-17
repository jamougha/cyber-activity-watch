#!/usr/bin/env python3
"""Cyber Activity Watch: weekly updater.

Pulls each public source, aggregates to ISO weeks (Monday 00:00 UTC start),
merges into data/weekly.csv + data/weekly.json, and recomputes the indices.

Usage:
  python scripts/update.py              # normal weekly run
  python scripts/update.py --backfill   # rebuild everything from 2023-01-02

Environment:
  CF_RADAR_TOKEN   Cloudflare API token with Radar read access (optional;
                   without it the DDoS columns keep their stored values)
  RL_CACHE_DIR     directory of ransomware.live month dumps (YYYY-MM.json)
                   to use instead of the rate-limited API during backfill
"""
from __future__ import annotations

import csv
import datetime as dt
import gzip
import io
import json
import math
import os
import statistics
import sys
import time
import urllib.error
import urllib.request
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DATA = ROOT / "data"
CACHE = DATA / "cache"
START = dt.date(2023, 1, 2)          # first Monday of 2023
BASELINE_YEAR = 2024                 # index = 100 at the median of this year
SMOOTH = 4                           # trailing weeks averaged for flow series
UA = "cyber-activity-watch (+https://github.com/jamougha/cyber-activity-watch)"

RAW_COLUMNS = [
    "ransomlook_posts",      # leak-site posts first seen by RansomLook
    "ransomwarelive_posts",  # leak-site victims dated by ransomware.live
    "kev_added",             # CVEs added to CISA KEV
    "kev_ransomware",        # ...of which flagged as used by ransomware
    "epss_expected",         # sum of EPSS scores (Monday snapshot)
    "epss_over_10pct",       # CVEs with EPSS >= 0.1
    "epss_model",            # EPSS model version of the snapshot
    "ddos_l3",               # Cloudflare network-layer attack volume (2024 median = 100)
    "ddos_l7",               # Cloudflare application-layer attack volume (2024 median = 100)
    "crypto_hacks",          # DefiLlama recorded hacks
    "crypto_usd",            # DefiLlama USD lost
]
INDEX_COLUMNS = ["idx_ransomware", "idx_exploited", "idx_exploit_pressure",
                 "idx_ddos", "idx_crypto", "composite"]
COLUMNS = ["week"] + RAW_COLUMNS + INDEX_COLUMNS


class Skipped(Exception):
    """A source deliberately not fetched this run (e.g. missing credentials)."""


def log(*a):
    print(*a, file=sys.stderr, flush=True)


# --------------------------------------------------------------------------
# helpers
# --------------------------------------------------------------------------

def monday(d: dt.date) -> dt.date:
    return d - dt.timedelta(days=d.weekday())


def week_list(today: dt.date) -> list[dt.date]:
    """All complete weeks from START up to the week that ended last Sunday."""
    last = monday(today) - dt.timedelta(days=7)
    out, w = [], START
    while w <= last:
        out.append(w)
        w += dt.timedelta(days=7)
    return out


def get(url: str, headers: dict | None = None, timeout: int = 180,
        retries: int = 3, wait: int = 20) -> bytes:
    h = {"User-Agent": UA}
    h.update(headers or {})
    last_err = None
    for attempt in range(retries):
        try:
            with urllib.request.urlopen(urllib.request.Request(url, headers=h),
                                        timeout=timeout) as r:
                return r.read()
        except urllib.error.HTTPError as e:
            last_err = e
            if e.code in (400, 401, 403, 404):
                raise
        except Exception as e:  # network hiccup
            last_err = e
        time.sleep(wait * (attempt + 1))
    raise last_err


def parse_date(s: str) -> dt.date:
    return dt.date.fromisoformat(s[:10])


# --------------------------------------------------------------------------
# sources
# --------------------------------------------------------------------------

def src_ransomlook(weeks, today):
    """RansomLook: posts by the date RansomLook first saw them.

    Deduplicated on (group, victim title): a re-post of the same victim by
    the same group is not a new victim."""
    days = (today - START).days + 14
    posts = json.loads(get(f"https://www.ransomlook.io/api/last/{days}"))
    first_seen: dict[tuple, dt.date] = {}
    for p in posts:
        key = ((p.get("group_name") or "").strip().lower(),
               " ".join((p.get("post_title") or "").lower().split()))
        d = parse_date(p["discovered"])
        if key not in first_seen or d < first_seen[key]:
            first_seen[key] = d
    c = Counter(monday(d) for d in first_seen.values())
    log(f"ransomlook: {len(posts)} posts, {len(first_seen)} unique")
    return {w: {"ransomlook_posts": c.get(w, 0)} for w in weeks}


def src_ransomwarelive(weeks, today, full: bool):
    """ransomware.live free v2 API: one month per call, 1 call/min/endpoint.

    Victims are dated by ransomware.live's 'attackdate' (the date the group
    posted / claimed the attack), which is also what the month endpoint is
    keyed on. Daily counts are cached so a weekly run only re-fetches the
    last three months (late additions are common)."""
    cache_path = CACHE / "ransomwarelive_daily.json"
    daily: dict[str, int] = json.loads(cache_path.read_text()) if cache_path.exists() else {}
    local = os.environ.get("RL_CACHE_DIR")

    months = []
    y, m = START.year, START.month
    while (y, m) <= (today.year, today.month):
        months.append((y, m))
        y, m = (y + 1, 1) if m == 12 else (y, m + 1)
    if not full:
        # last three months (late additions) + any month missing from the cache
        have = {k[:7] for k in daily}
        missing = [ym for ym in months[:-3] if f"{ym[0]}-{ym[1]:02d}" not in have]
        months = months[-3:] + missing          # freshest first
        if missing:
            log(f"ransomware.live: filling {len(missing)} missing months")

    # bounded so a blocked or slow API can never push the job past its timeout
    budget = time.monotonic() + 60 * float(os.environ.get("RL_BUDGET_MIN", "110"))
    first_call, fails = True, 0
    for y, m in months:
        records = None
        lp = Path(local) / f"{y}-{m:02d}.json" if local else None
        if lp and lp.exists() and (y, m) not in [(today.year, today.month)]:
            records = json.loads(lp.read_text())
        elif os.environ.get("RL_OFFLINE"):
            continue
        else:
            if fails >= 2 or time.monotonic() > budget:
                log(f"ransomware.live: stopping early ({fails} consecutive failures / time budget); "
                    "remaining months will be fetched next run")
                break
            if not first_call:
                time.sleep(65)
            first_call = False
            try:
                records = json.loads(get(f"https://api.ransomware.live/v2/victims/{y}/{m:02d}",
                                         retries=2, wait=70))
                fails = 0
            except Exception as e:
                fails += 1
                log(f"ransomware.live {y}-{m:02d}: FAILED ({e}); keeping cached counts")
                continue
        prefix = f"{y}-{m:02d}"
        for k in [k for k in daily if k.startswith(prefix)]:
            del daily[k]
        n = 0
        for r in records:
            ds = (r.get("attackdate") or r.get("discovered") or "")[:10]
            if ds.startswith(prefix):
                daily[ds] = daily.get(ds, 0) + 1
                n += 1
        log(f"ransomware.live {prefix}: {n} victims")

    CACHE.mkdir(parents=True, exist_ok=True)
    cache_path.write_text(json.dumps(dict(sorted(daily.items())), indent=0))
    c = Counter()
    for ds, n in daily.items():
        c[monday(dt.date.fromisoformat(ds))] += n
    return {w: {"ransomwarelive_posts": c.get(w, 0)} for w in weeks}


def src_kev(weeks, today):
    kev = json.loads(get("https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"))
    added, ransom = Counter(), Counter()
    for v in kev["vulnerabilities"]:
        w = monday(parse_date(v["dateAdded"]))
        added[w] += 1
        if (v.get("knownRansomwareCampaignUse") or "").lower() == "known":
            ransom[w] += 1
    log(f"kev: catalog {kev.get('catalogVersion')} with {kev.get('count')} entries")
    return {w: {"kev_added": added.get(w, 0), "kev_ransomware": ransom.get(w, 0)} for w in weeks}


def _epss_snapshot(day: dt.date):
    """Sum of scores, count >= 0.1 and model version for one daily file.
    Tries the Monday, then the following days if a file is missing."""
    for k in range(4):
        d = day + dt.timedelta(days=k)
        url = f"https://epss.empiricalsecurity.com/epss_scores-{d.isoformat()}.csv.gz"
        try:
            raw = gzip.decompress(get(url, retries=2, wait=10))
        except urllib.error.HTTPError as e:
            if e.code == 404:
                continue
            raise
        text = raw.decode()
        model = ""
        total, over = 0.0, 0
        for line in text.splitlines():
            if line.startswith("#"):
                for part in line[1:].split(","):
                    if part.startswith("model_version:"):
                        model = part.split(":", 1)[1]
                continue
            if line.startswith("cve,"):
                continue
            parts = line.split(",")
            if len(parts) < 2:
                continue
            s = float(parts[1])
            total += s
            over += s >= 0.1
        return round(total, 1), over, model
    return None


def src_epss(weeks, existing, full: bool):
    todo = [w for w in weeks
            if full or w >= weeks[-2] or not existing.get(w, {}).get("epss_expected")]
    out = {}

    def work(w):
        try:
            return w, _epss_snapshot(w)
        except Exception as e:
            log(f"epss {w}: FAILED ({e})")
            return w, None

    with ThreadPoolExecutor(max_workers=4) as ex:
        for w, snap in ex.map(work, todo):
            if snap:
                out[w] = {"epss_expected": snap[0], "epss_over_10pct": snap[1], "epss_model": snap[2]}
    log(f"epss: {len(out)} of {len(todo)} weeks computed")
    return out


def _cf_series(path: str, token: str, weeks) -> dict[dt.date, float]:
    """Stitch Cloudflare Radar weekly series across <=52-week windows.

    Radar scales each response so its maximum = 1. Windows overlap by eight
    weeks and each is rescaled to match the previous one on the overlap."""
    end_all = weeks[-1] + dt.timedelta(days=7)
    stitched: dict[dt.date, float] = {}
    start = START
    while True:
        end = min(start + dt.timedelta(weeks=52), end_all)
        url = (f"https://api.cloudflare.com/client/v4/radar/{path}"
               f"?dateStart={start.isoformat()}T00:00:00Z&dateEnd={end.isoformat()}T00:00:00Z"
               f"&aggInterval=1w&format=json")
        res = json.loads(get(url, headers={"Authorization": f"Bearer {token}"}))
        if not res.get("success"):
            raise RuntimeError(res.get("errors"))
        s = res["result"]["serie_0"]
        win = {parse_date(t): float(v) for t, v in zip(s["timestamps"], s["values"])}
        win = {d: v for d, v in win.items() if d < end}   # complete weeks only
        overlap = [d for d in win if d in stitched]
        if overlap:
            a = sum(stitched[d] for d in overlap)
            b = sum(win[d] for d in overlap)
            scale = a / b if b else 1.0
        else:
            scale = 1.0
        for d, v in win.items():
            if d not in stitched:
                stitched[d] = v * scale
        if end >= end_all:
            break
        start = end - dt.timedelta(weeks=8)
    base = [v for d, v in stitched.items() if d.year == BASELINE_YEAR]
    med = statistics.median(base) if base else 1.0
    return {d: round(100 * v / med, 2) for d, v in stitched.items()}


def src_cloudflare(weeks):
    token = os.environ.get("CF_RADAR_TOKEN")
    if not token:
        log("cloudflare: no CF_RADAR_TOKEN, keeping stored values")
        raise Skipped("no token")
    l3 = _cf_series("attacks/layer3/timeseries", token, weeks)
    l7 = _cf_series("attacks/layer7/timeseries", token, weeks)
    log(f"cloudflare: {len(l3)} L3 weeks, {len(l7)} L7 weeks")
    return {w: {"ddos_l3": l3.get(w), "ddos_l7": l7.get(w)} for w in weeks}


def src_defillama(weeks):
    hacks = json.loads(get("https://api.llama.fi/hacks"))
    n, usd = Counter(), defaultdict(float)
    for h in hacks:
        w = monday(dt.datetime.fromtimestamp(h["date"], dt.timezone.utc).date())
        n[w] += 1
        usd[w] += float(h.get("amount") or 0)
    log(f"defillama: {len(hacks)} hacks")
    return {w: {"crypto_hacks": n.get(w, 0), "crypto_usd": round(usd.get(w, 0.0))} for w in weeks}


# --------------------------------------------------------------------------
# indices
# --------------------------------------------------------------------------

def _num(v):
    if v is None or v == "":
        return None
    try:
        return float(v)
    except ValueError:
        return None


def index_of(rows, col, smooth=SMOOTH):
    vals = [_num(r.get(col)) for r in rows]
    sm = []
    for i in range(len(vals)):
        win = vals[max(0, i - smooth + 1): i + 1]
        sm.append(sum(win) / smooth if len(win) == smooth and None not in win else None)
    base = [s for s, r in zip(sm, rows) if s is not None and r["week"].year == BASELINE_YEAR]
    med = statistics.median(base) if base else None
    return [100 * s / med if (s is not None and med) else None for s in sm]


def chain_link_epss(rows):
    """EPSS model upgrades shift the whole score distribution overnight.
    Chain-link across them: assume no real change in the week a new model
    appears, and rescale the new model's values to continue the old level."""
    scale, prev_model, prev_linked = 1.0, None, None
    for r in rows:
        v, m = _num(r.get("epss_expected")), r.get("epss_model")
        if v is None:
            r["_epss_linked"] = None
            continue
        if prev_model is not None and m and m != prev_model and prev_linked is not None:
            scale = prev_linked / v
        r["_epss_linked"] = v * scale
        prev_model, prev_linked = (m or prev_model), r["_epss_linked"]


def geo(vals):
    vals = [v for v in vals if v is not None]
    if not vals:
        return None
    return math.exp(sum(math.log(max(v, 1.0)) for v in vals) / len(vals))


def compute_indices(rows):
    rl = index_of(rows, "ransomlook_posts")
    rw = index_of(rows, "ransomwarelive_posts")
    kev = index_of(rows, "kev_added")
    chain_link_epss(rows)
    epss = index_of(rows, "_epss_linked", smooth=1)
    l3 = index_of(rows, "ddos_l3")
    l7 = index_of(rows, "ddos_l7")
    cr = index_of(rows, "crypto_hacks")
    for i, r in enumerate(rows):
        ransom = [v for v in (rl[i], rw[i]) if v is not None]
        r["idx_ransomware"] = sum(ransom) / len(ransom) if ransom else None
        r["idx_exploited"] = kev[i]
        r["idx_exploit_pressure"] = epss[i]
        r["idx_ddos"] = geo([l3[i], l7[i]]) if (l3[i] is not None and l7[i] is not None) else None
        r["idx_crypto"] = cr[i]
        comps = [r[c] for c in INDEX_COLUMNS[:-1]]
        r["composite"] = geo(comps) if None not in comps else None
        for c in INDEX_COLUMNS:
            if r[c] is not None:
                r[c] = round(r[c], 1)


# --------------------------------------------------------------------------
# storage
# --------------------------------------------------------------------------

def load_existing() -> dict[dt.date, dict]:
    p = DATA / "weekly.csv"
    out = {}
    if p.exists():
        with p.open() as f:
            for r in csv.DictReader(f):
                w = dt.date.fromisoformat(r["week"])
                out[w] = {k: v for k, v in r.items() if k != "week" and v != ""}
    return out


def write_outputs(rows, status):
    DATA.mkdir(exist_ok=True)
    with (DATA / "weekly.csv").open("w", newline="") as f:
        wr = csv.DictWriter(f, fieldnames=COLUMNS)
        wr.writeheader()
        for r in rows:
            wr.writerow({k: ("" if r.get(k) is None else (r[k].isoformat() if k == "week" else r[k]))
                         for k in COLUMNS})
    meta = {
        "updated": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "baseline_year": BASELINE_YEAR,
        "smooth_weeks": SMOOTH,
        "source_status": status,
        "columns": COLUMNS,
        "rows": [[(r["week"].isoformat() if k == "week" else r.get(k)) for k in COLUMNS] for r in rows],
    }
    (DATA / "weekly.json").write_text(json.dumps(meta, separators=(",", ":")))


def main():
    full = "--backfill" in sys.argv
    today = dt.datetime.now(dt.timezone.utc).date()
    weeks = week_list(today)
    existing = {} if full else load_existing()
    merged: dict[dt.date, dict] = {w: dict(existing.get(w, {})) for w in weeks}
    status = {}

    skip = set(filter(None, os.environ.get("SKIP_SOURCES", "").split(",")))

    def run(name, fn):
        if name in skip:
            status[name] = "skipped"
            return
        try:
            res = fn()
            for w, vals in res.items():
                if w in merged:
                    merged[w].update({k: v for k, v in vals.items() if v is not None})
            status[name] = "ok"
        except Skipped as e:
            status[name] = f"skipped ({e})"
        except Exception as e:  # one broken source must not stop the rest
            log(f"{name}: FAILED ({e!r})")
            status[name] = f"failed: {type(e).__name__}"

    run("ransomlook", lambda: src_ransomlook(weeks, today))
    run("kev", lambda: src_kev(weeks, today))
    run("defillama", lambda: src_defillama(weeks))
    run("cloudflare", lambda: src_cloudflare(weeks))
    run("epss", lambda: src_epss(weeks, existing, full))
    run("ransomwarelive", lambda: src_ransomwarelive(weeks, today, full))

    rows = []
    for w in weeks:
        r = {"week": w}
        for c in RAW_COLUMNS:
            v = merged[w].get(c)
            if c == "epss_model":
                r[c] = v or None
            else:
                n = _num(v)
                r[c] = (int(n) if n is not None and float(n).is_integer() and c not in ("ddos_l3", "ddos_l7", "epss_expected")
                        else n)
        rows.append(r)
    compute_indices(rows)
    write_outputs(rows, status)
    log(f"wrote {len(rows)} weeks ({rows[0]['week']} .. {rows[-1]['week']}); status {status}")
    if not any(s == "ok" for s in status.values()):
        sys.exit(1)


if __name__ == "__main__":
    main()
