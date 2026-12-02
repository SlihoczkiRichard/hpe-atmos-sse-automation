#!/usr/bin/env python3
"""E2b: how the SSE edge distributes load clients across the connectors of one connector zone.

Author: Slihoczki Richárd Alex (BME BSc Thesis)
Architecture: HPE Aruba SSE Cloud Edge with two-host VMware ESXi testbed.

Inputs (read only)
  --nginx CSV ...   output of e2b_nginx_aggregate.sh (second_utc,source_ip,client_tag,status,count);
                    the source address is the connector that forwarded the request
  --runs DIR ...    run_hey_stepped.py result folders (runs.csv with request_tag), one per client run
  --group NAME=DIR,DIR,...   runs that ran AT THE SAME TIME (e.g. clients A and B of one repetition);
                    their successful RPS is summed per sweep (repeatable)
  --compare BASE:TEST  capacity comparison of two groups (e.g. one connector vs two connectors)
  --connectors      address map, default 10.0.1.121=C1,10.0.1.122=C2

Outputs (new folder --out, never overwritten)
  share_by_run.csv  per hey run: requests in the access log per connector, share of C2 with a 95 %
                    Wilson interval, the assignment (C1 only / C2 only / split), hey's successful RPS
                    and attempts, and log_to_hey_ratio as a completeness check (should be ~1.0)
  per_second.csv    second_utc, client, connector, requests (all statuses)
  groups.csv        per group and sweep: summed successful RPS and the overlap of the member runs
  compare.csv       per comparison: median/min/max summed RPS of both groups and the gain
  summary.json      all of the above plus the input file list
  per_second.png/.pdf  requests per second per connector (only if matplotlib is installed)

Interpretation
  Per-connection random or round-robin balancing predicts a C2 share near 0.5 for EVERY run; a share
  of 0 or 1 with a narrow interval means the run was pinned to one connector. A run is "C1 only" or
  "C2 only" if at least 99 % of its logged requests came through that connector.
"""
import argparse
import csv
import json
import math
import os
import re
import statistics
import sys
from collections import defaultdict
from datetime import datetime, timezone

TAG_SUFFIX = re.compile(r"-s\d+-c\d+$")
PINNED = 0.99


def wilson(k, n, z=1.96):
    """95 % Wilson score interval of a proportion k/n; (None, None) for n = 0."""
    if n == 0:
        return None, None
    p = k / n
    d = 1 + z * z / n
    centre = (p + z * z / (2 * n)) / d
    half = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return max(0.0, centre - half), min(1.0, centre + half)


def client_of(tag):
    return "-" if tag in ("", "-") else TAG_SUFFIX.sub("", tag)


def parse_connectors(text):
    out = {}
    for item in text.split(","):
        ip, _, name = item.partition("=")
        if not ip.strip() or not name.strip():
            raise ValueError(f"bad --connectors item {item!r} (use IP=NAME)")
        out[ip.strip()] = name.strip()
    return out


def read_nginx(paths, connectors):
    """{request_tag: {connector: count}}, {(second, client, connector): count}."""
    by_tag = defaultdict(lambda: defaultdict(int))
    per_second = defaultdict(int)
    for path in paths:
        with open(path, encoding="utf-8", newline="") as f:
            reader = csv.DictReader(f)
            missing = {"second_utc", "source_ip", "client_tag", "status", "count"} - set(reader.fieldnames or [])
            if missing:
                raise ValueError(f"{path}: missing columns {sorted(missing)}")
            for row in reader:
                conn = connectors.get(row["source_ip"], "other")
                n = int(row["count"])
                by_tag[row["client_tag"]][conn] += n
                per_second[(row["second_utc"], client_of(row["client_tag"]), conn)] += n
    return by_tag, per_second


def read_runs(run_dir):
    with open(os.path.join(run_dir, "runs.csv"), encoding="utf-8", newline="") as f:
        rows = list(csv.DictReader(f))
    if rows and "request_tag" not in rows[0]:
        raise ValueError(f"{run_dir}: runs.csv has no request_tag column (run without --client-tag?)")
    for r in rows:
        r["_dir"] = run_dir
    return rows


def _f(value):
    return float(value) if value not in (None, "") else None


def share_rows(runs, by_tag, names):
    out = []
    for r in runs:
        counts = by_tag.get(r["request_tag"], {})
        total = sum(counts.values())
        c1, c2 = counts.get(names[0], 0), counts.get(names[1], 0)
        lo, hi = wilson(c2, c1 + c2)
        share2 = c2 / (c1 + c2) if c1 + c2 else None
        if share2 is None:
            assignment = "no log entries"
        elif share2 >= PINNED:
            assignment = f"{names[1]} only"
        elif share2 <= 1 - PINNED:
            assignment = f"{names[0]} only"
        else:
            assignment = "split"
        attempts = _f(r.get("attempts"))
        out.append({
            "run_id": r["run_id"], "client": r.get("client_tag", ""), "request_tag": r["request_tag"],
            "sweep": int(r["sweep"]), "concurrency": int(r["concurrency"]), "keepalive": r.get("keepalive", ""),
            "started_utc": r["started_utc"], "ended_utc": r["ended_utc"], "valid": r["valid"],
            f"log_{names[0]}": c1, f"log_{names[1]}": c2, "log_other": counts.get("other", 0), "log_total": total,
            f"share_{names[1]}": None if share2 is None else round(share2, 5),
            f"share_{names[1]}_ci95_low": None if lo is None else round(lo, 5),
            f"share_{names[1]}_ci95_high": None if hi is None else round(hi, 5),
            "assignment": assignment,
            "hey_attempts": attempts, "hey_successful_rps": _f(r.get("successful_rps")),
            "hey_primary_error_rate": _f(r.get("primary_error_rate")),
            "log_to_hey_ratio": round(total / attempts, 4) if attempts else None,
        })
    return out


def _ts(text):
    return datetime.fromisoformat(text).astimezone(timezone.utc)


def group_rows(groups, runs_by_dir):
    out = []
    for name, dirs in groups.items():
        sweeps = defaultdict(list)
        for d in dirs:
            for r in runs_by_dir[d]:
                sweeps[int(r["sweep"])].append(r)
        for sweep, members in sorted(sweeps.items()):
            valid = [m for m in members if m["valid"] == "True" and m.get("successful_rps")]
            starts = [_ts(m["started_utc"]) for m in members]
            ends = [_ts(m["ended_utc"]) for m in members]
            overlap = (min(ends) - max(starts)).total_seconds()
            longest = max((e - s).total_seconds() for s, e in zip(starts, ends))
            out.append({
                "group": name, "sweep": sweep, "members": len(members), "valid_members": len(valid),
                "complete": len(valid) == len(dirs),
                "sum_successful_rps": round(sum(float(m["successful_rps"]) for m in valid), 3)
                if len(valid) == len(dirs) else None,
                "per_client_rps": "; ".join(f"{m.get('client_tag', '')}={m.get('successful_rps', '')}" for m in members),
                "overlap_sec": round(overlap, 1),
                "overlap_fraction": round(max(0.0, overlap) / longest, 3) if longest > 0 else None,
            })
    return out


def compare_rows(pairs, grows):
    out = []
    for base, test in pairs:
        b = [g["sum_successful_rps"] for g in grows if g["group"] == base and g["sum_successful_rps"] is not None]
        t = [g["sum_successful_rps"] for g in grows if g["group"] == test and g["sum_successful_rps"] is not None]
        if not b or not t:
            out.append({"base": base, "test": test, "note": "a group has no complete sweep"})
            continue
        mb, mt = statistics.median(b), statistics.median(t)
        out.append({"base": base, "test": test, "base_n": len(b), "test_n": len(t),
                    "base_median_rps": mb, "base_min": min(b), "base_max": max(b),
                    "test_median_rps": mt, "test_min": min(t), "test_max": max(t),
                    "gain_median": round(mt / mb - 1, 4),
                    "gain_worst_case": round(min(t) / max(b) - 1, 4),
                    "gain_best_case": round(max(t) / min(b) - 1, 4)})
    return out


def write_csv(path, rows):
    fields = []
    for r in rows:
        fields += [k for k in r if k not in fields]
    with open(path, "x", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=fields or ["empty"])
        w.writeheader()
        for r in rows:
            w.writerow({k: "" if r.get(k) is None else r.get(k) for k in fields})


def plot(out_dir, per_second, names):
    try:
        import matplotlib
        matplotlib.use("Agg")
        import matplotlib.pyplot as plt
    except ImportError:
        return "matplotlib not installed: no figure"
    seconds = sorted({s for s, _, _ in per_second})
    if not seconds:
        return "no data: no figure"
    t0 = _ts(seconds[0] + "+00:00")
    clients = sorted({c for _, c, _ in per_second})
    fig, axes = plt.subplots(len(clients), 1, figsize=(9, 1.8 + 1.6 * len(clients)), sharex=True, squeeze=False)
    colours = {names[0]: "#1f77b4", names[1]: "#e67e22", "other": "#999999"}
    for ax, client in zip(axes[:, 0], clients):
        for conn in (names[0], names[1], "other"):
            xs = [(_ts(s + "+00:00") - t0).total_seconds() for s in seconds]
            ys = [per_second.get((s, client, conn), 0) for s in seconds]
            if any(ys):
                ax.plot(xs, ys, lw=0.9, color=colours[conn], label=conn)
        ax.set_ylabel(f"{client}\nrequests/s", fontsize=8)
        ax.legend(fontsize=7, frameon=False, loc="upper right")
        for side in ("top", "right"):
            ax.spines[side].set_visible(False)
    axes[-1, 0].set_xlabel(f"time since {seconds[0]} UTC [s]")
    fig.tight_layout()
    fig.savefig(os.path.join(out_dir, "per_second.png"), dpi=160)
    fig.savefig(os.path.join(out_dir, "per_second.pdf"))
    return "per_second.png/.pdf"


def parse_args(argv):
    p = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    p.add_argument("--nginx", nargs="+", required=True)
    p.add_argument("--runs", nargs="+", required=True)
    p.add_argument("--group", action="append", default=[], help="NAME=DIR,DIR,...")
    p.add_argument("--compare", action="append", default=[], help="BASE_GROUP:TEST_GROUP")
    p.add_argument("--connectors", default="10.0.1.121=C1,10.0.1.122=C2")
    p.add_argument("--out", required=True)
    return p.parse_args(argv)


def main(argv=None):
    a = parse_args(argv)
    connectors = parse_connectors(a.connectors)
    names = list(dict.fromkeys(connectors.values()))
    if len(names) != 2:
        raise SystemExit("--connectors must name exactly two connectors")
    groups = {}
    for g in a.group:
        name, _, dirs = g.partition("=")
        groups[name] = [os.path.normpath(d) for d in dirs.split(",") if d]
    pairs = [tuple(c.split(":", 1)) for c in a.compare]
    for base, test in pairs:
        for name in (base, test):
            if name not in groups:
                raise SystemExit(f"--compare names unknown group {name!r}")
    run_dirs = [os.path.normpath(d) for d in a.runs]
    for dirs in groups.values():
        for d in dirs:
            if d not in run_dirs:
                raise SystemExit(f"group member {d} is not listed in --runs")
    if os.path.exists(a.out):
        raise SystemExit(f"{a.out} exists; nothing was overwritten")

    by_tag, per_second = read_nginx(a.nginx, connectors)
    runs_by_dir = {d: read_runs(d) for d in run_dirs}
    shares = share_rows([r for d in run_dirs for r in runs_by_dir[d]], by_tag, names)
    grows = group_rows(groups, runs_by_dir)
    comps = compare_rows(pairs, grows)
    known = {r["request_tag"] for r in shares}
    unmatched = {t: dict(c) for t, c in by_tag.items() if t not in known}

    os.makedirs(a.out)
    write_csv(os.path.join(a.out, "share_by_run.csv"), shares)
    write_csv(os.path.join(a.out, "per_second.csv"),
              [{"second_utc": s, "client": c, "connector": k, "requests": n}
               for (s, c, k), n in sorted(per_second.items())])
    write_csv(os.path.join(a.out, "groups.csv"), grows)
    write_csv(os.path.join(a.out, "compare.csv"), comps)
    figure = plot(a.out, per_second, names)
    summary = {"inputs": {"nginx": a.nginx, "runs": run_dirs, "groups": groups, "compare": a.compare,
                          "connectors": connectors},
               "pinned_threshold": PINNED, "runs": shares, "groups": grows, "compare": comps,
               "log_tags_without_run": unmatched, "figure": figure}
    with open(os.path.join(a.out, "summary.json"), "x", encoding="utf-8") as f:
        json.dump(summary, f, indent=2)

    print(f"{'request_tag':32} {'assignment':10} {'share_' + names[1]:>9}  {'log/hey':>7}  {'succ. RPS':>9}")
    for r in shares:
        s = r[f"share_{names[1]}"]
        print(f"{r['request_tag']:32} {r['assignment']:10} {'' if s is None else f'{s:.3f}':>9}  "
              f"{'' if r['log_to_hey_ratio'] is None else r['log_to_hey_ratio']:>7}  "
              f"{'' if r['hey_successful_rps'] is None else r['hey_successful_rps']:>9}")
    for c in comps:
        if "gain_median" in c:
            print(f"[+] {c['test']} vs {c['base']}: median {c['test_median_rps']:.0f} vs {c['base_median_rps']:.0f} 1/s, "
                  f"gain {c['gain_median']:+.1%} (range {c['gain_worst_case']:+.1%} .. {c['gain_best_case']:+.1%})")
    if unmatched:
        print(f"[i] log tags without a run folder: {', '.join(sorted(unmatched))}")
    print(f"[+] {a.out}  ({figure})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
