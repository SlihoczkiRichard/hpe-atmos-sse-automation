#!/usr/bin/env python3
"""Thesis figures (Chapter 4) regenerated from the stored measurement outputs.

Every figure of Chapter 4 is drawn from the files that lab.py and 05-results/process_results.py
write for each run; no measured value is typed in by hand. The defaults are the runs used in the
thesis (tag v1.2, results_thesis.zip); after a repeated measurement, pass the new run identifiers.

Usage:
  python 05-results/thesis_figures/make_thesis_figures.py --results results --out results/figures
  python 05-results/thesis_figures/make_thesis_figures.py --only e3 --e3-runs E3-20270110-r01,E3-20270110-r02

Inputs per experiment (relative to --results):
  E1  E1/<run>/data/runs.csv, data/levels.csv, figures/load_capacity.csv, figures/load_cpu_timeline.csv
      (the two CSV files in figures/ are written by 05-results/process_results.py)
  E2  E2/<run>/runs.csv and E2/<run>/scaler/*_events.csv, *_timeseries.csv for every repetition;
      E2/<nginx file>: per-minute request counts per connector source address on the backend
      ("<count> <HH:MM> <ip>" per line, see docs/measurement-guide.md, Experiment 2)
  E3  E3/<run>/markers.csv, probes_http.csv, probes_persistent.csv
  E4  E4/<run>/<canary dir>/summary.json
The E4 pipeline diagram (pipeline.pdf) contains no measured values.

Output: <out>/experiment1..4/*.pdf and *.png, the file names used in the thesis.
Requires matplotlib (requirements-results.txt).
"""
import argparse, csv, glob, json, os, re, sys
from datetime import datetime as D, timedelta

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.lines import Line2D
from matplotlib.patches import Patch, FancyBboxPatch

# Okabe-Ito palette (colour-blind safe), shared by all figures
BLUE, ORANGE, VERM, SKY, GREEN, GREY = "#0072B2", "#E69F00", "#D55E00", "#56B4E9", "#009E73", "#555555"
plt.rcParams.update({"font.size": 9, "axes.spines.top": False, "axes.spines.right": False,
                     "legend.frameon": False, "hatch.linewidth": 0.8})

THESIS = dict(
    e1_run="E1-20261106-02", e1_limit=1400,
    e2_runs="E2-20261112-01,E2-20261112-02,E2-20261112-03,E2-20261112-04,E2-20261112-05",
    e2_timeline_run="E2-20261112-02", e2_nginx="nginx_ip_per_min_20261112.txt",
    c1_ip="10.0.1.121", c2_ip="10.0.1.122",
    e3_runs="E3-20261109-CAL2,E3-20261109-r03,E3-20261114-r04,E3-20261114-r05,E3-20261114-r06",
    e4_runs="E4-20261116-c05/canary.attempt2,E4-20261116-c06/canary,E4-20261116-c07/canary,"
            "E4-20261116-c08/canary,E4-20261116-c09/canary",
    # run 1 was activated with "Apply Changes" in the portal; its time comes from the audit log
    e4_manual="E4-20261116-c05/canary.attempt2=2026-11-16T15:36:45+00:00",
)


def save(fig, out, name):
    os.makedirs(os.path.dirname(os.path.join(out, name)), exist_ok=True)
    for ext, kw in (("pdf", {}), ("png", {"dpi": 200})):
        fig.savefig(os.path.join(out, f"{name}.{ext}"), metadata={"CreationDate": None} if ext == "pdf" else None, **kw)
    plt.close(fig)
    print("wrote", os.path.join(out, name + ".pdf"))


def rows(path):
    with open(path, newline="") as f:
        return list(csv.DictReader(f))


# ---------------------------------------------------------------- E1
def e1(a):
    base = os.path.join(a.results, "E1", a.e1_run)
    lev = rows(os.path.join(base, "figures", "load_capacity.csv"))
    runs = rows(os.path.join(base, "data", "runs.csv"))
    levels = rows(os.path.join(base, "data", "levels.csv"))
    cs = [int(r["concurrency"]) for r in lev]
    x = list(range(len(cs)))
    lim = a.e1_limit
    fig, (a1, a2) = plt.subplots(2, 1, figsize=(7, 6.2), sharex=True, gridspec_kw={"height_ratios": [1.25, 1]})
    for i, r in enumerate(lev):
        c = cs[i]; v = float(r["successful_rps_median"])
        if r["status"] != "accepted": col, h = VERM, "xx"
        elif c > lim: col, h = ORANGE, "//"
        else: col, h = BLUE, None
        a1.bar(i, v, width=0.62, color=col, hatch=h, edgecolor="white" if h else col)
        pts = [float(q["successful_rps"]) for q in runs if int(q["concurrency"]) == c]
        a1.plot([i] * len(pts), pts, "o", color="black", ms=3.5, alpha=0.7)
        lab = f"{v:.0f}"
        if r["status"] != "accepted":
            e = [float(q["primary_error_rate_pooled"]) for q in levels if int(q["concurrency"]) == c][0]
            lab += f"\n{100*e:.1f}% errors"
        a1.text(i, max([v] + pts) + 120, lab, ha="center", va="bottom", fontsize=8.5)
    if lim in cs:
        li = cs.index(lim) + 0.5
        for ax in (a1, a2): ax.axvline(li, color=GREY, ls="--", lw=1)
        a1.text(li + 0.06, 4500, f"capacity limit: c = {lim}", fontsize=8.5, color=GREY)
    a1.set_ylim(0, 6300); a1.set_ylabel("successful throughput [1/s]")
    a1.legend(handles=[Patch(color=BLUE, label="up to the capacity limit"),
                       Patch(facecolor=ORANGE, hatch="//", edgecolor="white", label="overload (accepted, < 1% errors)"),
                       Patch(facecolor=VERM, hatch="xx", edgecolor="white", label="not accepted (≥ 1% errors)"),
                       Line2D([], [], marker="o", color="black", ls="none", ms=4, label="single 60 s run")],
              loc="upper left", ncol=2, fontsize=8, columnspacing=7.0)  # right column starts right of the capacity-limit line
    a1.grid(axis="y", color="#e5e5e5"); a1.set_axisbelow(True)
    p95 = [float(r["p95_ms_median"]) for r in lev]; p99 = [float(r["p99_ms_median"]) for r in lev]
    cpu = [float(r["cpu_not_idle_pct_mean_median"]) for r in lev]
    a2.plot(x, p95, "-o", color=BLUE, ms=5, label="p95 response time")
    a2.plot(x, p99, ":s", color=BLUE, ms=5, mfc="white", label="p99 response time")
    a2.set_yscale("log"); a2.set_ylabel("response time [ms] (log scale)")
    b2 = a2.twinx(); b2.spines["right"].set_visible(True)
    b2.plot(x, cpu, "--^", color=VERM, ms=5, label="Connector 01 CPU utilisation (mean)")
    b2.set_ylim(0, 105); b2.set_ylabel("Connector CPU utilisation [%]")
    h1, l1 = a2.get_legend_handles_labels(); h2, l2 = b2.get_legend_handles_labels()
    a2.legend(h1 + h2, l1 + l2, loc="lower right", fontsize=8)
    a2.grid(color="#e5e5e5"); a2.set_axisbelow(True)
    a2.set_xticks(x); a2.set_xticklabels(cs); a2.set_xlabel("concurrency c [parallel HTTP clients]")
    fig.tight_layout()
    save(fig, a.out, "experiment1/load_capacity")

    T = rows(os.path.join(base, "figures", "load_cpu_timeline.csv"))
    t = [float(r["t_rel_s"]) for r in T]; v = [float(r["cpu_not_idle_pct"]) for r in T]
    t0 = D.fromisoformat(T[0]["utc"])
    fig, ax = plt.subplots(figsize=(7, 3))
    s_ = (D.fromisoformat(runs[0]["started_utc"]) - t0).total_seconds()
    e_ = (D.fromisoformat(runs[-1]["ended_utc"]) - t0).total_seconds()
    ax.axvspan(s_, e_, color="#eeeeee", lw=0, label=f"load runs ({len(runs)} × 60 s)")
    ax.plot(t, v, color=BLUE, lw=0.6, label="CPU, 1 s samples")
    ax.set_ylim(0, 105); ax.set_xlim(0, t[-1]); ax.set_ylabel("Connector CPU utilisation [%]")
    ax.set_xlabel("time since the first sample [s]")
    ax.legend(loc="lower left", fontsize=8, ncol=2, bbox_to_anchor=(0, 1.0))
    fig.tight_layout()
    save(fig, a.out, "experiment1/load_cpu_timeline")


# ---------------------------------------------------------------- E2
MILESTONE_RE = re.compile(r"(VM_POWERED_ON|GUEST_REACHABLE|CONNECTOR_API_REPORTED_AVAILABLE)=verified\(\+([0-9.]+)s")


def e2_events(d):
    ev = {}
    with open(glob.glob(os.path.join(d, "scaler", "*_events.csv"))[0], newline="") as f:
        for r in csv.reader(f):
            if len(r) > 2 and r[2] not in ev: ev[r[2]] = r
    m = {k: float(v) for k, v in MILESTONE_RE.findall(ev["ACTIVATION_SUMMARY"][3])}
    return ev, m


def e2(a):
    base = os.path.join(a.results, "E2")
    # activation milestones of all repetitions, relative to the power-on command
    names = [("VM powered on", "VM_POWERED_ON"), ("Guest reachable (SSH)", "GUEST_REACHABLE"),
             ("Connector 02 serves traffic*", None), ("API reports available", "CONNECTOR_API_REPORTED_AVAILABLE")]
    vals = {n: [] for n, _ in names}
    for run in a.e2_runs.split(","):
        d = os.path.join(base, run)
        ev, m = e2_events(d)
        power_on = D.fromisoformat(ev["POWER_ON_SENT"][0])
        rr = rows(os.path.join(d, "runs.csv"))
        # upper bound: new connections are opened only at the start of the second load run
        serves = (D.fromisoformat(rr[1]["started_utc"]) - power_on).total_seconds()
        for n, k in names:
            vals[n].append(serves if k is None else m[k])
    fig, ax = plt.subplots(figsize=(8, 2.7))
    for i, (n, _) in enumerate(names):
        v = sorted(vals[n]); y = len(names) - 1 - i
        ax.plot(v, [y] * len(v), "o", color=BLUE, ms=6, alpha=0.85)
        med = v[len(v) // 2] if len(v) % 2 else (v[len(v) // 2 - 1] + v[len(v) // 2]) / 2
        ax.plot([med], [y], "|", color="black", ms=18, mew=2)
        ax.text(158, y, f"median {med:.1f} s ({v[0]:.1f}–{v[-1]:.1f} s)", va="center", fontsize=8.5)
    ax.set_yticks(range(len(names))); ax.set_yticklabels([n for n, _ in names][::-1])
    ax.set_xlim(0, 240); ax.set_xlabel("time since the power-on command [s]")
    ax.grid(axis="x", color="#eee")
    fig.tight_layout()
    save(fig, a.out, "experiment2/activation_milestones")

    # timeline of one representative repetition
    nginx = {}
    with open(os.path.join(base, a.e2_nginx)) as f:
        for line in f:
            if line.strip():
                n, hm, ip = line.split(); nginx[(hm, ip)] = int(n)
    d = os.path.join(base, a.e2_timeline_run)
    ev, m = e2_events(d)
    rr = rows(os.path.join(d, "runs.csv"))
    L0 = D.fromisoformat(rr[0]["started_utc"]); p = (D.fromisoformat(ev["POWER_ON_SENT"][0]) - L0).total_seconds()
    ts = rows(glob.glob(os.path.join(d, "scaler", "*_timeseries.csv"))[0])
    fig, (a1, a2) = plt.subplots(2, 1, figsize=(8, 5.4), sharex=True, gridspec_kw={"height_ratios": [1.1, 1]})
    for key, col, mk, lab in (("c1_cpu_pct", BLUE, "o", "Connector 01"), ("c2_cpu_pct", ORANGE, "s", "Connector 02")):
        # each CPU value is plotted at the END of its 1 s sample
        se = "c1_sample_end_s" if key.startswith("c1") else "c2_sample_end_s"
        xs = [(D.fromisoformat(q["timestamp_utc"]) - L0).total_seconds() + float(q[se]) - float(q["monotonic_s"]) for q in ts if q[key]]
        ys = [float(q[key]) for q in ts if q[key]]
        a1.plot(xs, ys, color=col, lw=1.1, marker=mk, ms=2.5, label=lab + " CPU")
    a1.axhline(80, color=GREY, ls=":", lw=1); a1.text(775, 74, "threshold 80%", ha="right", fontsize=8, color=GREY)
    marks = [(p - 0.11, "trigger and power-on command", ":"), (p + m["VM_POWERED_ON"], "VM powered on", "-."),
             (p + m["GUEST_REACHABLE"], "guest reachable (SSH)", "--"),
             (p + m["CONNECTOR_API_REPORTED_AVAILABLE"], "API reports available", "-")]
    for ax in (a1, a2):
        for xx, l, s in marks: ax.axvline(xx, color="#333", ls=s, lw=0.9, label=l if ax is a1 else None)
    a1.set_ylim(0, 100); a1.set_ylabel("CPU utilisation [%]")
    a1.legend(loc="lower center", bbox_to_anchor=(0.5, 1.0), fontsize=8, ncol=3)
    start = L0.replace(second=0, microsecond=0) - timedelta(minutes=1)
    for k in range(16):
        tt = start + timedelta(minutes=k); hm = tt.strftime("%H:%M"); xx = (tt - L0).total_seconds()
        v1 = nginx.get((hm, a.c1_ip), 0) / 60; v2 = nginx.get((hm, a.c2_ip), 0) / 60
        a2.bar(xx, v1, width=58, align="edge", color=BLUE, label="via Connector 01" if k == 0 else None)
        a2.bar(xx, v2, width=58, align="edge", bottom=v1, color=ORANGE, hatch="//", edgecolor="white",
               label="via Connector 02" if k == 0 else None)
    for i, r in enumerate(rr):
        s_ = (D.fromisoformat(r["started_utc"]) - L0).total_seconds(); e_ = (D.fromisoformat(r["ended_utc"]) - L0).total_seconds()
        a2.plot([s_, e_], [float(r["successful_rps"])] * 2, color="black", lw=2,
                label="successful RPS of each load run (hey)" if i == 0 else None)
    a2.set_ylim(0, 5800); a2.set_ylabel("requests per second [1/s]"); a2.set_xlabel("time since load start [s]")
    a2.set_xlim(-60, 780); a2.legend(loc="upper right", fontsize=8, ncol=3)
    fig.tight_layout()
    save(fig, a.out, "experiment2/scaleout_timeline")


# ---------------------------------------------------------------- E3
def e3(a):
    reps = a.e3_runs.split(",")
    fig, ax = plt.subplots(figsize=(8, 3.4))
    for i, run in enumerate(reps):
        d = os.path.join(a.results, "E3", run); y = len(reps) - 1 - i; M = {}
        for r in rows(os.path.join(d, "markers.csv")): M.setdefault(r["kind"], D.fromisoformat(r["utc"]))
        F = M["fault_injected"]; C = M.get("fault_cleared")
        pr = [r for r in rows(os.path.join(d, "probes_http.csv")) if r["event"] == "probe"]
        tt = [(D.fromisoformat(r["end_utc"]) - F).total_seconds() for r in pr]
        ok = [t for t, r in zip(tt, pr) if t <= 840 and r["ok"] == "True"]
        bad = [t for t, r in zip(tt, pr) if t <= 840 and r["ok"] != "True"]
        ax.vlines(ok, y - 0.3, y + 0.3, color=SKY, lw=0.6)
        ax.vlines(bad, y - 0.3, y + 0.3, color=VERM, lw=0.9)
        if C: ax.plot([(C - F).total_seconds()], [y + 0.42], marker="v", color="black", ms=6, ls="none")
        pp = [r for r in rows(os.path.join(d, "probes_persistent.csv")) if r["event"] == "exchange" and r["ok"] != "True"]
        if pp: ax.plot([(D.fromisoformat(pp[0]["end_utc"]) - F).total_seconds()], [y - 0.42],
                       marker="^", color=GREY, mfc="white", ms=5, ls="none")
        rec = [t for t in ok if bad and t > bad[0]]
        ax.text(870, y, f"{rec[0]:.1f} s" if rec else "–", va="center", fontsize=8.5)
    ax.axvline(0, color="black", ls="--", lw=1)
    ax.set_yticks(range(len(reps))); ax.set_yticklabels([f"Rep. {k}" for k in range(len(reps), 0, -1)])
    ax.set_xlim(-70, 930); ax.set_ylim(-0.7, len(reps) - 0.3)
    ax.set_xlabel("time since the fault (Connector 02 network adapter disconnected) [s]")
    ax.text(870, len(reps) - 0.45, "recovery", fontsize=8, color=GREY)
    ax.legend(handles=[Line2D([], [], color=SKY, lw=3, label="HTTP probe succeeded"),
                       Line2D([], [], color=VERM, lw=3, label="HTTP probe timed out"),
                       Line2D([], [], marker="v", color="black", ls="none", label="Connector 02 reconnected"),
                       Line2D([], [], marker="^", color=GREY, mfc="white", ls="none", label="persistent probe closed after 2 s timeout")],
              loc="upper center", bbox_to_anchor=(0.5, -0.22), ncol=4, fontsize=8)
    fig.tight_layout()
    save(fig, a.out, "experiment3/failover_timeline")


# ---------------------------------------------------------------- E4
def e4(a):
    manual = dict(kv.split("=", 1) for kv in a.e4_manual.split(";") if kv)
    out = []
    for i, run in enumerate(a.e4_runs.split(","), 1):
        with open(os.path.join(a.results, "E4", run, "summary.json")) as f:
            s = json.load(f)
        if s.get("run_validity") != "valid":
            sys.exit(f"E4 run {run} is not marked valid")
        L = s["observed_blocking_latency_ms"]
        if run in manual:
            act = "manual apply"
            fb = (D.fromisoformat(s["timeline"]["T_first_blocked"]["start_utc"]) - D.fromisoformat(manual[run])).total_seconds()
        else:
            act = "API commit"
            fb = L["from_commit_response"]["first_blocked_start_ms"] / 1000
        st = L["from_update_sent"]["stable_run_confirmed_end_ms"] / 1000
        ub = s["restore"]["access_confirmed_after_restore_response_ms"] / 1000
        out.append((f"Run {i}", act, fb, st, ub))
    FAST, SLOW, STAB, UNB = "#1565c0", "#c62828", "#212121", "#2e7d32"
    fig, (ax, bx) = plt.subplots(1, 2, figsize=(9, 3.4), gridspec_kw={"width_ratios": [3, 1.2]}, sharey=True)
    n = len(out)
    for i, (lab, act, fb, st, ub) in enumerate(out):
        y = n - 1 - i; slow = fb > 100
        ax.barh(y, fb, color=SLOW if slow else FAST, height=0.55)
        ax.plot(st, y, marker="D", color=STAB, ms=5, ls="none")
        txt = (f"≈{fb:.0f} s" if act == "manual apply" else f"{fb:.1f} s") if slow else f"{fb:.2f} s"
        ax.text(max(fb, st) * 1.35 if slow else fb * 1.12, y, txt, va="center", ha="left", fontsize=8.5, color="#212121")
        bx.barh(y, ub, color=UNB, height=0.55)
        bx.text(ub + 0.4, y, f"{ub:.1f} s", va="center", fontsize=8.5)
    ax.set_xscale("log"); ax.set_xlim(0.2, 3000)
    ax.set_yticks(range(n)); ax.set_yticklabels([f"{r[0]}\n({r[1]})" for r in out][::-1], fontsize=8.5)
    ax.set_xlabel("time [s] (log scale)")
    ax.set_title("Activation → first block (bars); API update → stable block (◆)", fontsize=9.5)
    bx.set_xlim(0, 20); bx.set_xlabel("time to access [s]"); bx.set_title("Restore → access", fontsize=10)
    for ax_ in (ax, bx):
        ax_.grid(axis="x", color="#ddd", lw=0.6); ax_.set_axisbelow(True)
    def runs_label(nums):
        if not nums: return "none"
        if len(nums) > 2 and nums == list(range(nums[0], nums[-1] + 1)): return f"runs {nums[0]}–{nums[-1]}"
        return ("run " if len(nums) == 1 else "runs ") + (", ".join(map(str, nums[:-1])) + " and " if len(nums) > 1 else "") + str(nums[-1])
    fast = [i for i, r in enumerate(out, 1) if r[2] <= 100]; slow_ = [i for i, r in enumerate(out, 1) if r[2] > 100]
    fig.legend(handles=[Patch(color=FAST, label="first block, " + runs_label(fast)), Patch(color=SLOW, label="first block, " + runs_label(slow_)),
                        Line2D([], [], marker="D", color=STAB, ls="none", label="stable block (10 probes)"),
                        Patch(color=UNB, label="stable access after restore")],
               loc="lower center", ncol=4, frameon=False, fontsize=8)
    fig.tight_layout(rect=(0, 0.08, 1, 1))
    save(fig, a.out, "experiment4/blocking_delay")

    # pipeline diagram (no measured values)
    fig, ax = plt.subplots(figsize=(8, 3.6)); ax.set_xlim(0, 100); ax.set_ylim(0, 46); ax.axis("off")
    def box(x, y, w, h, title, sub, col):
        ax.add_patch(FancyBboxPatch((x, y), w, h, boxstyle="round,pad=0.4,rounding_size=1.2", fc=col, ec="#333", lw=0.8))
        ax.text(x + w / 2, y + h - 2.6, title, ha="center", va="top", fontsize=8.8, weight="bold")
        ax.text(x + w / 2, y + h - 6.6, sub, ha="center", va="top", fontsize=7.6, linespacing=1.25)
    def arrow(x1, y1, x2, y2):
        ax.annotate("", xy=(x2, y2), xytext=(x1, y1), arrowprops=dict(arrowstyle="-|>", color="#333", lw=1))
    ax.text(0.5, 44.5, "Synchronisation (repeatable, no activation)", fontsize=9, weight="bold", color=BLUE)
    box(1, 26, 21, 15, "URLhaus feed", "recent malware URLs\n(CSV export,\nauthentication key)", "#e8f1f8")
    box(27, 26, 22, 15, "Processing", "URL → host name\nshared hosting excluded\n25 newest hosts\n(IP indicators only stored)", "#e8f1f8")
    box(54, 26, 21, 15, "Sync script", "plan → apply → plan\nmanagement API\nmanaged-by tag", "#e8f1f8")
    box(80, 26, 19, 15, "Managed category", "25 hosts;\nforeign category\nleft untouched", "#e8f1f8")
    arrow(22.5, 33.5, 26.5, 33.5); arrow(49.5, 33.5, 53.5, 33.5); arrow(75.5, 33.5, 79.5, 33.5)
    ax.text(0.5, 20.5, "Canary measurement (timed)", fontsize=9, weight="bold", color=VERM)
    box(1, 2, 21, 15, "Category update", "canary host added\nthrough the API", "#fbeee6")
    box(27, 2, 22, 15, "Activation", "API commit\n(one run: manual\napply in the portal)", "#fbeee6")
    box(54, 2, 21, 15, "Secure Web Gateway", "block rule for the test\ncategory, SSL inspection", "#fbeee6")
    box(80, 2, 19, 15, "Canary client", "laptop with agent;\nprobe every 500 ms;\n403 + block page", "#fbeee6")
    arrow(22.5, 9.5, 26.5, 9.5); arrow(49.5, 9.5, 53.5, 9.5); arrow(75.5, 9.5, 79.5, 9.5)
    ax.text(89.5, 24.2, "not assigned to a blocking rule", ha="center", fontsize=7.4, color=GREY, style="italic")
    fig.tight_layout()
    save(fig, a.out, "experiment4/pipeline")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--results", default="results", help="results directory with E1/ E2/ E3/ E4/ (default: results)")
    ap.add_argument("--out", default="results/figures", help="output directory (default: results/figures, ignored by git)")
    ap.add_argument("--only", default="e1,e2,e3,e4", help="comma-separated subset, e.g. e2,e4")
    ap.add_argument("--e1-run", default=THESIS["e1_run"])
    ap.add_argument("--e1-limit", type=int, default=THESIS["e1_limit"], help="capacity limit to mark (concurrency)")
    ap.add_argument("--e2-runs", default=THESIS["e2_runs"], help="comma-separated E2 repetitions")
    ap.add_argument("--e2-timeline-run", default=THESIS["e2_timeline_run"])
    ap.add_argument("--e2-nginx", default=THESIS["e2_nginx"], help="per-minute backend counts, relative to <results>/E2")
    ap.add_argument("--c1-ip", default=THESIS["c1_ip"], help="private source address of Connector 01")
    ap.add_argument("--c2-ip", default=THESIS["c2_ip"], help="private source address of Connector 02")
    ap.add_argument("--e3-runs", default=THESIS["e3_runs"], help="comma-separated E3 repetitions")
    ap.add_argument("--e4-runs", default=THESIS["e4_runs"], help="comma-separated <run>/<canary dir>")
    ap.add_argument("--e4-manual", default=THESIS["e4_manual"],
                    help="runs activated manually: '<run>/<dir>=<UTC apply time>;...' (empty if none)")
    a = ap.parse_args()
    for name in a.only.split(","):
        {"e1": e1, "e2": e2, "e3": e3, "e4": e4}[name.strip().lower()](a)


if __name__ == "__main__":
    main()
