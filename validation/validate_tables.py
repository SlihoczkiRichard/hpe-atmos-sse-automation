#!/usr/bin/env python3
"""Independent re-computation of the values in Tables 4.2, 4.5, 4.6, 4.10 and 4.12
from the raw measurement outputs. Written separately from the processing pipeline
in 05-results/; uses only the Python standard library.

Usage: python3 validate_tables.py <results-dir>
<results-dir> must contain E1/E1-20261106-02, E2/E2-20261112-0{1..5},
E3/E3-*-{CAL2,r03,r04,r05,r06} and E4/E4-20261116-c0{5..9}.
"""
import csv, glob, json, os, statistics as st, sys
from datetime import datetime

R = sys.argv[1] if len(sys.argv) > 1 else "results"

def e1():
    print("== Table 4.2 (E1, run E1-20261106-02) ==")
    rows = [r for r in csv.DictReader(open(f"{R}/E1/E1-20261106-02/data/runs.csv")) if r["valid"] == "True"]
    lv = {}
    for r in rows:
        lv.setdefault(int(r["concurrency"]), []).append(r)
    n502 = sum(json.loads(r["status_counts_json"]).get("502", 0) for r in rows)
    print(f"valid runs {len(rows)}, attempts {sum(int(r['attempts']) for r in rows)}, HTTP 502 {n502}")
    print("c     runs succRPS(med) [min-max]   err% min-max   mean   p50    p95     p99")
    for c in sorted(lv):
        f = lambda k: [float(x[k]) for x in lv[c]]
        rps = f("successful_rps"); err = [100 * x for x in f("primary_error_rate")]
        med = [st.median(f(k)) for k in ("lat_all_responses_avg_ms", "lat_all_responses_p50_ms",
                                          "lat_all_responses_p95_ms", "lat_all_responses_p99_ms")]
        print(f"{c:<5} {len(rps)}    {st.median(rps):8.1f} [{min(rps):.1f}-{max(rps):.1f}]  "
              f"{min(err):.3f}-{max(err):.3f}  " + "  ".join(f"{m:.1f}" for m in med))

def ts(s):
    return datetime.fromisoformat(s).timestamp()

def e2():
    print("\n== Table 4.5 and 4.6 (E2, runs E2-20261112-01..05) ==")
    print("run  trigger  trig->cmd  VM_on  SSH    serves*  API_avail   (s)")
    sweeps = {}
    for d in sorted(glob.glob(f"{R}/E2/E2-20261112-0[1-5]")):
        runs = list(csv.DictReader(open(f"{d}/runs.csv")))
        ev = list(csv.DictReader(open(glob.glob(f"{d}/scaler/*events.csv")[0])))
        names = [e["event"] for e in ev]
        g = lambda k: ev[names.index(k)]
        i_pon = names.index("POWER_ON_SENT")
        thr = max(j for j in range(i_pon) if names[j] == "THRESHOLD_MET")
        pm = float(g("POWER_ON_SENT")["monotonic_s"]); pon = ts(g("POWER_ON_SENT")["timestamp_utc"])
        m = lambda k: float(g(k)["monotonic_s"]) - pm
        load0 = ts(runs[0]["started_utc"]); load2 = ts(runs[1]["started_utc"])
        trig = float(ev[thr]["monotonic_s"])
        vals = [pon - load0 - (pm - trig), pm - trig, m("VM_POWERED_ON"), m("GUEST_REACHABLE"),
                load2 - pon, m("CONNECTOR_API_REPORTED_AVAILABLE")]
        print(os.path.basename(d)[-2:], "  ", "  ".join(f"{v:6.2f}" for v in vals))
        for r in runs:
            sweeps.setdefault(int(r["sweep"]), []).append(r)
    print("* start of the second load run relative to the power-on command")
    print("load run  succRPS median [range]   p95 median (ms)")
    for k in sorted(sweeps):
        v = [float(r["successful_rps"]) for r in sweeps[k]]
        p = [float(r["lat_all_responses_p95_ms"]) for r in sweeps[k]]
        print(f"{k}         {st.median(v):.0f} [{min(v):.0f}-{max(v):.0f}]        {st.median(p):.0f}")

def e3():
    print("\n== Table 4.10 (E3) ==")
    print("run                last_OK first_fail recovery outage failed(+later) reconnect   (s)")
    rec, out = [], []
    for name in ("CAL2", "r03", "r04", "r05", "r06"):
        d = glob.glob(f"{R}/E3/E3-*-{name}")[0]
        mk = list(csv.DictReader(open(f"{d}/markers.csv")))
        f = float(next(m for m in mk if m["kind"] == "fault_injected")["monotonic_s"])
        c = float(next(m for m in mk if m["kind"] == "fault_cleared")["monotonic_s"])
        P = sorted((r for r in csv.DictReader(open(f"{d}/probes_http.csv")) if r["event"] == "probe"),
                   key=lambda r: float(r["start_mono_s"]))
        ok = lambda r: r["ok"] == "True"
        fails = [r for r in P if float(r["start_mono_s"]) >= f - 3 and not ok(r)]
        ff = float(fails[0]["end_mono_s"]) - f
        last_ok = float([r for r in P if float(r["end_mono_s"]) < f + ff and ok(r)][-1]["end_mono_s"]) - f
        first_ok = next(r for r in P if float(r["start_mono_s"]) > f + ff and ok(r))
        recovery = float(first_ok["end_mono_s"]) - f
        main = [r for r in fails if float(r["start_mono_s"]) < f + recovery]
        later = [r for r in fails if float(r["start_mono_s"]) >= f + recovery]
        outage = float(main[-1]["end_mono_s"]) - float(main[0]["start_mono_s"])
        rec.append(recovery); out.append(outage)
        print(f"{os.path.basename(d):<18} {last_ok:5.1f}  {ff:5.1f}     {recovery:6.1f}  {outage:6.1f}  "
              f"{len(main)} (+{len(later)})        {c - f:.0f}")
    print(f"median recovery {st.median(rec):.1f}, median outage {st.median(out):.1f}")

def e4():
    print("\n== Table 4.12 (E4) ==")
    print("run                       first_block  stable_block  unblock   (s)")
    for d in [f"{R}/E4/E4-20261116-c05/canary.attempt2"] + \
             [f"{R}/E4/E4-20261116-c0{i}/canary" for i in (6, 7, 8, 9)]:
        ev = {r["event"]: float(r["mono_s"]) for r in csv.DictReader(open(f"{d}/events.csv"))}
        P = sorted(csv.DictReader(open(f"{d}/probes.csv")), key=lambda r: float(r["start_mono_s"]))
        t_upd = ev["UPDATE_SENT"]
        after = [r for r in P if float(r["start_mono_s"]) >= t_upd]
        fb = next(r for r in after if r["class"] == "blocked")
        n = 0; stable = None
        for r in after:
            n = n + 1 if r["class"] == "blocked" else 0
            if n == 10:
                stable = float(r["end_mono_s"]) - t_upd; break
        t_rest = ev["RESTORE_RESPONSE"]; n = 0; unblock = None
        for r in P:
            if float(r["start_mono_s"]) < t_rest:
                continue
            n = n + 1 if r["class"] == "reachable" else 0
            if n == 10:
                unblock = float(r["end_mono_s"]) - t_rest; break
        if "COMMIT_RESPONSE" in ev:
            first = f"{float(fb['start_mono_s']) - ev['COMMIT_RESPONSE']:.2f} (from commit)"
        else:
            first = f"{float(fb['start_mono_s']) - t_upd:.1f} (from API write; manual apply)"
        print(f"{d.split('/')[-2]:<20} {first:<32} {stable:6.1f}  {unblock:5.1f}")

if __name__ == "__main__":
    e1(); e2(); e3(); e4()
