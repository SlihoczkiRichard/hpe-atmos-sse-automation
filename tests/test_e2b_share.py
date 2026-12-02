"""e2b_share.py: per-run connector shares, group sums and capacity comparison (offline, synthetic data).

Author: Slihoczki Richárd Alex (BME BSc Thesis)
Architecture: HPE Aruba SSE Cloud Edge with two-host VMware ESXi testbed.
"""

import contextlib
import csv
import io
import json
import os
import tempfile

from _helpers import OfflineTestCase, load_module

share = load_module("05-results/e2b_share.py", "e2b_share")

FIELDS = ["run_id", "sweep", "concurrency", "valid", "started_utc", "ended_utc", "attempts",
          "successful_rps", "primary_error_rate", "client_tag", "request_tag", "keepalive"]


def write_run(root, run_id, client, rps_by_sweep, start_min=30):
    d = os.path.join(root, run_id)
    os.makedirs(d)
    with open(os.path.join(d, "runs.csv"), "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=FIELDS)
        w.writeheader()
        for i, rps in enumerate(rps_by_sweep, start=1):
            w.writerow({"run_id": run_id, "sweep": i, "concurrency": 10, "valid": "True",
                        "started_utc": f"2026-12-05T18:{start_min + 2 * i:02d}:00.000+00:00",
                        "ended_utc": f"2026-12-05T18:{start_min + 2 * i + 1:02d}:00.000+00:00",
                        "attempts": 100, "successful_rps": rps, "primary_error_rate": 0.0,
                        "client_tag": client, "request_tag": f"{client}-s{i}-c10", "keepalive": "True"})
    return d


class ShareTests(OfflineTestCase):
    def test_wilson(self):
        lo, hi = share.wilson(331, 331)
        self.assertGreater(lo, 0.98)
        self.assertEqual(hi, 1.0)
        self.assertEqual(share.wilson(0, 0), (None, None))
        lo, hi = share.wilson(50, 100)
        self.assertLess(lo, 0.5)
        self.assertGreater(hi, 0.5)

    def test_end_to_end(self):
        with tempfile.TemporaryDirectory() as root:
            a1 = write_run(root, "A1", "A", [100, 110])
            b1 = write_run(root, "B1", "B", [50, 60])
            a2 = write_run(root, "A2", "A", [150, 160], start_min=40)
            b2 = write_run(root, "B2", "B", [100, 100], start_min=40)
            log = os.path.join(root, "agg.csv")
            with open(log, "w", encoding="utf-8") as f:
                f.write("second_utc,source_ip,client_tag,status,count\n"
                        "2026-12-05T18:32:00,10.0.1.122,A-s1-c10,200,100\n"
                        "2026-12-05T18:32:00,10.0.1.121,B-s1-c10,200,60\n"
                        "2026-12-05T18:32:00,10.0.1.122,B-s1-c10,200,40\n"
                        "2026-12-05T18:33:00,10.0.1.121,-,200,3\n")
            out = os.path.join(root, "out")
            with contextlib.redirect_stdout(io.StringIO()):
                code = share.main(["--nginx", log, "--runs", a1, b1, a2, b2, "--out", out,
                                   "--group", f"one={a1},{b1}", "--group", f"two={a2},{b2}",
                                   "--compare", "one:two"])
            self.assertEqual(code, 0)
            with open(os.path.join(out, "summary.json"), encoding="utf-8") as f:
                s = json.load(f)
            with self.assertRaises(SystemExit):     # never overwritten
                share.main(["--nginx", log, "--runs", a1, "--out", out])
        runs = {r["request_tag"]: r for r in s["runs"]}
        self.assertEqual(runs["A-s1-c10"]["assignment"], "C2 only")
        self.assertEqual(runs["B-s1-c10"]["assignment"], "split")
        self.assertEqual(runs["B-s1-c10"]["share_C2"], 0.4)
        self.assertEqual(runs["A-s2-c10"]["assignment"], "no log entries")
        self.assertEqual(runs["A-s1-c10"]["log_to_hey_ratio"], 1.0)
        sums = {(g["group"], g["sweep"]): g["sum_successful_rps"] for g in s["groups"]}
        self.assertEqual(sums[("one", 1)], 150.0)
        self.assertEqual(sums[("two", 2)], 260.0)
        comp = s["compare"][0]
        self.assertEqual((comp["base_median_rps"], comp["test_median_rps"]), (160.0, 255.0))
        self.assertAlmostEqual(comp["gain_median"], 255 / 160 - 1, places=4)
        self.assertIn("-", s["log_tags_without_run"])
