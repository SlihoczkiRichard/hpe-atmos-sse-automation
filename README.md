# HPE Aruba SSE Connector Evaluation Framework

Measurement and automation tooling for a BSc thesis at the Budapest University of Technology and
Economics (BME VIK) on HPE Aruba Networking SSE (Axis Atmos) connectors. The testbed is an HPE
Aruba SSE Cloud Edge setup with two VMware ESXi hosts, one connector VM per host.

> **Status:** this repository is the measurement code of the BSc thesis *Empirical Evaluation of
> Performance, Scalability, and Threat Protection in Connector-Based Zero Trust Architecture*
> (BME VIK, 2026). The tag **`v1.3`** is the version used in the thesis. The raw measurement
> outputs from which the thesis tables were computed are attached to the `v1.3` release as
> `results_thesis.zip`. All components are also covered by offline tests (simulated clocks,
> mocked SSH/HTTP/API and synthetic data). Figures produced from dry-run data are watermarked
> **SIMULATED – NOT A REAL MEASUREMENT** and are not experimental results.

### Main results (tested configuration, connector version 4.7.0)

| # | Result |
|---|---|
| E1 | A 2-vCPU / 4 GB connector peaked at c = 1400 concurrent clients: median 3888.5 successful responses/s, p95 609 ms; throughput fell and response times grew to seconds above this level, with error rates below 1 % up to c = 2000. |
| E2 | The CPU-threshold controller powered on the preinstalled standby connector through the vCenter REST API in every repetition: VM on after ~5 s, guest reachable after ~27 s, carrying traffic no later than 78–103 s, reported Available after 123–149 s. An equal-size second connector added no capacity (the edge used one connector at a time); 4 instead of 2 vCPUs raised peak throughput by 33 %. |
| E3 | After the network adapter of the traffic-carrying connector was disconnected, the service recovered through the other connector after a median of 301.5 s; no request succeeded in between. |
| E4 | URLhaus indicators were synchronised into a managed web category. The first block appeared ~1 s after activation in three runs and after 10–11 minutes in two; unblocking always took < 15 s. |

Details and limitations: see the thesis and [docs/validation-status.md](docs/validation-status.md).

## The four experiments

| # | Question | Module |
|---|---|---|
| 1 | Capacity and load tolerance of access through a connector | `01-load-test/` |
| 2 | CPU-threshold activation of a preinstalled, powered-off standby connector VM (power-on through the vCenter REST API in the thesis; ESXi SSH and manual backends also implemented; no cloning) | `02-scaler-poc/` |
| 3 | Availability and recovery during a manually injected connector failure | `03-failover/` |
| 4 | URLhaus indicator synchronisation and the *perceived* SWG blocking delay, measured with an own, harmless canary host | `04-threat-intel/` |

`00-preflight/` checks testbed assumptions read-only; `05-results/` processes the outputs of all
four experiments into figures, CSV files and a processing manifest.

Naming: the thesis calls the E2 mechanism *scale-up* (switching to a preconfigured, larger standby
connector). In the code, the activation threshold keeps its original name `scale-out`
(`--scale-out-pct`, `CPU_SCALE_OUT_THRESHOLD`); it is the same 80 % CPU trigger. E2b is the
repository name of the connector-selection tests D1–D10 of the thesis; no load sharing was observed.

## Repository structure

```text
hpe-atmos-sse-automation/
├── 00-preflight/        read-only testbed pre-flight check
├── 01-load-test/        hey/k6 load tests, iperf3 path comparison, connector-VM telemetry (sar)
├── 02-scaler-poc/       CPU-threshold activation daemon for the standby connector VM
├── 03-failover/         TCP/HTTP/persistent availability probes, operator markers, analysis
├── 04-threat-intel/     URLhaus sync into a custom web category; canary blocking experiment
├── 05-results/          common result processing and figures (scan -> reviewed spec -> process)
│   └── thesis_figures/  the seven Chapter 4 figures of the thesis, regenerated from stored outputs
├── validation/          independent re-computation of the thesis tables from the stored outputs
├── lab.py               optional menu / one-command runner over the scripts above
├── docs/                architecture, measurement guide, validation status
├── tests/               offline test suite (unittest; no network)
├── .env.example         configuration template (copy to .env; never commit .env)
├── requirements*.txt    Python dependencies (measurement / development / result processing)
└── LICENSE              MIT
```

## Prerequisites

- Python 3 (the offline test suite was run with Python 3.13 on Windows 11).
- Python packages: `requirements.txt` (measurement tools), `requirements-results.txt` (figures),
  `requirements-dev.txt` (optional pytest; the suite itself uses `unittest`).
- External tools, depending on the experiment: [`hey`](https://github.com/rakyll/hey),
  [`k6`](https://k6.io/), `iperf3`, and `sysstat` (`sar`, `sadf`) on the connector VMs.
- For live runs: an Atmos Admin API token, SSH access to the connector VMs and the ESXi host,
  host keys in `known_hosts`, and the operator prerequisites listed in
  [docs/validation-status.md](docs/validation-status.md).

## Installation

```bash
git clone https://github.com/SlihoczkiRichard/hpe-atmos-sse-automation.git
cd hpe-atmos-sse-automation
python -m pip install -r requirements.txt -r requirements-results.txt
cp .env.example .env    # then edit .env; secrets are read from the environment only
```

## Quick start (offline, no testbed needed)

Run the offline test suite (no network, SSH or API access; Bash- and node-based tests are
skipped with a reason if no suitable runtime is present):

```bash
python -m unittest discover -s tests
```

Try the simulated modes (every output is labelled as simulated):

```bash
python 01-load-test/run_hey_stepped.py --dry-run --run-id DEMO-1
python 02-scaler-poc/scaler_daemon.py --dry-run
python 03-failover/failover_probe.py run --probe tcp --run-id DEMO-1 --dry-run --duration-sec 60
python 03-failover/failover_probe.py analyze --probe tcp --run-id DEMO-1
```

Note: `--help` and `--dry-run` never read `.env` (they use an empty, synthetic configuration);
the live modes load `.env` from the working directory and report its errors only when they need
the affected value.

For live measurements follow [docs/measurement-guide.md](docs/measurement-guide.md), starting with
the low-load, single-connector pilot.

## Reproducing the thesis tables

Download `results_thesis.zip` from the `v1.3` release and unpack it in the repository root (it
creates `results/E1` … `results/E4` with the runs used in the thesis), then run:

```bash
python3 validation/validate_tables.py results
```

The script uses only the Python standard library and shares no code with `05-results/`. It recomputes
Tables 4.3 (E1), 4.5 and 4.6 (E2), 4.9 (E3) and 4.10 (E4) of the thesis; the expected output is in
`validation/validate_output.txt`.

## Regenerating the thesis figures

All seven figures of Chapter 4 are drawn from the same stored outputs (matplotlib, see
`requirements-results.txt`):

```bash
python3 05-results/thesis_figures/make_thesis_figures.py --results results --out results/figures
```

The defaults are the runs used in the thesis. After a repeated measurement, pass the new run
identifiers, for example `--only e3 --e3-runs E3-<date>-r01,E3-<date>-r02`; `--help` lists all
options (run IDs per experiment, the E2 backend count file, the connector source addresses, and
the manual activation time of an E4 run).

## Versions

| Tag | Meaning |
|---|---|
| `v1.3` | Final thesis submission; release with `results_thesis.zip` (raw outputs and final figures) |
| `v1.2` | Thesis version before the final figure adjustments |
| `v1.1` | Version used for the E2b connector-selection measurements |
| `v1.0` | Measurement code after experiments E1–E4 |
| `e3-20261109` | Commit recorded by the E3 runs of 2026-11-09 (kept for provenance; see docs/validation-status.md) |

## Optional menu: `lab.py`

The same procedures are also available from a menu on the load-generator host. It calls the scripts
above with the same arguments and records every command, the code commit and the parameters in
`lab_run.json` next to the results:

```bash
python3 lab.py               # menu: check, preflight, E1-E4, process results / regenerate figures, settings
python3 lab.py e1            # E1 end to end: C1 telemetry over SSH, client sar, hey, exports, figures
python3 lab.py e1 --dry-run  # offline practice (synthetic data, figures watermarked SIMULATED)
```

It needs key-based SSH to the connector VM (no passwords) and runs itself inside tmux. Details:
[docs/measurement-guide.md](docs/measurement-guide.md#menu-driven-runs-optional-labpy).

## Documentation

- [docs/architecture.md](docs/architecture.md) – file responsibilities, entry points, inputs,
  outputs and side effects, and how the components interact.
- [docs/measurement-guide.md](docs/measurement-guide.md) – which machine runs which command,
  configuration and `RUN_ID` handling, telemetry export, result processing, pilot procedure,
  stopping and recovery.
- [docs/validation-status.md](docs/validation-status.md) – offline checks completed, live checks
  not yet performed, operator prerequisites, known limitations and open questions.

## Academic citation

```bibtex
@thesis{slihoczki2026sse,
  author      = {Rich\'ard Alex Slihoczki},
  title       = {Empirical Evaluation of Performance, Scalability, and Threat Protection in Connector-Based Zero Trust Architecture},
  type        = {BSc thesis},
  institution = {Budapest University of Technology and Economics (BME)},
  year        = {2026}
}
```

## License

MIT – see [LICENSE](LICENSE).

## Author

Richárd Alex Slihoczki – BSc student, Faculty of Electrical Engineering and Informatics (VIK),
Budapest University of Technology and Economics (BME).
