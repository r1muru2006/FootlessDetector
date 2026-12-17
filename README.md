# FootlessDetector — multilayered loader detector

Independent detector for the D08/D09 lab. It reads **only** files and
telemetry: PE binaries, JSON/JSONL event records, Sysmon-shaped events, or
pre-shaped evidence. It never imports loader code and never reads
`marker.jsonl` or a run's success messages.

The PoC it is measured against lives in
[`../FootlessLoader`](../FootlessLoader/README.md).

## 1. What it detects

| Layer | Detector | Signal |
|---|---|---|
| Static PE | `hash_loop` | tight loop with byte load + rotate/imul + compare; FNV/golden-ratio/CRC constants |
| Static PE | `dynamic_resolve` | x64 PEB read (`gs:[0x60]`, MSVC and GCC forms) + hash loop/constants + missing sensitive imports |
| Static PE | `import_anomaly` | no `Nt*/injection` API in the IAT while dynamic resolution indicators exist |
| Static PE | `sensitive_import_cluster` | classic injection IAT cluster (supporting only) |
| Static PE | `rwx_section`, `packed` | RWX section flags; high entropy + tiny IAT |
| Static code | `hash_loop`, `dynamic_resolve`, `import_anomaly` | stub/summary fixtures for unit tests |
| Runtime | `api_chain` | normalized API event chain |
| Runtime | `source_target` | cross-process operation relation |
| Runtime | `remote_thread` | cross-process thread creation |
| Memory | `rwx` | read+write+execute region |
| Memory | `rx_anomaly` | executable region linked to a prior foreign write |
| Access | `access` | strong process/memory rights |
| Graph | `process_graph` | source→target edge with open + memory + execution |
| Correlation | `injection_behavior` | ordered open → memory → executable chain on one PID pair |

## 2. Layout

```text
FootlessDetector/
├── main.py                    CLI (routing, JSON envelope, exit codes)
├── detection/
│   ├── pe.py                  dependency-free PE parser + static features
│   ├── engine.py              routing, run/pair grouping, evaluation status
│   ├── evidence.py            evidence-shape contract + weights
│   ├── scoring.py             tiers, weights, injection-behavior correlation
│   ├── graph.py               process relation graph features
│   └── timeutil.py            timestamp parsing + correlation window helpers
├── static/                    hash loop, dynamic resolution, import anomaly
├── runtime/                   api behavior, relation, memory, access, telemetry
├── evaluate.py                manifest evaluator (P/R/F1/FPR + latency)
├── tools/ablation.py          layer ablation report (--out/--markdown)
├── tools/compare_runs.py      per-run output diff between steps
├── tools/sync_samples.py      copy lab PE samples into datasets/pe
├── datasets/                  manifest, PE samples, telemetry, invalid/, regression/
├── reports/                   step1/step2 evaluation, ablation, per-run outputs
├── tests/                     stdlib unittest suite
├── docs/                      detection, evaluation, D08 runtime contract
└── GUIDE.md                   original assignment spec (kept)
```

## 3. Usage

```sh
# PE file
python main.py ../FootlessLoader/dist/footless_loader.exe

# Loader JSONL, Sysmon JSONL, or a JSON evidence/event batch
python main.py datasets/telemetry/P03_stub.jsonl

# Directory: each PE / each run_id group is scored on its own
python main.py datasets/telemetry/

# Step-2 options: coverage metadata, correlation window, allowlist/threshold, out
python main.py target --format auto|json|jsonl|pe|telemetry
python main.py target --window-seconds 10 --metadata metadata.json --out result.json
python main.py target --allowlist allowlist.txt --threshold 6
```

Exit codes: `0` clean run (any verdict), `2` bad target/usage, `1` internal
failure. Stdout is one JSON document:

```json
{
  "evaluation": {"version":"2","status":"evaluated|partial|not_evaluated",
                 "reasons":["..."],"records_read":5,"records_parsed":5,"parse_errors":0,
                 "event_count":5,"group_count":1,"sources":["loader"],
                 "window_seconds":10.0,
                 "coverage":{"status":"ok","required_event_classes":[8,10],
                             "observed_event_classes":[],"sensor_status":"unknown"}},
  "evidence": [...],
  "warnings": [...],
  "alert": {"alert_id":"alert-1","verdict":"alert","score":17, "...": "..."},
  "verdict": "alert|suspicious|clean|not_evaluated",
  "stats": {"evidence_count":11,"warning_count":0,"event_count":12,
            "group_count":1,"layers":[...],"status":"evaluated"},
  "results": [{"group_id":"P03_stub:4210->3312","run_id":"P03_stub","source":"loader",
               "source_pid":4210,"target_pid":3312,"verdict":"alert","score":17,
               "alert":{...},"evidence_ids":["..."],"evidence_count":11}],
  "features": [...],   // PE only
  "graph": {...}       // telemetry only
}
```

Malformed input becomes a `warnings` entry; the run continues (FR10). An input
that cannot be evaluated at all (empty file, fully unparseable JSONL, invalid
PE, unverified Sysmon coverage) returns `verdict: not_evaluated`, `alert: null`
and `evaluation.reasons` with the specific reason.

## 4. Pipeline

```mermaid
flowchart TD
    A[input] --> B{format}
    B -->|PE| C[pe.py parse]
    C --> D[static evidence]
    B -->|JSONL/JSON| E[telemetry normalize]
    E --> F[api/relation/access/memory]
    F --> G[graph]
    G --> H[injection behavior]
    D --> I[dedupe]
    H --> I
    I --> J[score + tiers]
    J --> K[alert / suspicious / clean]
```

Text fallback: `PE -> static` and `telemetry -> runtime -> graph -> correlation`,
then one weighted scoring pass.

## 5. Scoring

Current weights (all 1..3, so one evidence item alone cannot alert):

| Detector | Weight |
|---|---:|
| `hash_loop` | 2 |
| `dynamic_resolve` | 3 |
| `import_anomaly` | 2 |
| `packed` | 2 |
| `sensitive_import_cluster` | 2 |
| `rwx_section` | 3 |
| `api_chain` | 1 |
| `source_target` | 1 |
| `remote_thread` | 3 |
| `rwx` | 3 |
| `rx_anomaly` | 2 |
| `access` | 2 |
| `process_graph` | 2 |
| `injection_behavior` | 2 |
| `process_tampering` | 3 |

Tiers:

- `alert`: weighted score ≥ 6 **and** evidence spans ≥ 2 distinct areas.
- `suspicious`: 3..5, or a single indicator (even weight 3).
- `clean`: below 3.

This is why a bare RWX region (weight 3, one area) is never an alert, while
the loader's `hash_loop + dynamic_resolve + import_anomaly` spans `static`
and `static_pe` and does alert.

## 6. False-positive handling

Structural controls:

- single-indicator guard;
- require ≥ 2 layers;
- same-process operations are not source→target relations;
- bare RX (image-backed code) is normal; only RX + prior **foreign** write
  becomes `rx_anomaly`;
- weak access rights (`PROCESS_QUERY_INFORMATION`) do not emit `access`;
- image load alone is never an alert;
- graph needs open + memory + execution on one edge.

Operational controls:

- `--allowlist FILE` (basename per line, `#` comments) removes runtime
  evidence from trusted sources and static evidence for allowlisted files;
- `--threshold N` raises/lowers the alert bar;
- stress set `datasets/stress_manifest.csv` documents the residual risk
  (authorized debuggers look like injectors).

## 7. Dataset

`datasets/manifest.csv` is the **core benchmark** (25 rows):

- 7 benign telemetry scenarios (target-only, self-load, normal app, resolver
  noise, JIT RWX, weak query, disjoint pairs);
- 9 malicious telemetry scenarios (CRT, NtCreateThreadEx, stub, APC,
  section, quiet, image-start, Sysmon correlation, alternate-identifier NT);
- 5 malicious PE variants (baseline, seeded, module-api, quiet, seed-alt);
- 4 benign PE controls (ordinary app, checksum utility, target, marker DLL).

Extra fixtures outside the manifest: `datasets/telemetry/invalid/` (input
validation `D09-C01..C03`) and `datasets/regression/` (per-run_id scoring
regression `D09-C04`).

`datasets/stress_manifest.csv` is a separate 4-row stress set for limits
(debugger FP, installer TN, classic Win32 injector static FN, same injector
runtime TP).

> The telemetry JSONL in `datasets/telemetry/` is a **synthetic replay** of
> the loader event contract, generated by `datasets/generate_telemetry.py`.
> It is labelled as such. Replace it with real `loader.jsonl`/Sysmon captures
> from the VM runbook; the evaluator is unchanged.

## 8. Results

Core benchmark (25 rows, step-2 scoring flow, window 10 s, excluded 0):

| TP | FP | TN | FN | Precision | Recall | F1 | FPR |
|---:|---:|---:|---:|---:|---:|---:|---:|
| 14 | 0 | 11 | 0 | 1.000 | 1.000 | 1.000 | 0.000 |

Latency: p50 ≈ 0.24 ms, p95 ≈ 12.5 ms (PE parsing dominates; JSONL < 1 ms).
By source: loader 15 rows (8 TP / 7 TN), pe 9 rows (5 / 4), sysmon 1 row (1 / 0).
`datasets/telemetry/invalid/*` and `datasets/regression/*` are evaluated
separately (C01–C03 → `not_evaluated`, C04 → no alert).

Layer ablation (step 2):

| Configuration | Recall | F1 |
|---|---:|---:|
| full | 1.000 | 1.000 |
| static-only | 0.357 | 0.526 |
| runtime-only | 0.643 | 0.783 |
| no-graph | 1.000 | 1.000 |
| no-static-pe | 0.643 | 0.783 |

Stress set: P=0.50, R=0.50, F1=0.50, FPR=0.50 — intentional limits.

Full details: [`reports/step2-evaluation.md`](reports/step2-evaluation.md),
[`reports/step2-ablation.md`](reports/step2-ablation.md),
[`reports/step2-diff.md`](reports/step2-diff.md) (step 1 → step 2 output diff),
[`reports/step1-results.csv`](reports/step1-results.csv) (step-1 handover table),
[`docs/EVALUATION.md`](docs/EVALUATION.md). The older `reports/evaluation.*`
and `reports/stress_evaluation.*` files are the pre-step-2 draft kept as the
baseline.

## 9. Tests

```sh
# Populate local PE samples from the loader build first:
python tools/sync_samples.py
python -m unittest discover -v
```

142 tests cover static/runtime detectors, PE parsing, telemetry adapters,
graph features, engine routing/alerting/warnings, metric math, and the step-2
regressions (BOM, partial/corrupt inputs, coverage metadata, per-run/pair
isolation, cross-file correlation, collector-format records, strict
record-id dedupe, correlation window, F1/exclusion rules, CLI exit codes,
atomic sample sync with backup preservation on failed rollback).

## 10. Reproduce

```sh
python datasets/generate_telemetry.py
python evaluate.py --out reports/step2-evaluation.json \
  --markdown reports/step2-evaluation.md
python tools/ablation.py --out reports/step2-ablation.json \
  --markdown reports/step2-ablation.md
python evaluate.py --manifest datasets/stress_manifest.csv \
  --out reports/stress_evaluation.json --markdown reports/stress_evaluation.md
python tools/compare_runs.py --before reports/step1-runs \
  --after reports/step2-runs --out reports/step2-diff.md
python -m unittest discover
```

## 11. Limits and threat model

- Static heuristics are indicators. Obfuscation, different hash algorithms,
  or a non-PEB resolver can evade them; runtime layers are required.
- Behavioural detection cannot distinguish an authorized debugger from an
  injector without signature/allowlist context (see X01).
- A classic injector with a visible IAT intentionally has no static alert
  (X03); its runtime chain does alert (X04).
- Sysmon does not record every `VirtualAllocEx`/`WriteProcessMemory`; missing
  event classes must be reported as coverage gaps, not `no_alert`.
- PID reuse and clock skew mean real deployments need process GUIDs and
  correlation windows; the dataset uses explicit IDs for reproducibility.
- The detector is offline, stdlib-only, no network, no model download.

## 12. Rubric map

| Rubric | Where |
|---|---|
| C. Detector + features | `detection/`, `static/`, `runtime/`, this README, `docs/DETECTION.md` |
| C. Multi-layer + FP | `detection/scoring.py`, `detection/graph.py`, `--allowlist`, stress set |
| D. Metrics + reproduction | `evaluate.py`, `reports/`, `docs/EVALUATION.md` |
| D. Safety/lab | `../SAFETY.md`, `../FootlessLoader/docs/RUNBOOK.md` |
