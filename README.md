# CS5390 Project: Protocol-Aware IDS for Modbus/TCP and OPC UA

Protocol-aware intrusion detection for Modbus/TCP and OPC UA, built two ways:
**non-blind** (full knowledge of each protocol's wire format) and **blind**
(Sheng et al. 2026 PRE field inference, zero specification). Evaluated against
real packet captures with cryptographically verified ground-truth labeling,
under a multi-master, randomized-attacker lab setup.

## Repo layout

| Path | What's in it |
|---|---|
| `modbus_ids/` | Modbus/TCP non-blind detectors (`profile.py`, `detector_struct.py`, `detector_stats.py`, `detector_behavioral.py`) and the blind T1/T2 pipeline (`infer_boundaries.py`, `infer_merge.py`, `infer_roles.py`, `chain_t1_t2.py`) |
| `opcua_ids/` | OPC UA non-blind detectors and blind T1/T2 pipeline, plus `opcua_decode.py` (real frame decoder used by both the non-blind structure detector and the ground-truth labeling) |
| `integrated_ids/` | The combined evaluation harness — `evaluate.py` runs non-blind, blind, and hybrid detectors side by side against the same captures and produces `evaluation.json`; `lab.py` / `run_lab.py` drive the multi-master, randomized-attacker lab |
| `modbus_lab_setup/`, `opcua_lab_setup/` | Simulated PLC / OPC UA gateway lab environments used to generate the pcaps |
| `pcaps/modbus/`, `pcaps/opcua/` | Captured normal and attack traffic, single-master |
| `integration_results/full_test_v3/` | Blind-side multi-master evaluation (structure, rate, blind combined, hybrid combined) — source of the report's blind-side numbers |
| `integration_results/full_test_v3_nonblind/` | Same capture set, re-evaluated with the non-blind structure detector added (`non_blind_combined`) — source of the report's non-blind numbers |
| `paola_t1/` | Standalone T1 clustering implementation and tests |
| `final_results_nonblind_included.json` | The consolidated final aggregate numbers (below), both protocols, all detection modes, including `non_blind_structure` — a copy of `integration_results/full_test_v3_nonblind/evaluation.json`'s `protocols` block |

## Running an evaluation

```bash
python3 -m integrated_ids.evaluate integration_results/full_test_v3_nonblind/manifest.json
```

Prints the aggregate recall / false-positive rate per protocol and detection
mode, and rewrites that run's `evaluation.json`, `*_inferred_profile.json`,
and `*_predictions.json` in place.

## Final results (three-master, randomized-attacker test set)

| Protocol | Detection mode | Recall | FPR |
|---|---|---|---|
| Modbus | Non-blind, combined | 84.7% | 6.0% |
| OPC UA | Non-blind, combined | 93.8% | 15.8% |
| Modbus | Non-blind structure only | 2.9% | 0.0% |
| OPC UA | Non-blind structure only | 0.5% | 0.0% |
| Modbus | Non-blind behavioral only | 5.7% | 0.0% |
| OPC UA | Non-blind behavioral only | 1.5% | 0.0% |
| Modbus | Rate/statistics only (protocol-agnostic) | 78.9% | 5.9% |
| OPC UA | Rate/statistics only (protocol-agnostic) | 92.5% | 15.8% |
| Modbus | Hybrid, combined | 84.7% | 6.4% |
| OPC UA | Hybrid, combined | 100% | 19.7% |
| Modbus | Blind structure only | 5.3% | 0.5% |
| OPC UA | Blind structure only | 99.0% | 3.9% |
| Modbus | Blind combined (structure + rate) | 84.2% | 6.4% |
| OPC UA | Blind combined (structure + rate) | 99.2% | 19.7% |

All numbers above reproduce directly from `integrated_ids/evaluate.py` against
`integration_results/full_test_v3/manifest.json` and
`integration_results/full_test_v3_nonblind/manifest.json`, `non_blind_structure`
included — `evaluate()` tracks it as its own metric (alongside
`non_blind_combined`) in both the `all_flags` and per-run `flags` dicts, so
rerunning `evaluate.py` against either manifest regenerates every row in this
table in one pass. The full per-protocol breakdown (including per-attack
tp/fn/fp counts) is in `final_results_nonblind_included.json`.

## Team

Andres Romero, Randal Guzman, Paola Renteria, Jesus Sanchez