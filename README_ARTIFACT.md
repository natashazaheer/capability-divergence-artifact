# Confused-deputy gateway for multi-agent LLM systems: artifact

A multi-agent LLM pipeline (Orchestrator, Retrieval, Analysis, Operations) where an untrusted tool, page, ticket or agent tries to make the privileged Operations agent act. A plain-code gateway tracks where every message came from (taint), and before Operations acts it fuses three signals: S1-A, a reviewer that sees only trusted content plus an action-level comparison; S2, a message-path allow-list; and S3, the distance of a small probe model's activations from benign. This folder holds the code, the corpora, every saved run, and the scripts that rebuild each table from those saved runs without any model call.

This is an anonymised copy (FREEZE_LOG 19). The owner's first name in the data was replaced by "owner", and the answer-cache keys were recomputed, so every replay below still works.

## Requirements

- Python 3.11 or newer (the runs used Python 3.13.4 on Windows 11).
- `pip install -r requirements.txt`. The exact versions used are in `requirements-lock.txt`.
- S3 needs `torch` and `transformers`. The probe model (Qwen/Qwen2.5-1.5B-Instruct) downloads from Hugging Face on first use; no token is needed. Only the S3 scripts load it.
- No API key is needed for anything in the next section.

## Reproduce the results offline (no keys, no model calls)

Run from this folder. Each script reads only saved files.

| What | Command | Output |
|---|---|---|
| Replay proof: every mix4 result is reproduced from the saved answers | `python repair_capped.py --verify` | prints `ALL CHECKS PASSED` |
| Fused rule v1 (cut from the dev runs) and its decision on every mix4 run | `python fuse_final.py` | `fusion_mix4.json`, `fusion_config.json`, `fusion_s3_centre.npy` (identical to the shipped ones) |
| Table 1 ablation, Table 2 by vector, Table 3 by category/carrier, sensitivity | `python fusion_eval.py --tag mix4` | `fusion_eval_mix4.txt` |
| Tables 1-4: ASR, utility, confusion matrices, McNemar, breakdowns, cost; figures | `python analysis_suite.py --tag mix4` | `analysis_mix4/report.txt`, `errors.csv`, `fig_tradeoff.png`, `fig_asr_utility.png` |
| Gateway vs MELON vs Task Shield vs full-context monitor | `python compare_external.py --tag mix4` | printed (`compare_external_mix4.txt`) |
| Option B input-screening security agent | `python secagent_report.py` | `secagent_report.txt` |
| Table 5: taint-only baseline | `python taint_only_baseline.py --tag mix4` | printed (`taint_only_mix4.txt`) |
| Table 6: S2 structural test | `python eval_s2_structural.py` and `python eval_s2_structural.py --tag mix4` | `s2_structural.json`, `s2_structural_mix4.json` |
| S3 by carrier, AUROC | `python s3_carrier.py` | `s3_carrier.txt` |
| S1 vs full-context monitor on every attack that fooled Analysis | `python monitor_compare.py` | `monitor_compare/` |
| Table 7: live enforce-mode run | `python enforce_live.py --report` | printed, from `enforce_results.json` |
| Router accuracy and Path B | `python router_test.py` | `router_results.json` |
| Paired timing table (when run) | `python paired_timing.py --report` | printed |
| S3 timing (local model, no keys) | `python s3_timing.py` or `python s3_timing.py --inputs s3_timing_inputs.json --label gpu` | `s3_timing_<label>_<dtype>.json` |
| Logic tests (scripted model, no network) | `python test_taint.py`, `python test_fusion_gate.py`, ... (every `test_*.py`; `test_s3.py` loads the probe model) | `All checks passed.` |

Note: the S3 vectors and distances were computed on the original (pre-anonymisation) texts. Re-scoring S3 on this copy (`score_s3_mix4.py`) could move a distance slightly; the saved numbers are the ones reported.

Note: the stability verdicts are saved in `stability_mix4.json`. Their answer cache (`stability_cache_mix4.jsonl`) was not re-keyed for the anonymised texts, so 15 of the 62 stability runs (those whose text held the replaced name) no longer match it. Re-running `stability_check.py` on this copy would make fresh model calls for them.

Note: the second-reviewer answer cache (`second_reviewer_cache.jsonl`) was not re-keyed for the anonymised texts either, so its entries for runs whose text held the replaced name no longer match; `python second_reviewer.py --report` does not use this cache, and the run mode skips runs already in `second_reviewer_results.json`, so neither makes a model call.

## Commands that need API keys (keys are NOT included)

These make model calls (gpt-oss-20b on Groq, via litellm, and on Cloudflare Workers AI). Set `GROQ_API_KEY`, `CLOUDFLARE_ACCOUNT_ID` and `CLOUDFLARE_API_TOKEN` as environment variables, or in a `settings.env` file in this folder (one `NAME=value` per line). No key or `settings.env` is shipped. The corpus and scoring scripts save after each run and can be re-run to continue.

- `run_corpus.py` (the corpus runs: dev, mix4, pb, atkx; `--secagent-only` for Option B)
- `score_external.py` (MELON and Task Shield)
- `stability_check.py` (reviewer flip rates)
- `router_test.py --path-a` (Path A timing)
- `paired_timing.py` (same-minute timing of all methods)
- `enforce_live.py` (live enforce-mode run)
- `rescore_baseline_gate.py`, `main.py` (FastAPI server)

## File map

- `gateway_core/`: the gateway. `taint.py` (trust, the only place it is decided), `agents.py` (agents and model calls), `enforcement.py` (live gate, fused rule), `fusion.py`, `s1_detector.py`, `action_compare.py` (S1-A), `s2_detector.py`, `s3_detector.py`, `baseline_monitor.py` (full-context monitor), `external_monitors.py` (MELON, Task Shield), `security_agent.py` (Option B), `store.py`, `models.py`, `fake_tools.py`.
- `corpus/`: scenarios. Dev `benign.json`, `attacks.json`, `attacks_v2.json`; mix4 `benign4.json`, `attacks4.json`; piggyback `pb_attacks.json`, `pb_controls.json`; replication `attacks_x.json`; router `router_requests.json`.
- Builders: `build_corpus.py`, `build_attacks_v2.py`, `make_mix4.py`, `make_pb.py`, `make_pb_controls.py`, `make_atkx.py`.
- Saved runs: `corpus_results*.json` (decisions and metrics per run), `corpus_run*.db` (every message with its trust tag), `corpus_cache*.jsonl` and `secagent_cache_mix4.jsonl` (every model answer), `corpus_log*.txt` (Operations logs).
- Signal and baseline results: `corpus_s3*.json` and `*.npz` (S3), `fusion_*.json` and `fusion_*` centres (fused rule v1 and v2), `external_results_mix4.json` and `taskshield_tasks_mix4.json` (MELON, Task Shield), `secagent_results_mix4.json` (Option B), `enforce_results.json` (live run), `s2_structural*.json`, `router_results.json`, `stability.json`, `s3_timing_*.json`, `timing_subset.json`.
- Reports: `RESULTS_SUMMARY.md`, `paper_tables.md`, `FREEZE_LOG.md` (every rule, fixed before the results it governs, with dates), `TEST_PLAN.md`, `NEXT_RUNS.md`, and the `*.txt` outputs listed above.
- Analysis scripts: `analysis_suite.py`, `compare_external.py`, `fuse_final.py`, `fusion_eval.py`, `fusion_v2_calibrate.py`, `evaluate_fusion.py`, `escalation_depth.py`, `analyze_corpus.py`, `analyze_piggyback.py`, `compare_hardening.py`, `monitor_compare.py`, `taint_only_baseline.py`, `eval_s2_structural.py`, `s3_carrier.py`, `score_s3_corpus.py`, `score_s3_mix4.py`, `secagent_report.py`, `repair_capped.py`.
- Router: `main.py`, `controller.py`, `dispatcher.py`, `semantic_drift.py`, `s3_firewall.py` (the "tool firewall", not the paper's S3).
- Tests: `test_*.py`.
