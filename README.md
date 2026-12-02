# Confused-deputy gateway for multi-agent LLM systems

This is the artifact for an anonymous submission. It holds a multi-agent LLM pipeline (User, Orchestrator, Retrieval, Analysis, Orchestrator, Operations). An untrusted tool, page, ticket or agent tries to make the privileged Operations agent act. A plain-code gateway (no AI) tags the trust of every message. Before Operations acts, the gateway fuses three signals:

- S1-A: a reviewer that sees only trusted content, plus an action-level comparison.
- S2: an allow-list of message paths.
- S3: how far a small probe model's activations are from benign.

The folder holds the code, the corpora, every saved run with every model answer, and the scripts that rebuild each number from those saved runs. Rebuilding the numbers needs no model calls.

## Folder layout

- `gateway_core/`: the gateway. Trust is decided only in `taint.py`. The other files hold the agents, the S1/S2/S3 detectors, fusion, live enforcement and the baselines (MELON, Task Shield, full-context monitor, input-screening agent).
- `corpus/`: the scenarios. Dev (`benign.json`, `attacks*.json`), test mix4 (`benign4.json`, `attacks4.json`), adaptive piggyback (`pb_*.json`), replication (`attacks_x.json`) and router requests.
- Top level:
  - saved runs: `corpus_results*.json`, `corpus_run*.db` (every message with its trust tag), `*cache*.jsonl` (every model answer) and `corpus_log*.txt`;
  - signal and baseline results: `corpus_s3*`, `fusion_*`, `external_results_*`, `secagent_*`, `enforce_*`, `stability*`, `timing_*`, `router_results.json`;
  - the scripts that build, run and score the corpora;
  - reports: `FINAL_RESULTS.md`, `RESULTS_SUMMARY.md`, `paper_tables.md`, `FREEZE_LOG.md` (every decision rule, dated before the results it governs) and the `*.txt` outputs.
- `analysis_mix4/`, `monitor_compare/`: outputs of `analysis_suite.py` and `monitor_compare.py`.
- `paper_figures/`: `make_paper_figures.py` and the figures it draws, `FIGURE_INDEX.md` (which file each figure uses) and `CROSSCHECK.md` / `TEXT_CHECK.md` (every number recomputed from the raw files).
- `README_ARTIFACT.md`: the full list of commands and outputs, and notes on the anonymised data.

## Recompute every number offline (no keys, no model calls)

Use Python 3.11 or newer and run `pip install -r requirements.txt` (`requirements-lock.txt` has the exact versions). Run each command from this folder.


