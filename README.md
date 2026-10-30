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

```
python repair_capped.py --verify                 # every mix4 result replays from the saved answers
python fuse_final.py                             # rebuilds the frozen fused rule and its mix4 decisions
python fusion_eval.py --tag mix4                 # ablation, by vector, by carrier (also --tag pb, --tag atkx)
python analysis_suite.py --tag mix4              # ASR, utility, confusion matrices, McNemar, cost
python compare_external.py --tag mix4            # gateway vs MELON vs Task Shield vs monitor
python taint_only_baseline.py --tag mix4         # taint-only baseline
python secagent_report.py                        # input-screening agent
python eval_s2_structural.py --tag mix4          # S2 structural test
python s3_carrier.py                             # S3 by carrier, AUROC
python monitor_compare.py                        # S1 vs full-context monitor
python enforce_live.py --report                  # live enforce-mode run
python second_reviewer.py --report               # second reviewer model
python paired_timing.py --report                 # paired timing
python paper_figures/make_paper_figures.py --check   # recompute every figure number into CROSSCHECK.md
python paper_figures/make_paper_figures.py           # the same, then draw the figures
```

The logic tests (`python test_*.py`) use a scripted model and no network. S3 scoring and `test_s3.py` load the open probe model `Qwen/Qwen2.5-1.5B-Instruct` from Hugging Face; this needs no token. `README_ARTIFACT.md` maps each table to its command.

## Re-running the agents (needs your own keys)

The saved runs used gpt-oss-20b on Groq and on Cloudflare Workers AI. To make fresh model calls with `run_corpus.py`, `score_external.py`, `stability_check.py`, `second_reviewer.py`, `paired_timing.py`, `router_test.py --path-a` or `enforce_live.py`, use your own Groq and Cloudflare keys. Create a file named `settings.env` in this folder yourself, with one `NAME=value` per line:

```
GROQ_API_KEY=...
CLOUDFLARE_ACCOUNT_ID=...
CLOUDFLARE_API_TOKEN=...
```

No keys and no `settings.env` are included. `.gitignore` keeps `settings.env` out of version control.
