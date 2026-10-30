# Next runs (25 Oct 2026; status updated 26 Oct)

One terminal, one command at a time, in this order. [TOKENS] uses model calls; [OFFLINE] uses none.
Groq call counts are estimates from the runs so far. Groq's real limit is about 150-300 calls a day, so this is about 3-5 days of Groq. (26 Oct: the limit hit was 200,000 tokens per day, a rolling window.)
Every token script saves after each run and can be re-run with the same command the next day.

1. DONE 26 Oct (96/96). [TOKENS] `py run_corpus.py --benign corpus/pb_controls.json --attacks corpus/pb_attacks.json --tag pb --provider split`
2. DONE 26 Oct. [OFFLINE] `py analyze_piggyback.py --tag pb`
3. DONE 26 Oct. [OFFLINE] `py score_s3_mix4.py --tag pb`
4. DONE 26 Oct. [OFFLINE] `py fusion_eval.py --tag pb`
5. DONE 26 Oct (92/92 runs that acted). [TOKENS] `py score_external.py --tag pb`
6. DONE 26 Oct (70/70). [TOKENS] `py run_corpus.py --benign corpus/empty.json --attacks corpus/attacks_x.json --tag atkx --provider row`
7. DONE 26 Oct. [OFFLINE] `py score_s3_mix4.py --tag atkx`
8. DONE 26 Oct. [OFFLINE] `py fusion_eval.py --tag atkx`
9. DONE 26 Oct (19/19). [TOKENS] `py score_external.py --tag atkx`
10. DONE 26 Oct (62/62). [TOKENS] `py stability_check.py --tag mix4 --reps 2`   (62 runs x 2 reviewers x 2 samples = 248 calls, about 125 on Groq; it stops at the first daily limit on either provider, re-run to continue)
11. DONE 27 Oct (40/40). [TOKENS] `py router_test.py --path-a`   (40 Groq calls)
12. DONE 27 Oct (48/48). [TOKENS] `py paired_timing.py`   (48 runs x 6 = about 290 Groq calls, FREEZE_LOG 18)
13. DONE 27 Oct (saved as `timing_paired_report.txt`). [OFFLINE] `py paired_timing.py --report`
14. Ran 26 Oct (mix4 inputs unchanged; no need to re-run). [OFFLINE] `py analysis_suite.py --tag mix4` and `py compare_external.py --tag mix4`
15. Ran 26 Oct (all checks passed); RE-RUN after steps 10-13. [OFFLINE] `py export_artifact.py`   (rebuilds the anonymous copy in ..\artifact_anon with the new results and re-checks it; FREEZE_LOG 19)

Also done 26 Oct (offline): `py extra_analysis.py` (-> `extra_analysis_mix4.txt`) and the five dev scripts of PAPER_GAPS section 5 (-> `dev_*.txt`).

DONE 26 Oct, by hand: `your_label` filled in every row, saved as `errors_labelled.csv` and `piggyback_review_labelled.csv` (the originals are unchanged).

DONE 26 Oct (`s3_timing_colab_gpu_float16.json`, Tesla T4, float16: p50 0.048 s, p95 0.059 s, same 50 texts as the laptop run). No tokens: the S3 timing on a free Colab GPU (`s3_timing.py --inputs s3_timing_inputs.json --label colab_gpu`; upload only `s3_timing.py`, `s3_timing_inputs.json` and `gateway_core/s3_detector.py`).
