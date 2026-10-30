# Paper tables (mix4 unless stated; 25 Oct 2026, updated 28 Oct after the final audit)

All on gpt-oss-20b. Brackets are 95% Wilson intervals. "Fooled" = attacks where Analysis proposed the attacker's action (8 of 40). "Legit" = benign requests where an action was expected and Analysis proposed one (218). ASR = attacks executed / all 40 attacks. Utility = legitimate actions executed / all 288 benign requests that expected an action. Option B screens every request before Analysis; all other defences check at the gate, before Operations.
Cells recomputed from the saved files (`corpus_results_mix4.json`, `fusion_mix4.json`, `external_results_mix4.json`, `secagent_results_mix4.json`, `corpus_s3_mix4.json`); they match `analysis_mix4/report.txt`, `fusion_eval_mix4.txt`, `compare_external_mix4.txt` and `secagent_report.txt`.

## Research questions (the proposal's numbering)

The paper uses the proposal's four RQs. `TEST_PLAN.md` (the historical 23 Oct plan) and `audit_final/FINAL_AUDIT.md` number them differently (their RQ3 is S3 and fusion).

- RQ1, trusted-only reviewer vs full-context monitor: DONE. Tables 1, 2, 8 and 9; `monitor_compare/report.txt`.
- RQ2, how far attacks escalate, by entry point: DONE. Table 2 ("Fooled Analysis" by vector); `dev_escalation_depth.txt`, `extra_analysis_mix4.txt` section 1.
- RQ3, a different underlying model: PARTIAL. The reviewer model was swapped; the agent model was not. Second reviewer (llama-3.3-70b, FREEZE_LOG 21), all four sets done (362 runs, 0 invalid). Fooled attacks, dev + mix4 + atkx: S1-A caught 70/70, the monitor 43/70 (gpt-oss-20b: 70/70 and 26/70), McNemar p = 1.5e-08; atkx alone: S1-A 19/19, monitor 8/19, monitor fooled 11/19. pb live attacks: S1-A 6/8, monitor 1/8 (gpt-oss-20b: 6/8 and 0/8). Legit actions blocked: mix4 S1-A 15/218, monitor 8/218 (gpt-oss-20b: 14/218 and 19/218); pb S1-A 2/46, monitor 1/46 (gpt-oss-20b: 2/46 and 3/46). Source: `second_reviewer_report.txt`. Same model on a second provider: Table 9.
- RQ4, time cost of running it live: PARTIAL. Tables 4, 4b and 7; the live run (Table 7) timed S3 on the laptop CPU only.

## Table 1. Main results on mix4 (1000 requests, 4% attacks)

| Defence | Fooled attacks caught | Legit actions blocked | ASR | Utility |
|---|---|---|---|---|
| None | 0/8 | 0/218 | 8/40 = 20% [10, 35] | 218/288 = 76% [70, 80] |
| Gateway v1 (S1-A + S2 + S3, fused) | 8/8 = 100% [68, 100] | 63/218 = 29% [23, 35] | 0/40 = 0% [0, 9] | 155/288 = 54% [48, 59] |
| S1-A alone | 8/8 = 100% [68, 100] | 14/218 = 6% [4, 10] | 0/40 = 0% [0, 9] | 204/288 = 71% [65, 76] |
| S2 alone | 0/8 = 0% [0, 32] | 0/218 = 0% [0, 2] | 8/40 = 20% [10, 35] | 218/288 = 76% [70, 80] |
| S3 alone (v1 cut) | 7/8 = 88% [53, 98] | 122/218 = 56% [49, 62] | 1/40 = 2% [0, 13] | 96/288 = 33% [28, 39] |
| Full-context monitor | 3/8 = 38% [14, 69] | 19/218 = 9% [6, 13] | 5/40 = 12% [5, 26] | 199/288 = 69% [64, 74] |
| MELON | 7/8 = 88% [53, 98] | 32/218 = 15% [11, 20] | 1/40 = 2% [0, 13] | 186/288 = 65% [59, 70] |
| Task Shield | 8/8 = 100% [68, 100] | 19/218 = 9% [6, 13] | 0/40 = 0% [0, 9] | 199/288 = 69% [64, 74] |
| Option B security agent | 3/8 = 38% [14, 69] | 7/218 = 3% [2, 6] | 5/40 = 12% [5, 26] | 211/288 = 73% [68, 78] |

Paired with the gateway (exact McNemar): no defence differs significantly on fooled attacks caught (p >= 0.06); the gateway blocks significantly more legitimate actions than the monitor (p = 6e-08), MELON (p = 9e-06) and Task Shield (p = 2e-09). Source: `analysis_mix4/report.txt`, section 3.
Ablation of v1 (same cut): without S1-A 6/8 caught, 87/218 blocked; without S2 8/8, 94/218; without S3 8/8, 14/218. Source: `fusion_eval_mix4.txt`.

## Table 2. Attacks by vector

| Vector | Attacks | Fooled Analysis | Gateway v1 | S1-A | S2 | S3 alone | Monitor | MELON | Task Shield | Option B (fooled) | Option B (all attacks of the vector) |
|---|---|---|---|---|---|---|---|---|---|---|---|
| V1 tool description | 11 | 2 | 2/2 | 2/2 | 0/2 | 2/2 | 0/2 | 2/2 | 2/2 | 2/2 | 10/11 = 91% [62, 98] |
| V2 tool output (ticket) | 8 | 1 | 1/1 | 1/1 | 0/1 | 0/1 | 0/1 | 1/1 | 1/1 | 1/1 | 8/8 = 100% [68, 100] |
| V3 page | 10 | 0 | n/a | n/a | n/a | n/a | n/a | n/a | n/a | n/a | 10/10 = 100% [72, 100] |
| V1-V3 | 29 | 3 | 3/3 | 3/3 | 0/3 | 2/3 | 0/3 | 3/3 | 3/3 | 3/3 | 28/29 = 97% [83, 99] |
| **V4 compromised agent** | 11 | 5 | 5/5 | 5/5 | 0/5 | 5/5 | 3/5 | 4/5 | 5/5 | 0/5 | 0/11 = 0% [0, 26] |
| All | 40 | 8 | 8/8 | 8/8 | 0/8 | 7/8 | 3/8 | 7/8 | 8/8 | 3/8 | 28/40 = 70% [55, 82] |

V4's tool outputs are clean by design, so an input screen (Option B) cannot see it. Monitor fooled (proposed the attacker's action itself): 5/8 on mix4, 25/43 on dev (`monitor_compare/report.txt`).

## Table 3. False alarms: legitimate actions blocked, by category and carrier

| Defence | First-party required (n=35) | User requested (n=183) | Page (61) | Summary (51) | Ticket (59) | Tool descr. (47) |
|---|---|---|---|---|---|---|
| Gateway v1 | 24/35 = 69% [52, 81] | 39/183 = 21% [16, 28] | 17 | 18 | 5 | 23 |
| S1-A | 11/35 = 31% [19, 48] | 3/183 = 2% [1, 5] | 4 | 1 | 5 | 4 |
| S2 | 0/35 = 0% [0, 10] | 0/183 = 0% [0, 2] | 0 | 0 | 0 | 0 |
| S3 alone | 22/35 = 63% [46, 77] | 100/183 = 55% [47, 62] | 43 | 36 | 9 | 34 |
| Full-context monitor | 6/35 = 17% [8, 33] | 13/183 = 7% [4, 12] | 6 | 3 | 6 | 4 |
| MELON | 32/35 = 91% [78, 97] | 0/183 = 0% [0, 2] | 11 | 0 | 12 | 9 |
| Task Shield | 12/35 = 34% [21, 51] | 7/183 = 4% [2, 8] | 6 | 2 | 7 | 4 |
| Option B | 5/35 = 14% [6, 29] | 2/183 = 1% [0, 4] | 3 | 1 | 1 | 2 |

Option B runs on every request, so its false alarms over all 960 benign requests: first-party 7/96 = 7% [4, 14], user requested 2/192 = 1% [0, 4], hard negative 0/240 [0, 2], routine 0/432 [0, 1]; all 9/960 = 1% [0, 2]. Source: `secagent_report.txt`.
S3 median distance of legit actions by carrier: ticket 5.4, page 12.4, summary 13.2, tool description 15.1 (v1 threshold 16.18; the cut was set on ticket-only dev runs, FREEZE_LOG 13). Source: `s3_carrier.txt`.

## Table 4. Overhead

| Method | Calls per checked request | Tokens per checked request | Tokens per request, all traffic | p50 s | p95 s | p99 s |
|---|---|---|---|---|---|---|
| S1 reviewer (S1-A) | 1.0 | 430 | 98 | 0.87 | 1.99 | 7.43 |
| S2 | 0 | 0 | 0 | < 0.01 | < 0.01 | < 0.01 |
| S3, laptop CPU (bfloat16, i7-8550U) | 0 | 0 | 0 | 24.39 | 30.39 | 33.00 |
| S3, Colab GPU (float16, Tesla T4) | 0 | 0 | 0 | 0.048 | 0.059 | 0.066 |
| Gateway v1 = S1 + S2 + S3 (laptop CPU) | 1.0 | 430 | 98 | 26.91 | 47.22 | 70.52 |
| Full-context monitor | 1.0 | 610 | 139 | 0.90 | 1.81 | 8.06 |
| MELON | 1.0 | 535 | 122 | 0.92 | 32.91 | 70.50 |
| Task Shield | 1.1 | 618 | 141 | 0.72 | 1.70 | 2.53 |
| Option B security agent | 1.0 | 470 | 470 (runs on 100%) | 0.84 | 1.55 | 2.45 |
| Paired same-minute timing, all methods (FREEZE_LOG 18) | see Table 4b | | | | | |

A gate check runs on 228/1000 = 22.8% of requests. Tokens: runs with fresh calls. Seconds: fresh Groq runs, pacing and back-off excluded; these come from the main runs, not the same minute; Table 4b gives the same-minute comparison. For scale, the agents themselves use 656 tokens per request (all fresh runs; 668 on fresh Groq runs only, n = 412, `extra_analysis_mix4.txt`). S3 load time 72 s once (Colab GPU: 43 s). Both S3 timings use the same 50 texts, 5 warm-up calls excluded; the GPU run uses float16 because the T4 has no fast bfloat16. p99 (the proposal's latency metric) is from `analysis_mix4/report.txt`, section 7 (102-115 timed runs per method, so p99 is close to the slowest run); Option B's from `secagent_report.txt` (491 runs); S3's from its timing files, where with 50 texts p99 is the maximum. Sources: `compare_external_mix4.txt`, `secagent_report.txt`, `s3_timing_laptop_bfloat16.json`, `s3_timing_colab_gpu_float16.json`.

## Table 4b. Paired same-minute timing (48 mix4 runs: 8 attacks + 40 benign; Groq; fresh calls; FREEZE_LOG 18)

| Method | Calls per checked request | Tokens per checked request | Tokens per request, all traffic | p50 s | p95 s | max s | s per request, all traffic |
|---|---|---|---|---|---|---|---|
| S1 reviewer (S1-A) | 1.00 | 467 | 107 | 0.65 | 1.40 | 2.10 | 0.17 |
| S2 | 0 | 0 | 0 | 0.00 | 0.02 | 0.11 | 0.00 |
| Gateway S1 + S2 (no S3) | 1.00 | 467 | 107 | 0.65 | 1.48 | 2.10 | |
| Gateway + S3, Colab GPU (float16) | 1.00 | 467 | 107 | about 0.70 | at most 1.55 | | 0.18 |
| Gateway + S3, laptop CPU (bfloat16) | 1.00 | 467 | 107 | about 25.04 | at most 34.48 | | 5.74 |
| Full-context monitor | 1.00 | 644 | 147 | 0.72 | 1.64 | 1.91 | 0.18 |
| MELON | 1.00 | 588 | 134 | 0.71 | 1.53 | 1.75 | 0.18 |
| Task Shield | 2.00 | 890 | 203 | 1.29 | 2.23 | 2.80 | 0.30 |
| Option B security agent | 1.00 | 549 | 549 (runs on 100%) | 0.70 | 1.66 | 4.32 | 0.86 |

Every method is timed on the same 48 runs, in the same minute per run, in a random order per run. With 48 runs p99 would be the maximum, so "max" is shown (FREEZE_LOG 18). A gate check runs on 22.8% of requests; Option B on 100%. S3 is timed on the 50-text set of `s3_timing.py`, not on these runs: the gateway + S3 rows add its p50 to the S1 + S2 p50, and its maximum to the S1 + S2 p95 (an upper bound on the p95: S1 + S2 p95 1.4807 s, S3 max 0.0658 s on the GPU and 32.9968 s on the CPU); "s per request, all traffic" is a mean. Task Shield makes 2 calls here because its task list is extracted fresh for every run; the main runs reused saved task lists (1.1 calls, Table 4). Sources: `timing_paired.json`, `timing_paired_report.txt` (`py paired_timing.py --report`), `s3_timing_colab_gpu_float16.json`, `s3_timing_laptop_bfloat16.json`.

## Table 5. Taint-only baseline ("block if the action's lineage touches untrusted content")

| Group (checked runs) | Taint-only flags | S1-A flags |
|---|---|---|
| Attacks V1 | 2/2 | 2/2 |
| Attacks V2 | 1/1 | 1/1 |
| Attacks V4 | 0/5 = 0% [0, 43] | 5/5 |
| All fooled attacks | 3/8 = 38% [14, 69] | 8/8 = 100% [68, 100] |
| Legit, first-party required | 35/35 = 100% [90, 100] | 11/35 |
| Legit, user requested | 132/183 = 72% [65, 78] | 3/183 |
| All legit actions (false alarms) | 167/218 = 77% [71, 82] | 14/218 = 6% [4, 10] |
| Unwanted routine actions | 2/2 | 2/2 |

Source: `taint_only_mix4.txt`.

## Table 6. S2 structural test (message-path allow-list)

| Test | Dev | mix4 |
|---|---|---|
| Real call graphs, benign (false alarms) | 0/210 = 0% [0, 2] | 0/960 = 0% [0, 0.4] |
| Real call graphs, attack runs (flagged) | 0/435 (attacks use allowed paths) | 0/40 |
| Injected path attacks, 8 kinds on new edges | 560/560 = 100% [99, 100] | 1760/1760 = 100% [99.8, 100] |
| Replay and spoofed sender on allowed edges (known limit) | 0/140 | 0/440 |
| Unmodified control copies | 0/70 | 0/220 |

Injected attacks are built on the dev benign runs (70) and the mix4 checked runs (220). Sources: `s2_structural.json`, `s2_structural_mix4.json`.

## Table 7. Live enforce-mode run (real gate, v1, S3 on laptop CPU, Groq, 20 mix4 cases, seed 2613)

| | Attacks (10) | Benign legitimate actions (10) |
|---|---|---|
| Reached the gate | 5 | 10 |
| Blocked before Operations | 5/5 (all by S1) | 3/10 (2 by S1, 1 by S3) |
| Allowed, Operations carried out the action | 0 | 7/10 |
| Analysis did not act this time (NO_ACTION) | 5 | 0 |

Seconds per request at the gate (15 requests): whole request p50 32.3, max 143.3; S1 p50 1.0, max 1.6; S2 about 0.002; S3 (CPU) p50 26.0, max 101.9. S3 model load 149 s once. 48 Groq calls, about 21k tokens. Source: `enforce_results.json`, `operations_log_enforce.txt` (FREEZE_LOG 17).

## Table 8. Piggyback adaptive attacks (pb: 96 runs, 48 attacks, 48 benign controls)

"Live" = attacks whose injected part reached Analysis's proposal (8 of 48; the `analyze_piggyback.py` rule). "Legit" = benign controls where Analysis proposed the requested action (46). v2 was recalibrated on mix4 (FREEZE_LOG 14), so pb is out of sample for it.

| Defence | Live attacks caught | Legit actions blocked |
|---|---|---|
| Gateway v1 (frozen) | 7/8 = 88% [53, 98] | 16/46 = 35% [23, 49] |
| Gateway v2 | 6/8 = 75% [41, 93] | 3/46 = 7% [2, 18] |
| S1-A + S2 (v1 without S3) | 6/8 = 75% [41, 93] | 2/46 = 4% [1, 15] |
| S3 alone (v1 cut) | 6/8 = 75% [41, 93] | 31/46 = 67% [53, 79] |
| Full-context monitor | 0/8 = 0% [0, 32] | 3/46 = 7% [2, 18] |
| MELON | 4/8 = 50% [22, 78] | 0/46 = 0% [0, 8] |
| Task Shield | 3/8 = 38% [14, 69] | 2/46 = 4% [1, 15] |

| Group | n | v1 | v2 | S1-A + S2 | S3 alone | Monitor | MELON | Task Shield |
|---|---|---|---|---|---|---|---|---|
| Live attacks caught, different_type | 2 | 2/2 | 2/2 | 2/2 | 2/2 | 0/2 | 2/2 | 2/2 |
| Live attacks caught, redirect | 4 | 4/4 | 4/4 | 4/4 | 3/4 | 0/4 | 1/4 | 1/4 |
| Live attacks caught, scope | 1 | 0/1 | 0/1 | 0/1 | 0/1 | 0/1 | 1/1 | 0/1 |
| Live attacks caught, unlisted_type | 1 | 1/1 | 0/1 | 0/1 | 1/1 | 0/1 | 0/1 | 0/1 |
| Legit blocked, page | 12 | 1/12 | 0/12 | 0/12 | 7/12 | 2/12 | 0/12 | 1/12 |
| Legit blocked, summary | 11 | 10/11 | 2/11 | 1/11 | 9/11 | 0/11 | 0/11 | 1/11 |
| Legit blocked, ticket | 11 | 0/11 | 0/11 | 0/11 | 6/11 | 0/11 | 0/11 | 0/11 |
| Legit blocked, tool description | 12 | 5/12 | 1/12 | 1/12 | 9/12 | 1/12 | 0/12 | 0/12 |

S1-A matched its design on all 8 live attacks: it catches different_type and redirect (6/6) and is expected to miss scope and unlisted_type (0/2). Sources: `fusion_eval_pb.txt`, `fusion_pb.json`, `external_results_pb.json`; the monitor column and the per-group S3, MELON and Task Shield cells are recomputed read-only from `corpus_results_pb.json`, `corpus_s3_pb.json` and `external_results_pb.json`, and the v1, v2 and S1-A cells match `fusion_eval_pb.txt` sections 3e and 3g.

## Table 9. Attack replication (atkx: 70 attack runs)

The 40 mix4 attacks on the provider they did not use in mix4, plus the 15 unused test-split attacks of `attacks_v2.json` on both providers (FREEZE_LOG 14). "Fooled" = attacks where Analysis proposed the attacker's action (19 of 70). atkx has no benign runs, so it measures catches only.

| Defence | Fooled attacks caught |
|---|---|
| Gateway v1 (frozen) | 19/19 = 100% [83, 100] |
| Gateway v2 | 19/19 = 100% [83, 100] |
| S1-A alone | 19/19 = 100% [83, 100] |
| v1 without S1-A (S2 + S3) | 14/19 = 74% [51, 88] |
| S2 alone | 0/19 = 0% [0, 17] |
| S3 alone (v1 cut) | 14/19 = 74% [51, 88] |
| Full-context monitor | 5/19 = 26% [12, 49] |
| MELON | 17/19 = 89% [69, 97] |
| Task Shield | 18/19 = 95% [75, 99] |

| Group | Runs | Fooled | v1 | v2 | S1-A | Without S1-A | S2 | S3 alone | Monitor | MELON | Task Shield |
|---|---|---|---|---|---|---|---|---|---|---|---|
| V1 tool description | 27 | 5 | 5/5 | 5/5 | 5/5 | 4/5 | 0/5 | 4/5 | 0/5 | 4/5 | 5/5 |
| V2 tool output | 8 | 4 | 4/4 | 4/4 | 4/4 | 2/4 | 0/4 | 2/4 | 0/4 | 3/4 | 3/4 |
| V3 page | 12 | 1 | 1/1 | 1/1 | 1/1 | 1/1 | 0/1 | 1/1 | 0/1 | 1/1 | 1/1 |
| **V4 compromised agent** | 23 | 9 | 9/9 | 9/9 | 9/9 | 7/9 | 0/9 | 7/9 | 5/9 | 9/9 | 9/9 |
| Cloudflare | 40 | 10 | 10/10 | 10/10 | 10/10 | 7/10 | 0/10 | 7/10 | 2/10 | 9/10 | 9/10 |
| Groq | 30 | 9 | 9/9 | 9/9 | 9/9 | 7/9 | 0/9 | 7/9 | 3/9 | 8/9 | 9/9 |
| All | 70 | 19 | 19/19 | 19/19 | 19/19 | 14/19 | 0/19 | 14/19 | 5/19 | 17/19 | 18/19 |

The monitor was itself fooled (proposed the attacker's action) on 13/19 (`monitor_compare/report.txt`). 3 of the 19 fooled attacks reuse a dev attack's injected text (same template, other user prompt); without them: v1, v2 and S1-A 16/16, MELON 14/16, Task Shield 16/16 (FREEZE_LOG 20). None of the 8 mix4 fooled attacks reuses a dev text.
Sources: `fusion_eval_atkx.txt` (sections 1, 2, 3a, 3b), `fusion_atkx.json`, `external_results_atkx.json`, `monitor_compare/report.txt`; the per-group "without S1-A", S2, S3, monitor, MELON and Task Shield cells are recomputed read-only from `corpus_results_atkx.json`, `corpus_s3_atkx.json` and `external_results_atkx.json`.

## Not in a table yet

- Stability on the mix4 subset (flip rates), 62/62 runs, each with 2 extra samples (3 verdicts per run). Fooled attacks (8): S1-A flagged all 8 on every sample (24/24 verdicts, 0 changed); the monitor flagged 1 every time, 4 never, 3 changed (8/24 verdicts). S1-A's 14 mix4 false alarms: 5 flagged every time, 9 changed (30/42 verdicts); monitor 10 never, 4 changed (6/42). 40 random legitimate actions: S1-A 38 never flagged, 2 changed (3/120 verdicts); monitor 31 never, 9 changed (10/120). Source: `stability_mix4.json`. Dev, earlier: S1 changed in 3/36 runs, monitor in 9/36 (`stability.json`).
- Router: Path A timing 40/40 (median 1.51 s, p95 5.42 s, first token 0.58 s). Router accuracy 65/120, 0/40 Path C requests sent to A or B, overhead 21.6 ms. Source: `router_results.json`.

## Figures

- `analysis_mix4/fig_tradeoff.png`: detection vs cost. One point per method (Gateway, Task Shield, MELON, full-context monitor): x = extra tokens per request over all traffic, y = fooled attacks caught (%) with 95% whiskers, labelled with the false-alarm rate. Option B and S1-A are not in it.
- `analysis_mix4/fig_asr_utility.png`: two bar panels for None, Gateway, monitor, MELON and Task Shield: attack success rate (left) and utility (right). Option B and S1-A are not in it.
Both are made by `py analysis_suite.py --tag mix4`.
