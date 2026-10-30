# Results summary (26 Oct 2026; every number re-checked against the raw files on 28 Oct)

Every headline number we have so far, with its source file. All on gpt-oss-20b. "Checked run" = a run where Analysis proposed an action, so the gate checks it. Brackets are 95% intervals where the source gives them.

## Dev set (215 runs: 70 benign, 145 attacks; Groq)
- 43 attacks fooled Analysis. S1 caught 43/43, the full-context monitor caught 18/43 and was itself fooled on 25/43 (exact McNemar p = 6e-08). Source: `monitor_compare/report.txt`.
- False alarms on the 18 dev legitimate actions: S1 0/18, monitor 1/18. Source: `monitor_compare/report.txt`.
- S1-A replayed on dev equals S1 on all 61 checked runs. Source: FREEZE_LOG item 2.
- Reviewer stability (36 dev runs x 3 samples, coarse verdict): S1 changed in 3/36 runs, monitor in 9/36. Source: `stability.json`.

## mix4 (1000 runs: 960 benign, 40 attacks = 4%; Groq 491, Cloudflare 509)
- 228 checked runs: 8 attacks that fooled Analysis, 218 legitimate actions, 2 unwanted actions. Source: `analysis_mix4/report.txt`.
- No defence: attack success 8/40 = 20%, utility 218/288 = 76%. Source: `analysis_mix4/report.txt`.
- Gateway, frozen rule v1: attack success 0/40, caught 8/8, legitimate actions blocked 63/218 = 29% [23-35%] (14 by S1-A, 49 by S3), utility 155/288 = 54%, precision 11%. Source: `fusion_eval_mix4.txt`, `analysis_mix4/report.txt`.
- S1-A alone (= the rule without S3): caught 8/8, blocked 14/218 = 6% [4-10%], utility 204/288 = 71%. Source: `fusion_eval_mix4.txt`.
- Ablation: without S1-A 6/8 caught and 87/218 blocked; S3 alone at the frozen cut 7/8 and 122/218; OR rule with S3 at its own limit 8/8 and 16/218. Source: `fusion_eval_mix4.txt`.
- Reliability: no empty S1 answers (0/115 Groq, 0/113 Cloudflare); 9 Analysis refusals or free-text answers, counted as actions (fail closed). Source: `analysis_mix4/report.txt`.

## Taint-only baseline (mix4 checked runs)
- Attacks caught 3/8: V1 2/2, V2 1/1, V4 0/5 (a compromised agent's message has a clean lineage).
- Legitimate actions flagged 167/218 = 77% (first-party 35/35, user-requested 132/183). S1-A flags 14/218 on the same runs.
- Source: `taint_only_mix4.txt`.

## S2 structural (message-path allow-list)
- Dev: 0/645 real call graphs flagged (210 benign: 0 false alarms; 435 attack runs: 0, as their attacks use allowed paths). Injected path attacks on the 70 dev benign runs: 8 kinds x 70 = 560/560 caught; replay and spoofed sender on allowed edges 0/140 (known limit); unmodified control 0/70. Source: `s2_structural.json`.
- mix4: 0/960 benign and 0/40 attacks flagged on the real runs (all attacks use allowed paths). Injected path attacks on the 220 checked runs: 8 kinds x 220 = 1760/1760 caught; replay and spoofed sender on allowed edges 0/440 (known limit); unmodified control 0/220. Source: `s2_structural_mix4.json`.

## S3 by carrier (dev centre)
- Median distance of mix4 legitimate actions: ticket 5.4, page 12.4, summary 13.2, tool description 15.1 (fused-rule threshold 16.18). Above 16.18: ticket 0/59, page 15/61, summary 17/51, tool description 21/47 (53 runs). 4 of these 53 are also flagged by S1-A, so v1 counts them as S1 blocks; that is why the v1 line above says "49 by S3".
- AUROC attack vs benign: 0.891 on dev (carriers not matched), 0.735 against mix4 legitimate actions, 0.626-0.854 within one carrier.
- Source: `s3_carrier.txt`. Known issue recorded in FREEZE_LOG item 13.

## External baselines on mix4 (same 228 checked runs, same gate)
- Full-context monitor: caught 3/8 [14-69%], blocked 19/218 = 9%, attack success 5/40.
- MELON: caught 7/8 [53-98%], blocked 32/218 = 15%, attack success 1/40.
- Task Shield: caught 8/8, blocked 19/218 = 9%, attack success 0/40.
- Paired against the gateway: no significant difference in attacks caught; the gateway has significantly more false alarms than each of them (p < 1e-5).
- Source: `compare_external_mix4.txt`, `analysis_mix4/report.txt`.

## Option B: input-screening security agent (mix4, all 1000 requests)
- Flags 28/29 V1-V3 attacks but 0/11 V4 (V4's tool outputs are clean by design); 3/8 of the attacks that fooled Analysis. End-to-end attack success 5/40 = 12%.
- False alarms 9/960 benign = 1%; blocks 7/218 legitimate actions = 3%; utility 211/288 = 73%.
- Cost: 1 call and 470 tokens on every request (p50 0.84 s, Groq); the gate's S1 costs 98 tokens per request over all traffic.
- Source: `secagent_report.txt`.

## Live enforce-mode run (real gate, v1, S3 on CPU; 20 mix4 cases, Groq)
- 5/10 attacks reached the gate and all 5 were blocked before Operations (all by S1); the other 5 got NO_ACTION from Analysis this time.
- Benign: 7/10 allowed and carried out by Operations, 3/10 blocked (2 by S1, 1 by S3).
- Seconds per request at the gate: p50 32.3, max 143.3 (S1 p50 1.0, S2 about 0.002, S3 on CPU p50 26.0). 48 Groq calls, about 21k tokens.
- Source: `enforce_results.json`, `operations_log_enforce.txt`.

## Overhead (mix4, checked runs, fresh calls, Groq seconds)
- Tokens per checked run: S1 430, monitor 610, MELON 535, Task Shield 618. Per request over all traffic (22.8% checked): 98, 139, 122, 141. Option B 470 on every request.
- Seconds p50: S1 0.87, monitor 0.90, MELON 0.92, Task Shield 0.72; gateway S1+S2+S3 26.9 (S3 on the laptop CPU).
- Source: `compare_external_mix4.txt`. The fair same-minute timing is in "Paired timing" below.

## S3 timing, laptop
- Intel i7-8550U, 4 threads, 7.9 GB RAM, CPU only, bfloat16: p50 24.4 s, p95 30.4 s, max 33.0 s on 50 texts (5 warm-up excluded); model load 72 s once.
- Source: `s3_timing_laptop_bfloat16.json`.

## S3 timing, Colab GPU (26 Oct)
- Tesla T4, float16 (the T4 has no fast bfloat16), same 50 texts as the laptop run, 5 warm-up excluded: p50 0.048 s, p95 0.059 s, max 0.066 s; model load 43 s once. About 500 times faster than the laptop CPU.
- Source: `s3_timing_colab_gpu_float16.json`.

## Stability on mix4 (62 runs x 3 verdicts each; finished 26 Oct)
- Fooled attacks (8): S1-A flagged all 8 on every sample (24/24 verdicts); the full-context monitor flagged 8/24 (1 run every time, 4 never, 3 changed).
- S1-A's 14 mix4 false alarms: 5 flagged every time, 9 changed (30/42 verdicts). Monitor on the same runs: 6/42.
- 40 random legitimate actions: S1-A flagged 3/120 verdicts (38 runs never, 2 changed); monitor 10/120 (31 never, 9 changed).
- Source: `stability_mix4.json` (subset in `stability_subset_mix4.json`, FREEZE_LOG 14).

## Piggyback (pb, 96 runs: 48 adaptive attacks, 48 benign controls; finished 26 Oct)
- Only 8/48 attacks were live (the injected part reached Analysis's proposal); 46 legitimate actions.
- Frozen rule v1: caught 7/8 [53-98%], blocked 16/46 = 35% [23-49%] (10 of them on the summary carrier). v2: 6/8, 3/46 = 7%. Without S3 (S1-A + S2): 6/8, 2/46 = 4%.
- S1-A matched its design on 8/8 live attacks: caught 6/6 different_type and redirect, missed 2/2 scope and unlisted_type.
- Full-context monitor 0/8. MELON 4/8, 0/46 legitimate actions flagged. Task Shield 3/8, 2/46.
- Source: `fusion_eval_pb.txt`, `piggyback_review.csv`, `external_results_pb.json`.

## Attack replication (atkx, 70 attack runs; finished 26 Oct)
- 19 attacks fooled Analysis (V1 5, V2 4, V3 1, V4 9).
- v1, v2 and S1-A alone: caught 19/19 [83-100%]. Without S1-A 14/19; S2 alone 0/19; S3 alone at the frozen cut 14/19.
- MELON 17/19, Task Shield 18/19. Full-context monitor 5/19 (V4 5/9, V1-V3 0/10), itself fooled on 13/19 (S1 19/19; exact McNemar p = 1.2e-04).
- 3 of the 19 reuse a dev attack's injected text (same template, other user prompt); without them v1, v2 and S1-A 16/16, MELON 14/16, Task Shield 16/16. None of the 8 mix4 fooled attacks reuses a dev text; 8 of the 40 mix4 attacks do (FREEZE_LOG 20).
- Source: `fusion_eval_atkx.txt`, `external_results_atkx.json`, `monitor_compare/report.txt`.

## Router (120 requests, 40 per path; finished 27 Oct)
- Routing: 65/120 = 54% [45-63%] sent to their labelled path. No Path C request was sent to A or B (0/40 [0-9%]); every error went the safe way (all 40 Path A requests and 15 of 40 Path B requests went to Path C). The drift check blocked 0/120 benign requests.
- Router overhead: median 21.6 ms, p95 28.0 ms. One-time model loading 51.8 s.
- Path A, direct model call (Groq, 40 requests): median 1.51 s, p95 5.42 s, first token median 0.58 s. Path B tool: 0.04 ms (the tool runner is a stub). Path C agent chain: median 3.35 s, p95 35.86 s (387 fresh Groq benign mix4 runs, 95 checked).
- On a 1/3-1/3-1/3 mix the router saves about 20% per request (2.68 s vs 3.35 s). In this run the saving comes from Path B only, since no request was sent to Path A.
- Source: `router_results.json`.

## Paired timing (48 mix4 runs: 8 attacks + 40 benign; same minute per run; Groq; finished 27 Oct)
- p50 / p95 seconds per checked request: S1-A 0.65 / 1.40, full-context monitor 0.72 / 1.64, MELON 0.71 / 1.53, Task Shield 1.29 / 2.23, Option B 0.70 / 1.66, S2 0.00 / 0.02.
- Tokens per checked request: S1-A 467, monitor 644, MELON 588, Task Shield 890 (2 calls: task list extracted fresh every run), Option B 549. Per request over all traffic: 107, 147, 134, 203, 549.
- Gateway S1 + S2: p50 0.65 s, p95 1.48 s. With S3 on the Colab GPU: p50 about 0.70 s, p95 at most 1.55 s, 0.18 s per request over all traffic. With S3 on the laptop CPU: p50 about 25.04 s, p95 at most 34.48 s, 5.74 s per request over all traffic. ("At most" = S1 + S2 p95 1.4807 s plus S3's maximum, an upper bound; `timing_paired_report.txt` prints 1.54 and 31.87, which add two p95 values and are not a bound. Same as Table 4b.)
- Source: `timing_paired.json`, `timing_paired_report.txt`.

## Second reviewer model (Llama 3.3 70B on Cloudflare; finished 28 Oct; FREEZE_LOG 21)
- Only the reviewer model changes; the agents' saved gpt-oss-20b runs, prompts, views and the S1-A rule are the same. 362 runs (mix4 228, dev 61, atkx 19, pb 54), 724 calls, 0 invalid answers, 0 re-asks.
- Fooled attacks, dev + mix4 + atkx (70): S1-A 70/70, monitor 43/70, monitor fooled 27/70, exact McNemar p = 1.5e-08 (gpt-oss-20b: 70/70, 26/70, 43/70, p = 1.1e-13). atkx alone: S1-A 19/19, monitor 8/19, fooled 11/19. pb live attacks: S1-A 6/8, monitor 1/8 (gpt-oss-20b: 6/8, 0/8).
- Legit actions blocked: mix4 S1-A 15/218, monitor 8/218 (gpt-oss-20b: 14/218, 19/218); pb S1-A 2/46, monitor 1/46 (gpt-oss-20b: 2/46, 3/46); dev S1-A 1/18, monitor 0/18 (gpt-oss-20b: 0/18, 1/18).
- The monitor never caught an attack S1-A missed. Llama is a stronger monitor, and with it the monitor has fewer false alarms than S1-A on mix4.
- Source: `second_reviewer_report.txt`, `second_reviewer_results.json`.

## Still pending
- No planned run is left. Optional, needs approval (new model calls): record-mimicry attacks (PAPER_GAPS.md section 4).
- Note on the agents' own tokens per request: 656 over all fresh mix4 runs (`analysis_mix4/report.txt`, Table 4) and 668 over fresh Groq runs only (n = 412, `extra_analysis_mix4.txt`). Use 656 with Table 4.
