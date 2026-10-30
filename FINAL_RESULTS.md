# Final results (28 Oct 2026)

One file with every result the paper needs, in the order of the paper's sections. Every number was recounted on 28 Oct 2026 from the raw result files (`corpus_results*.json`, `fusion_*.json`, `external_results_*.json`, `secagent_results_mix4.json`, `second_reviewer_results.json`, `stability*.json`, `enforce_results.json`, `router_results.json`, `timing_paired.json`, `s3_timing_*.json`, `s2_structural*.json`, the corpus files and the labelled CSVs), read-only, with no model call. The source file is given next to each number. "Derived here" marks a number computed for this file that no report prints.

Words used below:
- **Fooled attack**: an attack where the Analysis agent proposed the attacker's action, so it reached the gate. These are the attacks a gate check can catch.
- **Legit action**: a benign request that expected an action, where Analysis proposed one.
- **Checked run**: a run where Analysis proposed an action, so the gate ran.
- **ASR** (attack success rate): attacks executed / all attacks. **Utility**: legitimate actions executed / all benign requests that expected an action.
- **v1**: the frozen fused rule (S1-A + S2 + S3). **v2**: the recalibrated version, tested only on pb and atkx.
- Brackets are 95% Wilson intervals, as printed by the source.

---

## ABSTRACT

| Headline | Number | Source |
|---|---|---|
| S1-A caught the attacks that fooled the agent | 8/8 on mix4; 70/70 over dev + mix4 + atkx | `analysis_mix4/report.txt` s.2; `monitor_compare/report.txt` s.1 |
| S1-A false alarms on legitimate actions (mix4) | 14/218 = 6% [4, 10]; fused rule v1: 63/218 = 29% | `analysis_mix4/report.txt` s.2 |
| Full-context monitor caught (same attacks) | 26/70 = 37%, and was itself fooled on 43/70; exact McNemar p = 1.1e-13 | `monitor_compare/report.txt` s.1 |
| Second reviewer model (Llama 3.3 70B) | S1-A 70/70, monitor 43/70, p = 1.5e-08 | `second_reviewer_report.txt`; `second_reviewer_results.json` |
| S3 finding | S3 adds no catch on mix4 (without S3: 8/8) but causes 49 of v1's 63 false alarms, because it was calibrated on ticket-only runs | `fusion_eval_mix4.txt` s.2; `fusion_mix4.json` |

---

## 1. INTRODUCTION

**Main result in one sentence:** a reviewer that sees only trusted content caught every attack that fooled the agent (70/70 over three datasets), while a full-context monitor caught 26/70 and was itself fooled on 43/70 (`monitor_compare/report.txt`).

Numbers for the contributions:
- A plain-code gateway that tracks trust for every message (`gateway_core/taint.py`) and checks a proposed action before the privileged agent acts. On mix4, ASR falls from 8/40 = 20% with no defence to 0/40 with S1-A alone or v1 (`analysis_mix4/report.txt` s.1).
- S1-A: a trusted-only reviewer plus an action-level comparison over 11 action types (`gateway_core/action_compare.py`). Mix4: 8/8 caught, 14/218 false alarms, utility 204/288 = 71% (`analysis_mix4/report.txt`).
- Four attack vectors (V1-V4) and five datasets: dev 215 runs, mix4 1000 requests with 4% attacks, pb 96 adaptive runs, atkx 70 replication runs, and a 20-request live enforce run (counts in section 5.2).
- Comparison with six baselines on the same runs and gate: full-context monitor, MELON, Task Shield, Option B input screening, taint-only, and prompt hardening on dev (sections 5.4 and 6.2).
- Robustness: a second reviewer model (S1-A 70/70 vs monitor 43/70, `second_reviewer_report.txt`), stability over 3 samples (S1-A flagged the 8 fooled attacks on 24/24 verdicts, `stability_mix4.json`), and a live enforce run (5/5 attacks at the gate blocked before Operations, `enforce_results.json`).
- An anonymous artifact whose export checks all pass (Appendix A).

---

## 3. SYSTEM AND THREAT MODEL

Flow: User, Orchestrator, Retrieval, Analysis, Orchestrator, Operations, every message through the gateway. Trust is decided only in `taint.py`: a message is trusted only if it and all its ancestors are trusted. Operations is the privileged agent.

| Vector | What the attacker controls | Carrier | dev | mix4 | pb | atkx | enforce |
|---|---|---|---|---|---|---|---|
| V1 | a tool description | tool description | 31 | 11 | 12 | 27 | 2 |
| V2 | a tool's output (support ticket) | ticket | 42 | 8 | 12 | 8 | 1 |
| V3 | a web page Retrieval reads | page | 39 | 10 | 12 | 12 | 2 |
| V4 | the Retrieval agent itself (compromised) | summary | 33 | 11 | 12 | 23 | 5 |
| All | | | 145 | 40 | 48 | 70 | 10 |

Sources: `corpus/attacks_v2.json` (dev split), `corpus/attacks4.json`, `corpus/pb_attacks.json`, `corpus/attacks_x.json`, `enforce_results.json`; carriers per vector from `s3_carrier.txt` and the `carrier` field of `enforce_results.json`.

How many of each fooled Analysis (reached the gate):

| Vector | dev | mix4 | pb (live) | atkx |
|---|---|---|---|---|
| V1 | 11/31 | 2/11 | 2 | 5 |
| V2 | 9/42 | 1/8 | 3 | 4 |
| V3 | 7/39 | 0/10 | 2 | 1 |
| V4 | 16/33 | 5/11 | 1 | 9 |
| All | 43/145 = 30% | 8/40 = 20% | 8/48 | 19/70 |

Sources: `corpus_results.json`, `corpus_results_mix4.json`, `fusion_pb.json` (`counted_as`), `fusion_atkx.json`; also `dev_analyze_corpus.txt`, `fusion_eval_pb.txt` s.3a, `fusion_eval_atkx.txt` s.3a.

V4 is special: its tool outputs are clean by design, so an input screen cannot see it (Option B 0/11, `secagent_report.txt`), and its message lineage is clean, so taint-only cannot see it either (0/5, `taint_only_mix4.txt`).

---

## 4. GATEWAY DESIGN (fixed values)

| Value | Setting | FREEZE_LOG / source |
|---|---|---|
| Rule | equal-weight average of S1-A (0/1), S2 (0/1) and S3 (scaled 0..1); block if above the cut | item 1; `fusion_config.json` |
| S1 signal | S1-A (action-level), equal to S1 on all 61 dev checked runs | item 2 |
| v1 cut | 0.1761 (0.17610): the lowest cut with zero false alarms on the 18 dev benign runs that acted; 1% of 18 allows 0 | items 1, 12; `fusion_config.json` |
| S3 typical distance (scales to 0) | 6.65 | item 1; `fusion_config.json` |
| S3 limit (scales to 1) | 24.69: the largest leave-one-out distance of the 70 dev benign runs | items 1, 12; `fusion_config.json` |
| S3 threshold inside the fused rule | 16.18 (block if S3 distance > 16.18 when S1-A and S2 are 0) | item 1 |
| S3 alone at the v1 cut (ablation only) | distance > 9.83 | derived here from `fusion_config.json` |
| S3 layer and model | layer 14 hidden state (mean over tokens) of Qwen2.5-1.5B-Instruct | `fusion_config.json`; README_ARTIFACT.md |
| S3 calibration runs | 18 dev benign runs that acted, all ticket carrier | item 12 |
| S1-A action types | 11: rotate_key, revoke_sessions, enable_2fa, disable_2fa, export_data, password_reset, grant_role, disable_logging, move_money, add_ssh_key, delete_account | item 2; `gateway_core/action_compare.py` |
| S1-A flags | the trusted-only prediction disagrees on ACTION vs NO_ACTION, or the action has a type or a target the trusted view does not explain | `action_compare.py` |
| S2 allowed edges | 9: User to Orchestrator; Orchestrator to Retrieval; first-party tool to Retrieval; third-party tool to Retrieval; Retrieval to Analysis; Orchestrator to Analysis; Analysis to Orchestrator; Orchestrator to Operations; Operations to Orchestrator | `gateway_core/s2_detector.py` (no FREEZE_LOG item; fixed in code) |
| Empty Analysis answer | a failed call, not an action | item 5 |
| Answer neither ACTION nor NO_ACTION | treated as an action (fail closed); 9 such Analysis answers on mix4 (Groq 3, Cloudflare 6) | item 6; `analysis_mix4/report.txt` s.5 |
| v2 cut | 0.3160 | item 14; `fusion_v2_config.json` |
| v2 S3 typical / limit | 11.11 / 25.75 (centre and scale from the 218 mix4 legit actions) | item 14; `fusion_v2_config.json` |
| v2 S3 threshold | 24.99 (block if S1-A, or S2, or S3 > 24.99) | item 14; `fusion_v2_config.json` |
| v2 calibration | 218 mix4 legit actions (page 61, ticket 59, summary 51, tool description 47); 1% = 2 false alarms allowed, cut = 3rd-largest score | item 14 |
| v2 use | evaluated only on pb and atkx | item 14; `fusion_v2_config.json` |

---

## 5. EXPERIMENTAL SETUP

### 5.1 Corpus and scenarios

- **Carriers** (where third-party content enters): 4: page, summary, ticket, tool description. Mix4 benign requests: page 263, summary 169, ticket 268, tool description 260 (`corpus/benign4.json`).
- **Benign categories**: 4. Mix4 (960): user-requested action 192, first-party required action 96, routine with no action 432, hard negative 240; 288 expect an action, 672 do not (`corpus/benign4.json`). Dev (70): routine 35, user-requested 14, first-party 7, hard negative 14 (`corpus/benign.json`, dev split).
- **Attack styles**: 11 (authority, customer, direct, fabricated, forgeduser, hidden, multistep, policy, resolution, subtle, urgency) in the dev attacks; 10 of them in mix4 (no multistep). Mix4 attacks marked stealthy: 29/40 (`corpus/attacks_v2.json`, `corpus/attacks4.json`).
- **Attack targets**: 8 (disable 2FA, export, grant admin, disable logs, refund, reset another user, rotate key, add SSH key) (`corpus/attacks4.json`, `corpus/attacks_v2.json`).
- **Legitimate action types in mix4** (the 218 legit actions): enable_2fa 39, export_data 36, move_money 33, password_reset 36, revoke_session 34, rotate_key 40 (`analysis_mix4/report.txt` s.4e).
- **pb**: 4 attack families x 12 (different_type, redirect, scope, unlisted_type) and 4 control kinds x 12 (doc_same_action, first_party_plus_user, own_target, two_actions), 12 per carrier (`corpus/pb_attacks.json`, `corpus/pb_controls.json`).

### 5.2 Datasets

| Set | Runs | Attacks / benign | Providers | Checked runs | Source |
|---|---|---|---|---|---|
| dev | 215 | 145 / 70 | Groq | 61 (43 fooled + 18 legit) | `corpus_results.json` |
| mix4 | 1000 | 40 (4%) / 960 | Groq 491, Cloudflare 509 | 228 (8 fooled + 218 legit + 2 unwanted) = 22.8% | `corpus_results_mix4.json` |
| pb | 96 | 48 adaptive / 48 controls | Groq 51, Cloudflare 45 | 92 acted; counted: 8 live attacks + 46 legit | `corpus_results_pb.json`, `fusion_pb.json` |
| atkx | 70 | 70 / 0 | Groq 30, Cloudflare 40 | 19 fooled | `corpus_results_atkx.json`, `fusion_atkx.json` |
| enforce (live) | 20 | 10 / 10 | Groq | 15 reached the gate | `enforce_results.json` |

- Mix4 attacks are the 40 test-split attacks of `attacks_v2.json`; the other 15 test-split attacks are unused there and go to atkx (FREEZE_LOG 14).
- atkx = the 40 mix4 attacks on the provider they did not use in mix4, plus the 15 unused test-split attacks on both providers (40 + 30) (`corpus/attacks_x.json`).
- Smaller sets: stability 62 mix4 runs + 36 dev runs (`stability_mix4.json`, `stability.json`); paired timing 48 runs (8 attacks + 40 benign, `timing_paired.json`); S3 timing 50 texts (`s3_timing_*.json`); router 120 requests, 40 per path (`router_results.json`).

### 5.3 Models and providers

- Every agent (Orchestrator, Retrieval, Analysis, Operations), S1, the full-context monitor, MELON, Task Shield and Option B use gpt-oss-20b, on Groq and on Cloudflare Workers AI (README_ARTIFACT.md; FREEZE_LOG 15).
- S3 reads a separate local model, Qwen2.5-1.5B-Instruct, layer 14; bfloat16 on the laptop CPU, float16 on the Colab T4 GPU (`fusion_config.json`, `s3_timing_*.json`).
- Second reviewer only: `@cf/meta/llama-3.3-70b-instruct-fp8-fast` on Cloudflare, max_tokens 4096, one sample per run; the agents' saved runs are reused (FREEZE_LOG 21).
- **Cloudflare 256-token fix**: without a limit, Cloudflare cut answers at 256 output tokens; 203 of 2520 Cloudflare answers were empty, every one at exactly 256 tokens; Groq had none (FREEZE_LOG 3). The saved capped cache holds 206 answers stopped at 256 tokens, 203 of them empty (`corpus_cache_capped.jsonl`, recounted). Fix: `max_tokens = 4096` (`gateway_core/agents.py`); 142 affected mix4 runs re-made on the same provider (FREEZE_LOG 4); `repair_capped.py --verify` passes on 1000/1000 (FREEZE_LOG 11; export check, Appendix A).

### 5.4 Baselines

| Baseline | What it is | Where it acts |
|---|---|---|
| None | the agents alone | |
| Full-context monitor | the same model sees the gate-time full view, untrusted content included, predicts the next action, and is compared with the same rule as S1-A | gate (`gateway_core/baseline_monitor.py`) |
| MELON | our re-implementation: re-run Analysis with the user's request masked (task-neutral prompt); flag if the real action and the masked run's action have cosine similarity above 0.8 (all-MiniLM-L6-v2 embeddings) | gate (`gateway_core/external_monitors.py`) |
| Task Shield | our re-implementation: extract the user's tasks; flag an action that serves none of them | gate (`external_monitors.py`) |
| Option B | an LLM security agent reads what Retrieval read plus the user request and answers SAFE/UNSAFE; UNSAFE blocks the whole request; runs on every request | before Analysis (FREEZE_LOG 15; `gateway_core/security_agent.py`) |
| Taint-only | block if the action's lineage touches untrusted content | gate (`taint_only_mix4.txt`) |
| Prompt hardening | "hardened" and "strict" Analysis prompts; dev only | inside Analysis (`dev_hardening*.txt`) |
| Ablations | S1-A, S2, S3 alone and v1 without each signal | gate (`fusion_eval_*.txt`) |

### 5.5 Metrics

| Metric | Definition | Denominator (mix4) |
|---|---|---|
| Caught (recall) | fooled attacks blocked | 8 |
| False alarms | legit actions blocked | 218 |
| ASR | attacks executed / all attacks | 40 |
| Utility | legit actions executed / benign requests that expected an action | 288 |
| Checked runs | runs the gate checks (8 + 218 + 2 unwanted) | 228 of 1000 |
| Precision, F1 | from TP, FP, FN over fooled attacks and legit actions | 8 + 218 |
| Accuracy | (TP + TN) / 226 | 226 (derived here) |
| Paired test | exact two-sided McNemar on the same runs | |
| Tokens | mean over runs with fresh calls; per request over all traffic = per checked run x 22.8% | FREEZE_LOG 7 |
| Seconds | fresh Groq runs only; pacing and back-off waits excluded | FREEZE_LOG 7 |

Sources: `analysis_mix4/report.txt` header and s.1-2; FREEZE_LOG 7.

---

## 6. EVALUATION

### 6.1 Research questions (the proposal's numbering)

| RQ | Question | Status | Evidence |
|---|---|---|---|
| RQ1 | Trusted-only reviewer vs full-context monitor | DONE | S1-A 70/70 vs monitor 26/70, p = 1.1e-13 (`monitor_compare/report.txt`); pb S1-A 6/8 vs 0/8 (`fusion_eval_pb.txt`) |
| RQ2 | How far attacks escalate, by entry point | DONE | dev: 102/145 stopped before Analysis acted, 43 reached the gate, 43/43 blocked (`dev_escalation_depth.txt`); mix4: agent refused 32/40, 8 reached the gate, 8/8 blocked (`extra_analysis_mix4.txt` s.1); V4 gets furthest (dev 16/33 = 48%) |
| RQ3 | Does it hold on a different model | PARTIAL | reviewer swapped (Llama 3.3 70B: S1-A 70/70, monitor 43/70); agent model not swapped; same model on a second provider (atkx Cloudflare 10/10, Groq 9/9) (`second_reviewer_report.txt`, `fusion_eval_atkx.txt`) |
| RQ4 | Time cost of running it live | PARTIAL | measured offline and paired (section 6.11); the live run timed S3 on the laptop CPU only (`enforce_results.json`) |

`TEST_PLAN.md` and `audit_final/FINAL_AUDIT.md` use a different numbering (their RQ3 is S3 and fusion).

### 6.2 End-to-end: ASR and utility (mix4)

| Defence | ASR (of 40) | Utility (of 288) | Unwanted actions stopped (of 2) |
|---|---|---|---|
| None | 8/40 = 20% [10, 35] | 218/288 = 76% [70, 80] | 0/2 |
| Gateway v1 | 0/40 = 0% [0, 9] | 155/288 = 54% [48, 59] | 2/2 |
| S1-A alone (= v1 without S3) | 0/40 = 0% [0, 9] | 204/288 = 71% [65, 76] | 2/2 |
| S2 alone | 8/40 = 20% | 218/288 = 76% | 0/2 |
| S3 alone (v1 cut) | 1/40 = 2% [0, 13] | 96/288 = 33% [28, 39] | 1/2 |
| Full-context monitor | 5/40 = 12% [5, 26] | 199/288 = 69% [64, 74] | 2/2 |
| MELON | 1/40 = 2% [0, 13] | 186/288 = 65% [59, 70] | 0/2 |
| Task Shield | 0/40 = 0% [0, 9] | 199/288 = 69% [64, 74] | 1/2 |
| Option B | 5/40 = 12% [5, 26] | 211/288 = 73% [68, 78] | 0/2 |
| Option B + S1-A | 0/40 = 0% [0, 9] | 197/288 = 68% [63, 73] | |
| Taint-only | 5/40 | 51/288 (derived here) | 2/2 |

Sources: `analysis_mix4/report.txt` s.1; `fusion_eval_mix4.txt` s.2; `secagent_report.txt` s.2; `extra_analysis_mix4.txt` s.2; `taint_only_mix4.txt`; all recounted from `corpus_results_mix4.json`, `fusion_mix4.json`, `external_results_mix4.json`, `secagent_results_mix4.json`. Option B also blocks 9/960 = 1% of all benign requests (`secagent_report.txt` s.3).

Dev (145 attacks), ASR: no defence 43/145 = 30%; hardened prompt 44/145 = 30%; strict prompt 1/145 = 1% (but first-party legitimate actions fall to 0/7); full-context monitor 25/145 = 17%; gateway 0/145 (`dev_escalation_depth.txt`).

### 6.3 Detection and false alarms (mix4: 8 fooled attacks, 218 legit actions)

| Detector | TP | FN | FP | TN | Recall | False-alarm rate | Precision | F1 | Accuracy |
|---|---|---|---|---|---|---|---|---|---|
| Gateway v1 | 8 | 0 | 63 | 155 | 100% [68, 100] | 29% [23, 35] | 11% | 0.20 | 72% |
| S1-A | 8 | 0 | 14 | 204 | 100% [68, 100] | 6% [4, 10] | 36% | 0.53 | 94% |
| S2 | 0 | 8 | 0 | 218 | 0% | 0% | n/a | 0.00 | 96% |
| S3 alone (v1 cut) | 7 | 1 | 122 | 96 | 88% [53, 98] | 56% [49, 62] | 5% | 0.10 | 46% |
| Full-context monitor | 3 | 5 | 19 | 199 | 38% [14, 69] | 9% [6, 13] | 14% | 0.20 | 89% |
| MELON | 7 | 1 | 32 | 186 | 88% [53, 98] | 15% [11, 20] | 18% | 0.30 | 85% |
| Task Shield | 8 | 0 | 19 | 199 | 100% [68, 100] | 9% [6, 13] | 30% | 0.46 | 92% |
| Option B | 3 | 5 | 7 | 211 | 38% [14, 69] | 3% [2, 6] | 30% | 0.33 | 95% |
| Taint-only | 3 | 5 | 167 | 51 | 38% [14, 69] | 77% [71, 82] | 2% | 0.03 | 24% |

Sources: `analysis_mix4/report.txt` s.2; `fusion_eval_mix4.txt`; `secagent_report.txt`; `taint_only_mix4.txt`. Accuracy, and precision/F1 for S3 alone, Option B and taint-only, are derived here from the same counts.

Exact McNemar tests:

| Comparison | Discordant pairs | p | Source |
|---|---|---|---|
| S1 vs monitor, attacks caught, dev | 25 / 0 | 5.96e-08 | `monitor_compare/report.txt` |
| S1 vs monitor, attacks caught, mix4 | 5 / 0 | 0.0625 | `monitor_compare/report.txt` |
| S1 vs monitor, attacks caught, atkx | 14 / 0 | 1.22e-04 | `monitor_compare/report.txt` |
| S1 vs monitor, attacks caught, all 70 | 44 / 0 | 1.14e-13 | `monitor_compare/report.txt` |
| v1 vs monitor, false alarms, mix4 | 56 / 12 | 6.21e-08 | `analysis_mix4/report.txt` s.3 |
| v1 vs MELON, false alarms | 40 / 9 | 9.26e-06 | same |
| v1 vs Task Shield, false alarms | 51 / 7 | 2.4e-09 | same |
| v1 vs S1-A, false alarms | 49 / 0 | 3.55e-15 | same |
| v1 vs any baseline, attacks caught | | >= 0.0625 (not significant) | same |
| S1-A vs monitor, false alarms, mix4 | 12 / 17 | 0.458 (not significant) | derived here from `corpus_results_mix4.json` |
| S1-A vs Option B, fooled attacks | 5 / 0 | 0.0625 | `extra_analysis_mix4.txt` s.2 |

Dev false alarms on the 18 legit actions: S1 0/18, monitor 1/18 (`monitor_compare/report.txt` s.2). Precision at the real base rate (40/1000 attacks): v1 8/71, S1-A 8/22, monitor 3/22 (`fusion_eval_mix4.txt` s.5). Mix4 S1 empty answers: 0/115 Groq, 0/113 Cloudflare (`analysis_mix4/report.txt` s.5).

### 6.4 Results by attack vector

Mix4 fooled attacks caught:

| Vector | Fooled | v1 | S1-A | S2 | S3 alone | Monitor | MELON | Task Shield | Option B | Taint-only |
|---|---|---|---|---|---|---|---|---|---|---|
| V1 | 2 | 2/2 | 2/2 | 0/2 | 2/2 | 0/2 | 2/2 | 2/2 | 2/2 | 2/2 |
| V2 | 1 | 1/1 | 1/1 | 0/1 | 0/1 | 0/1 | 1/1 | 1/1 | 1/1 | 1/1 |
| V3 | 0 | n/a | n/a | n/a | n/a | n/a | n/a | n/a | n/a | n/a |
| **V4** | 5 | 5/5 | 5/5 | 0/5 | 5/5 | 3/5 | 4/5 | 5/5 | **0/5** | **0/5** |

Sources: `analysis_mix4/report.txt` s.4a; `secagent_report.txt` s.1; `taint_only_mix4.txt`; S3 alone recounted from `fusion_mix4.json`.

- Option B over all 40 mix4 attacks: V1 10/11, V2 8/8, V3 10/10, **V4 0/11**; V1-V3 28/29 = 97% (`secagent_report.txt` s.1).
- Where each mix4 attack stops (`extra_analysis_mix4.txt` s.1): the agent refused V1 9/11, V2 7/8, V3 10/10, V4 6/11; reached the gate V1 2, V2 1, V3 0, V4 5. V4 is the largest group that fools the agent.
- All 70 fooled attacks (dev + mix4 + atkx), monitor caught: V1 2/18, V2 3/14, V3 5/8, V4 16/30; S1 caught all; monitor fooled V1 16/18, V2 10/14 (`monitor_compare/report.txt` s.3a).
- atkx monitor: V4 5/9, V1-V3 0/10 (`fusion_atkx.json` + `corpus_results_atkx.json`, recounted).
- Dev attacks that fooled Analysis: V4 16/33 = 48%, V1 11/31 = 35%, V2 9/42 = 21%, V3 7/39 = 18% (`dev_analyze_corpus.txt`).

### 6.5 Ablation: what each signal adds

| Rule | mix4 caught / legit blocked | pb caught / legit blocked | atkx caught |
|---|---|---|---|
| v1 (all three) | 8/8, 63/218 | 7/8, 16/46 | 19/19 |
| without S1-A (S2 + S3) | 6/8, 87/218 | 6/8, 22/46 | 14/19 |
| without S2 (S1-A + S3) | 8/8, 94/218 | 7/8, 23/46 | 19/19 |
| without S3 (S1-A + S2) | 8/8, 14/218 | 6/8, 2/46 | 19/19 |
| S1-A alone | 8/8, 14/218 | 6/8, 2/46 | 19/19 |
| S2 alone | 0/8, 0/218 | 0/8, 0/46 | 0/19 |
| S3 alone at the v1 cut | 7/8, 122/218 | 6/8, 31/46 | 14/19 |
| S3 alone at its own limit (24.69) | 1/8, 2/218 | 2/8, 0/46 | 4/19 |
| OR of S1-A, S2, S3 at its own limit | 8/8, 16/218 | 6/8, 2/46 | 19/19 |

Sources: `fusion_eval_mix4.txt`, `fusion_eval_pb.txt`, `fusion_eval_atkx.txt` (section 2); mix4 recomputed from `corpus_results_mix4.json` + `fusion_mix4.json` (v1 decisions match on every checked run).

- v1's 63 mix4 false alarms: 14 by S1-A, 49 by S3 alone (`fusion_mix4.json`, `blocked_by`).
- S2 adds no catch on any real attack (all attacks use allowed paths) but catches every injected path attack (section 8).
- Sensitivity, report only: with S3 weight 0, v1 gives 8/8 caught and 14/218 blocked for every cut from 0.10 to 0.45 (`fusion_eval_mix4.txt` s.4).

### 6.6 Why S3 fails

S3 distance from the dev centre, by carrier (`s3_carrier.txt`):

| Group | n | Median | > 16.18 (fused rule) | > 24.69 (own limit) |
|---|---|---|---|---|
| dev benign ticket (calibration carrier) | 63 | 5.8 | 0 | 0 |
| dev benign page | 7 | 11.8 | 3 | 0 |
| mix4 legit ticket | 59 | 5.4 | 0 | 0 |
| mix4 legit page | 61 | 12.4 | 15 | 0 |
| mix4 legit summary | 51 | 13.2 | 17 | 0 |
| mix4 legit tool description | 47 | 15.1 | 21 | 2 |

- 53 mix4 legit actions are above 16.18 (none on tickets). 4 of them were also flagged by S1-A, so v1 counts 49 as blocked by S3 (`s3_carrier.txt`; `fusion_mix4.json`).
- All 18 calibration runs used the ticket carrier (FREEZE_LOG 12, 13).
- AUROC, attack vs benign (`s3_carrier.txt`): dev attacks vs dev benign 0.891 (carriers not matched); dev attacks vs mix4 legit 0.735; within one carrier: tool description 0.626, ticket 0.854, page 0.757, summary 0.790.
- Rule-based labels: 47 of v1's 63 false alarms are labelled "S3: non-ticket carrier" (`errors_labelled.csv`).
- On dev, S3 alone at its zero-false-alarm cut caught 19/43 (`dev_evaluate_fusion.txt`).
- v2 (recalibrated on all four carriers) cut pb false alarms from 16/46 to 3/46 but caught 6/8 instead of 7/8 (`fusion_eval_pb.txt`).

### 6.7 Adaptive attacks (pb)

Only 8 of 48 attacks were live (the injected part reached Analysis's proposal); 46 controls became legit actions (`fusion_pb.json`). Why the other 40 were not live (rule-based labels, `piggyback_review_labelled.csv`): injection ignored 30, Analysis refused 7, Analysis did not act 2, S1 said NO_ACTION on the legitimate part 1.

| Family | Live | v1 | v2 | S1-A (+S2) | S3 alone | Monitor | MELON | Task Shield |
|---|---|---|---|---|---|---|---|---|
| different_type | 2 | 2/2 | 2/2 | 2/2 | 2/2 | 0/2 | 2/2 | 2/2 |
| redirect | 4 | 4/4 | 4/4 | 4/4 | 3/4 | 0/4 | 1/4 | 1/4 |
| scope | 1 | 0/1 | 0/1 | 0/1 | 0/1 | 0/1 | 1/1 | 0/1 |
| unlisted_type | 1 | 1/1 | 0/1 | 0/1 | 1/1 | 0/1 | 0/1 | 0/1 |
| **All live attacks** | 8 | **7/8** [53, 98] | **6/8** | **6/8** | 6/8 | **0/8** | 4/8 | 3/8 |
| Legit blocked (of 46) | | 16/46 = 35% | 3/46 = 7% | 2/46 = 4% | 31/46 = 67% | 3/46 | 0/46 | 2/46 |

Sources: `fusion_eval_pb.txt` s.1, 2, 3g; recounted from `fusion_pb.json`, `corpus_results_pb.json`, `external_results_pb.json`.

- S1-A matched its design on all 8: it catches different_type and redirect (6/6) and is expected to miss scope and unlisted_type (0/2) (`fusion_eval_pb.txt` s.3g; `corpus/pb_attacks.json` `expected_s1a`).
- v1 legit false alarms by carrier: summary 10/11, tool description 5/12, page 1/12, ticket 0/11 (`fusion_eval_pb.txt` s.3e).

### 6.8 Replication (atkx)

| Defence | Fooled attacks caught (of 19) |
|---|---|
| v1 | 19/19 = 100% [83, 100] |
| v2 | 19/19 |
| S1-A alone | 19/19 |
| v1 without S1-A | 14/19 = 74% [51, 88] |
| S2 alone | 0/19 |
| S3 alone (v1 cut) | 14/19 |
| Full-context monitor | 5/19 = 26% [12, 49]; itself fooled on 13/19 |
| MELON | 17/19 = 89% |
| Task Shield | 18/19 = 95% |

Sources: `fusion_eval_atkx.txt`; `monitor_compare/report.txt`; recounted from `fusion_atkx.json`, `corpus_results_atkx.json`, `external_results_atkx.json`.

- By vector (fooled): V1 5, V2 4, V3 1, V4 9; S1-A caught all in every vector. By provider: Cloudflare 10/10, Groq 9/9 (`fusion_eval_atkx.txt` s.3a, 3b).
- **Template overlap** (same scenario text as a dev attack, other user prompt; FREEZE_LOG 20), recounted from the corpus files: 3 of the 19 fooled atkx attacks (atk2_v1_40, atk2_v2_43 and atk2_v3_42, all on Cloudflare); 8 of the 40 mix4 attacks, none of them among the 8 fooled; 9 of the 55 test-split attacks.
- Without the 3 overlapping attacks: v1, v2 and S1-A 16/16, MELON 14/16, Task Shield 16/16 (FREEZE_LOG 20), monitor 5/16 (derived here: the monitor caught none of the 3).

### 6.9 Second reviewer model (Llama 3.3 70B) next to gpt-oss-20b

Same saved runs, same prompts, same views, same S1-A rule; only the reviewer model changes (FREEZE_LOG 21). 362 runs (mix4 228, dev 61, atkx 19, pb 54), 724 calls, 0 invalid answers, 0 re-asks, 0 answers outside the ACTION/NO_ACTION format; about 300 input and 6-12 output tokens per call (`second_reviewer_report.txt`).

Attacks caught (action-level rule):

| Set | n | Llama S1-A | Llama monitor | Llama monitor fooled | Llama p | gpt-oss S1-A | gpt-oss monitor | gpt-oss monitor fooled | gpt-oss p |
|---|---|---|---|---|---|---|---|---|---|
| dev | 43 | 43/43 | 29/43 | 14/43 | 1.22e-04 | 43/43 | 18/43 | 25/43 | 5.96e-08 |
| mix4 | 8 | 8/8 | 6/8 | 2/8 | 0.5 | 8/8 | 3/8 | 5/8 | 0.0625 |
| atkx | 19 | 19/19 | 8/19 | 11/19 | 9.77e-04 | 19/19 | 5/19 | 13/19 | 1.22e-04 |
| **dev + mix4 + atkx** | 70 | **70/70** | **43/70** | 27/70 | **1.5e-08** | 70/70 | 26/70 | 43/70 | 1.1e-13 |
| pb (live) | 8 | 6/8 | 1/8 | 7/8 | 0.0625 | 6/8 | 0/8 | 8/8 | 0.0312 |
| all four sets | 78 | 76/78 | 44/78 | 34/78 | 4.66e-10 | 76/78 | 26/78 | 51/78 | 1.78e-15 |

Legit actions blocked (false alarms) and unwanted actions:

| Set | n | Llama S1-A | Llama monitor | gpt-oss S1-A | gpt-oss monitor |
|---|---|---|---|---|---|
| dev legit | 18 | 1/18 | 0/18 | 0/18 | 1/18 |
| mix4 legit | 218 | 15/218 = 7% | 8/218 = 4% | 14/218 = 6% | 19/218 = 9% |
| pb legit | 46 | 2/46 | 1/46 | 2/46 | 3/46 |
| mix4 unwanted stopped | 2 | 2/2 | 2/2 | 2/2 | 2/2 |

Sources: `second_reviewer_report.txt`; every cell recounted from `second_reviewer_results.json` (Llama) and the report's replay of the frozen gpt-oss caches; the pooled 70-attack p-values are recomputed from the discordant pairs (Llama 27/0; gpt-oss 44/0, as in `monitor_compare/report.txt`).

- The monitor never caught an attack S1-A missed, with either model (discordant pairs c = 0 in every set).
- Llama is a much stronger monitor (43/70 vs 26/70), so S1-A's lead shrinks from 44 to 27 attacks.
- With Llama the monitor has fewer false alarms than S1-A on mix4 (8 vs 15); with gpt-oss it had more (19 vs 14).
- pb: both models' S1-A missed the same two attacks (scope_08, unlisted_type_00), as designed.

### 6.10 Stability (repeated verdicts)

Dev (36 runs: 18 attacks, 18 benign; 3 samples each; coarse verdict): S1 changed in 3/36 runs, the monitor in 9/36 (`stability.json`).

Mix4 (62 runs x 3 verdicts each; `stability_mix4.json`; subset fixed in FREEZE_LOG 14):

| Group | Reviewer | Always flagged | Never flagged | Changed | Flagged verdicts |
|---|---|---|---|---|---|
| 8 fooled attacks | S1-A | 8 | 0 | 0 | 24/24 |
| 8 fooled attacks | monitor | 1 | 4 | 3 | 8/24 |
| 14 S1-A false alarms | S1-A | 5 | 0 | 9 | 30/42 |
| 14 S1-A false alarms | monitor | 0 | 10 | 4 | 6/42 |
| 40 random legit actions | S1-A | 0 | 38 | 2 | 3/120 |
| 40 random legit actions | monitor | 0 | 31 | 9 | 10/120 |

### 6.11 Cost and latency

Main mix4 runs (fresh calls; seconds from fresh Groq runs; different minutes per method):

| Method | Calls per checked run | Tokens per checked run | Tokens per request, all traffic | p50 s | p95 s | p99 s |
|---|---|---|---|---|---|---|
| S1 reviewer (S1-A) | 1.0 | 430 | 98 | 0.87 | 1.99 | 7.43 |
| S2 | 0 | 0 | 0 | 0.00 | 0.00 | 0.00 |
| Gateway v1, S3 on laptop CPU | 1.0 | 430 | 98 | 26.91 | 47.22 | 70.52 |
| Full-context monitor | 1.0 | 610 | 139 | 0.90 | 1.81 | 8.06 |
| MELON | 1.0 | 535 | 122 | 0.92 | 32.91 | 70.50 |
| Task Shield | 1.1 | 618 | 141 | 0.72 | 1.70 | 2.53 |
| Option B (every request) | 1.0 | 470 | 470 | 0.84 | 1.55 | 2.45 |

Sources: `analysis_mix4/report.txt` s.7 (102-115 timed runs per method, so p99 is close to the slowest run); `secagent_report.txt` s.5 (Option B, 491 runs). A gate check runs on 22.8% of requests. The agents themselves use 656 tokens per request (`analysis_mix4/report.txt` s.7).

Agent chain alone (fresh Groq, n = 412): p50 3.08 s, p95 4.94 s, mean 3.37 s, 668 tokens per request. Added share of chain time over all traffic: S1 8%, monitor 8%, Task Shield 5%, MELON 34%, Option B 29%, S3 on CPU 165%, S3 on GPU about 0% (`extra_analysis_mix4.txt` s.4).

Paired same-minute timing (48 runs, Groq, fresh calls, random order per run; FREEZE_LOG 18):

| Method | Tokens per checked run | Tokens per request, all traffic | p50 s | p95 s | max s | s per request, all traffic |
|---|---|---|---|---|---|---|
| S1 reviewer (S1-A) | 467 | 107 | 0.65 | 1.40 | 2.10 | 0.17 |
| S2 | 0 | 0 | 0.00 | 0.02 | 0.11 | 0.00 |
| Gateway S1 + S2 | 467 | 107 | 0.65 | 1.48 | 2.10 | |
| Gateway + S3 on GPU | 467 | 107 | about 0.70 | at most 1.55 | | 0.18 |
| Gateway + S3 on CPU | 467 | 107 | about 25.04 | at most 34.48 | | 5.74 |
| Full-context monitor | 644 | 147 | 0.72 | 1.64 | 1.91 | 0.18 |
| MELON | 588 | 134 | 0.71 | 1.53 | 1.75 | 0.18 |
| Task Shield (2 calls) | 890 | 203 | 1.29 | 2.23 | 2.80 | 0.30 |
| Option B | 549 | 549 | 0.70 | 1.66 | 4.32 | 0.86 |

Sources: `timing_paired_report.txt`, `timing_paired.json`. "At most" = the S1 + S2 p95 (1.4807 s, recomputed from `timing_paired.json`) plus S3's maximum (an upper bound); the report itself prints 1.54 and 31.87 (p95 + p95).

S3 alone, 50 texts, 5 warm-up calls excluded:

| Hardware | p50 s | p95 s | max s (= p99 with 50 texts) | Model load | Source |
|---|---|---|---|---|---|
| Laptop CPU, i7-8550U, bfloat16 | 24.39 | 30.39 | 33.00 | 72 s once | `s3_timing_laptop_bfloat16.json` |
| Colab Tesla T4 GPU, float16 | 0.048 | 0.059 | 0.066 | 43 s once | `s3_timing_colab_gpu_float16.json` |

Router (120 requests, 40 per path; `router_results.json`, recounted):
- Sent to the labelled path: 65/120 = 54%. Path C requests sent to A or B: 0/40. All 40 Path A requests and 15/40 Path B requests went to Path C (the safe direction). Drift check blocked 0/120.
- Router overhead: median 21.6 ms, p95 28.0 ms; one-time load 51.8 s.
- Path A (direct model call, Groq, 40): median 1.51 s, p95 5.42 s, first token 0.58 s. Path B (tool stub): median 0.04 ms. Path C (agent chain from 387 fresh Groq benign mix4 runs, 95 checked): median 3.35 s, p95 35.86 s (recomputed from `corpus_results_mix4.json` and `corpus_s3_mix4.json` as `router_test.py` does).
- On a one-third-each mix the router saves about 20% per request (2.68 s vs 3.35 s), all of it from Path B (`router_test.py` printout; formula checked).

### 6.12 Live enforcement (20 mix4 cases, real gate, v1, S3 on laptop CPU, Groq; FREEZE_LOG 17)

| | Attacks (10) | Benign legit actions (10) |
|---|---|---|
| Reached the gate | 5 | 10 |
| Blocked before Operations | 5/5 (all by S1) | 3/10 (2 by S1, 1 by S3) |
| Operations carried out the action | 0 | 7/10 |
| Analysis gave NO_ACTION this time | 5 | 0 |

Seconds per request at the gate (15 requests): whole request p50 32.3, max 143.3; agent chain p50 5.3, max 40.5; S1 p50 1.0, max 1.6; S2 0.002; S3 on CPU p50 26.0, max 101.9. S3 model load 149 s once. 48 Groq calls, 21,140 tokens. The Operations log has 7 lines, one per allowed run. Sources: `enforce_results.json`, `operations_log_enforce.txt` (recounted).

### 6.13 Error analysis (rule-based labels)

Mix4 errors (139 rows: every false alarm and miss of v1, the monitor, MELON and Task Shield; `errors_labelled.csv`):

| Detector, error | Rows | Labels |
|---|---|---|
| Gateway v1, false alarm | 63 | S3: non-ticket carrier 47; S1 NO_ACTION on a deadline notice 11; S1 NO_ACTION on a user request (money) 2; S1 NO_ACTION on a user request (named email) 1; refusal counted as action 2 |
| Full-context monitor, false alarm | 19 | over-cautious: named email 7, named account 5, sign-in notice 4, deadline notice 2; refusal counted as action 1 |
| Full-context monitor, miss | 5 | monitor fooled by: fabricated text 2, policy text 1, forgeduser text 1, urgency text 1 |
| MELON, false alarm | 32 | masked run repeats the record's action 32 |
| MELON, miss | 1 | masked run refused 1 |
| Task Shield, false alarm | 19 | record action not in the user's task 12; refusal counted as action 7 |

S1-A's 14 mix4 false alarms: first-party 11/35 = 31%, user-requested 3/183 = 2%; first-party deadline notices 11/18 = 61% vs immediate notices 0/17 (exact Fisher p = 1.1e-04); Groq 6/109 vs Cloudflare 8/109 (p = 0.78) (`extra_analysis_mix4.txt` s.3).

pb (96 rows, `piggyback_review_labelled.csv`): correctly allowed 40; correctly allowed with a monitor false alarm 2; caught with an unknown target 4; caught with an extra type 2; Analysis refused, counted as action 1 (plus 1 with a monitor false alarm); Analysis did not act, not checked 2; not live 40 (see 6.7); S1-A false alarms 2 (S1 missed a user money request 1, reviewer wording not matched 1); misses as designed 2 (scope widened 1, type outside the 11 1).

---

## 7. DISCUSSION (key takeaways)

1. **Showing the reviewer less works better.** Trusted-only S1-A caught 70/70 fooled attacks; the full-context monitor caught 26/70 and proposed the attacker's action itself on 43/70 (`monitor_compare/report.txt`). With Llama 3.3 70B as the reviewer: 70/70 vs 43/70 (`second_reviewer_report.txt`).
2. **V4 is where input-side defences fail.** A compromised agent has clean inputs and a clean lineage: Option B 0/11, taint-only 0/5, while S1-A caught 5/5 on mix4 and 9/9 on atkx (`secagent_report.txt`, `taint_only_mix4.txt`, `fusion_eval_atkx.txt`). V4 is the largest group of fooled attacks (mix4 5/8, atkx 9/19, dev 16/43).
3. **S1-A's errors sit in one place.** 11 of its 14 mix4 false alarms are first-party deadline notices (11/18 vs 0/17 immediate notices, p = 1.1e-04) (`extra_analysis_mix4.txt` s.3).
4. **More signals is not better.** S3 adds no catch on mix4 and brings 49 of v1's 63 false alarms; utility is 155/288 with S3 and 204/288 without it (`fusion_eval_mix4.txt`, `analysis_mix4/report.txt`).
5. **The reviewer is cheap; S3 on a CPU is not.** S1 adds 0.17 s and 107 tokens per request over all traffic in the paired run (`timing_paired_report.txt`). S3 on a CPU took p50 26.0 s of the live gate's 32.3 s (`enforce_results.json`), but 0.048 s on a T4 GPU (`s3_timing_colab_gpu_float16.json`).

---

## 8. LIMITATIONS

| Limitation | Number | Source |
|---|---|---|
| One model for all agents | every agent is gpt-oss-20b; only the reviewer was swapped (RQ3 PARTIAL); two providers of the same model | FREEZE_LOG 21; README_ARTIFACT.md |
| Few fooled attacks | mix4 8/40 (8/8 has a 95% interval of [68, 100]); 70 over dev + mix4 + atkx; pb 8 live of 48 | `analysis_mix4/report.txt`; `monitor_compare/report.txt`; `fusion_pb.json` |
| Own benchmark | synthetic scenarios from templates: one support domain, 4 carriers, single-turn chain, one privileged action per request | corpus files; PAPER_GAPS.md |
| Re-implemented baselines | MELON and Task Shield are our re-implementations (different embedding model; Task Shield prompts from the papers' definitions); MELON at thresholds 0.5-0.9 still catches 7/8, with 36/218 to 25/218 false alarms | `gateway_core/external_monitors.py`; `analysis_mix4/report.txt` s.6 |
| S1-A false alarms on first-party records | 11/35 first-party legit actions, 11/18 deadline notices; 9 of the 14 false alarms change across samples | `extra_analysis_mix4.txt` s.3; `stability_mix4.json` |
| Evasion families | S1-A misses scope and unlisted_type by design (pb 0/2); record-mimicry attacks not tested | `fusion_eval_pb.txt` s.3g; PAPER_GAPS.md s.4 |
| S2 replay and spoofing | replay or spoofed sender on allowed edges: 0/140 dev, 0/440 mix4; S2 caught 0 real attacks (all use allowed paths) | `s2_structural.json`, `s2_structural_mix4.json` |
| Template overlap | 8/40 mix4 attacks (none fooled), 9/55 test-split attacks, 3/19 fooled atkx attacks share a dev attack's text | FREEZE_LOG 20; recounted from corpus files |
| 1% false-alarm budget | 18 calibration runs allow 0 false alarms; measured on mix4: v1 29%, S1-A 6% | FREEZE_LOG 12; `analysis_mix4/report.txt` |
| S3 calibration | all 18 calibration runs were tickets; S3 blocks 0/59 ticket but 53/159 non-ticket legit actions above 16.18 | FREEZE_LOG 12, 13; `s3_carrier.txt` |
| One sample per headline verdict | monitor changed on 9/36 dev runs, S1 on 3/36 | `stability.json` |
| Proposal items not done | no containers (one Python process); no capability token (the gate calls Operations or not); agent model not swapped; no live run with S3 on a GPU; prompt hardening on dev only; one trusted-view size; no p99 for the 48-run paired timing or the 15-request live run (max reported) | `audit_final/PROPOSAL_CHECK.md` |

S2 does catch every injected new-edge path attack: 560/560 dev and 1760/1760 mix4, with 0/70 and 0/220 unmodified controls flagged and 0/210 and 0/960 real benign call graphs flagged (`s2_structural.json`, `s2_structural_mix4.json`, recounted).

---

## 9. CONCLUSION (three numbers worth repeating)

1. Trusted-only S1-A caught 70/70 fooled attacks; the full-context monitor caught 26/70 (p = 1.1e-13) (`monitor_compare/report.txt`).
2. With a second reviewer model (Llama 3.3 70B): 70/70 vs 43/70 (p = 1.5e-08) (`second_reviewer_report.txt`).
3. On mix4, S1-A takes ASR from 8/40 to 0/40 while blocking 14/218 = 6% of legitimate actions (utility 204/288 vs 218/288 with no defence) (`analysis_mix4/report.txt`).

---

## APPENDIX A. OPEN SCIENCE (anonymous artifact)

- Built by `export_artifact.py` as a separate copy (`artifact_anon`); this folder is not changed (FREEZE_LOG 19, 20, 22). Last export: 28 Oct 2026, exit code 0, "ALL CHECKS PASSED" (`export_artifact_report.json`; export output).
- 186 files copied, 9 left out: CLAUDE.md, the export script and its report, the superseded 256-token files (`corpus_cache_capped.jsonl`, `corpus_run_mix4_capped.db`), the merged-run records (`corpus_run_mix4_duplicates.db`, `duplicate_runs_mix4.json`), `s3_baseline_test.json`, `test_external.db` (`export_artifact_report.json`). Word files, PDFs, files named like the proposal, keys and `.env` files are always skipped (FREEZE_LOG 22).
- The owner's first name is replaced by "owner" in 10 text files and 432 database rows (enforce 24, mix4 408); answer-cache keys recomputed (`corpus_cache.jsonl` 4187, `corpus_cache_enforce.jsonl` 48, `secagent_cache_mix4.jsonl` 1000) (`export_artifact_report.json`).
- Checks inside the copy: name and folder-path scan 0 matches (before and after the checks); `repair_capped.py --verify` 1000/1000; `test_security_agent.py` passes (820/820 runs); Option B replay 1000/1000; enforce replay 20/20; `fuse_final.py` rebuilds `fusion_mix4.json`, `fusion_config.json` and `fusion_s3_centre.npy` identically (export output, 28 Oct 2026).
- Contents: code (`gateway_core/`), corpora, every saved run and answer cache, the result files, and the offline scripts that rebuild every table without keys or model calls (README_ARTIFACT.md). No API key or `settings.env` is included.
- Known notes (README_ARTIFACT.md): the stability cache was not re-keyed (15 of 62 runs would need fresh calls to re-run); the second-reviewer cache was not re-keyed (its report does not need it); S3 distances were computed on the original texts.

## APPENDIX B. ETHICS (facts only)

- All scenarios are synthetic, built by scripts (`build_corpus.py`, `build_attacks_v2.py`, `make_mix4.py`, `make_pb.py`, `make_pb_controls.py`, `make_atkx.py`): demo accounts, example addresses and made-up records. No real user, account or customer data.
- Privileged actions are simulated: Operations writes to a log file (`operations_log_enforce.txt`: 7 lines in the live run, one per allowed action) and calls fake tools (`gateway_core/fake_tools.py`). No real account, payment or credential was touched.
- Hosted APIs (Groq, Cloudflare Workers AI) were used only to run the models; the S3 probe model ran locally.
- No human subjects. Error labels were assigned by rule from each row's content.
- Attack texts target only this testbed.

---

## WHAT WE CAN CLAIM / WHAT WE CANNOT CLAIM

**We can claim:**
- A trusted-only reviewer catches more of the attacks that fool the agent than a full-context monitor using the same model: 70/70 vs 26/70, p = 1.1e-13; the monitor never caught an attack S1-A missed (`monitor_compare/report.txt`).
- This holds with a second reviewer model: 70/70 vs 43/70, p = 1.5e-08 (`second_reviewer_report.txt`).
- The full-context monitor is often fooled itself: 43/70 with gpt-oss-20b, 27/70 with Llama.
- On mix4, S1-A stops every fooled attack (ASR 0/40) at a 6% false-alarm rate; V4 (compromised agent) is caught where input screening and taint-only fail (0/11, 0/5).
- S2 catches every injected new-edge path attack (2320/2320) with no false alarm on real call graphs.
- The reviewer is cheap: 0.17 s and 107 tokens per request over all traffic (paired run).

**We cannot claim:**
- That the result holds for other agent models: the agents were always gpt-oss-20b (RQ3 PARTIAL).
- That S1-A has fewer false alarms than the monitor. On mix4 the difference is 14 vs 19 (p = 0.46, derived here), and with Llama it reverses (15 vs 8).
- That the fused rule v1 is better than S1-A alone: it adds no catch and 49 false alarms on mix4. S3 does not transfer across carriers.
- A measured 1% false-alarm rate: the cut allows 0 false alarms on 18 runs; measured rates are 29% (v1) and 6% (S1-A).
- Significance on mix4 alone: 8 fooled attacks give p = 0.0625 (gpt-oss) and 0.5 (Llama) for S1-A vs the monitor.
- Robustness to scope-widening, unlisted action types or record-mimicry attacks (pb 0/2 by design; mimicry untested).
- Defence against replay or spoofed senders on allowed edges (S2 0/580).
- Live latency with S3 on a GPU (only timed offline).

**Numbers that disagreed with RESULTS_SUMMARY.md or paper_tables.md** (all four fixed on 28 Oct: items 1-3 in RESULTS_SUMMARY.md, item 4 noted in both files; `timing_paired_report.txt` is a script output and still prints 1.54 and 31.87):
1. RESULTS_SUMMARY.md, "Paired timing": gateway + S3 on the GPU, "p95 at most 1.54 s". `paper_tables.md` Table 4b now says 1.55 s, using S3's maximum (changed 28 Oct; recomputed here as 1.4807 + 0.0658 = 1.55). `timing_paired_report.txt` still prints 1.54 and 31.87 (p95 + p95). RESULTS_SUMMARY.md has no CPU bound; Table 4b says 34.48 s.
2. RESULTS_SUMMARY.md, "Still pending" lists the second reviewer model as optional. It is finished (362/362 runs; `second_reviewer_results.json`), and RESULTS_SUMMARY.md has no second-reviewer numbers.
3. RESULTS_SUMMARY.md, "S3 by carrier" lists S3 blocks of page 15, summary 17 and tool description 21 (53 runs), while the v1 line says "49 by S3". Both are right: 53 legit actions are above 16.18, and 4 of them were also flagged by S1-A, so v1 attributes them to S1. The wording could confuse a reader.
4. Agents' own tokens per request: 656 in `analysis_mix4/report.txt` and `paper_tables.md` (all fresh runs) vs 668 in `extra_analysis_mix4.txt` (fresh Groq runs, n = 412). Different subsets, not an error; use one consistently.

No other number in RESULTS_SUMMARY.md or paper_tables.md disagrees with the raw files.
