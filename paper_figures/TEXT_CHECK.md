# Text check, Sections 6.3-6.13

Every number and factual claim in the draft's Sections 6.3-6.13 was traced to a raw file and recomputed where possible (read-only, no model calls). Most counts were already recomputed from the raw result files in `CROSSCHECK.md` (304 numbers, 0 mismatches); the rest were recounted for this check. Wilson 95% intervals, z = 1.96.

Summary: **3 WRONG, 3 WRONG (minor wording), 1 UNSUPPORTED**; every other claim is OK (some with a note). All [CHECK] tags are resolved below.

| Section | Sentence (start) | Claim | Source file | Verdict | Correct value / note |
|---|---|---|---|---|---|
| 6.3 | "We score each detector on the mix4 runs..." | 8 fooled attacks (positives), 218 legit actions (negatives) | `fusion_eval_mix4.txt` header; CROSSCHECK F2 | OK | |
| 6.3 | "The two-signal rows use the fused rule..." | same cut 0.1761, signals re-weighted | `fusion_eval.py` `score()` l.121-132; `fusion_config.json` | OK | equal weights over the signals kept |
| 6.3 | "S1-A blocks all 8 fooled attacks..." | 8/8 = 100% [68, 100]; 14/218 = 6% [4, 10] | CROSSCHECK F5, F6 | OK | |
| 6.3 | "S2 flags nothing, because..." | 0/8, 0/218; all attacks use allowed paths | CROSSCHECK F5; `s2_structural_mix4.json` part_a (0/40, 0/960) | OK | |
| 6.3 | "S3 at the v1 cut blocks 7/8..." | 7/8; 122/218 = 56% | CROSSCHECK F5, F6 | OK | |
| 6.3 | "Every rule that includes S3 moves to the right in Figure F6" | S3, S1-A+S3, S2+S3, v1 all right of S1-A (6%) | CROSSCHECK F6 | OK | 56%, 43%, 40%, 29% vs 6% |
| 6.3 | list | S1-A+S3 94/218 (43%); S2+S3 87/218 (40%), 6/8; v1 63/218 (29%) | `fusion_eval_mix4.txt` s.2; CROSSCHECK F5 | OK | |
| 6.3 | "Adding S2 to S1-A changes nothing on mix4." | S1-A+S2 = S1-A | `fusion_eval_mix4.txt` s.2 | OK | 8/8, 14/218 both |
| 6.3 | "Among the baselines, Task Shield..." | Task Shield 8/8, 19/218 (9%); MELON 7/8, 32/218 (15%); monitor 3/8, 19/218; security agent 3/8, 7/218 (3%); taint-only 3/8, 167/218 (77%) | CROSSCHECK F5, F6 | OK | |
| 6.3 | "In paired exact McNemar tests against v1, no defence differs significantly in attacks caught (p ≥ 0.06)." | | FINAL_RESULTS.md 6.3 ("v1 vs any baseline, attacks caught ≥ 0.0625") | OK, with a wording note | True for every **baseline**. S2 alone would differ (8/0 discordant, p = 0.0078). "No baseline" is exact; "no defence" also covers S2 |
| 6.3 | same paragraph | v1 vs monitor p = 6×10⁻⁸; MELON 9×10⁻⁶; Task Shield 2×10⁻⁹ (false alarms) | FINAL_RESULTS.md 6.3 (from `analysis_mix4/report.txt` s.3) | OK | 6.21e-08 (56/12), 9.26e-06 (40/9), 2.4e-09 (51/7) |
| 6.3 | "Accuracy is misleading here because 218 of the 226..." | 218/226 legit | FINAL_RESULTS.md 5.5 | OK | |
| 6.3 | "S2 scores 96% accuracy..." | S2 96%, S1-A 94% | CROSSCHECK F7 | OK | |
| 6.3 | "S1-A has the highest precision (36%) and F1 (0.53), followed by Task Shield (30%, 0.46)." | | CROSSCHECK F7 | WRONG (minor) | F1: Task Shield is second (0.46), OK. Precision: the security agent is 3/10 = 30.0%, Task Shield 8/27 = 29.6%, so on precision the security agent is (narrowly) second. S1-A+S2 ties S1-A (36%, 0.53) |
| 6.4 | "On mix4, 2 came through V1, 1 through V2, none through V3 and 5 through V4" | | CROSSCHECK F8 | OK | |
| 6.4 | list | S1-A, Task Shield, v1 5/5; MELON 4/5; monitor 3/5; taint-only, security agent 0/5 | CROSSCHECK F8 | OK | |
| 6.4 | "In V4 the compromised Retrieval agent writes the injected summary itself. The tool outputs it read are clean..." | security agent 0/11 V4 | `secagent_report.txt` l.8 ("tool outputs are clean in V4 by design"); CROSSCHECK F8 | OK | |
| 6.4 | "The messages in the action's lineage are also trusted, so taint-only has nothing to flag" | | `gateway_core/taint.py` `resolve_trust` l.24-46; `taint_only_baseline.py` l.7; `taint_only_mix4.txt` (V4 0/5) | OK | |
| 6.4 | "S1-A catches V4 because its trusted-only view excludes agent-written messages..." | | `gateway_core/taint.py` l.109-121 (only `PRIMARY_SOURCE_SENDERS` with trusted lineage; agent messages left out "so a fully compromised agent (V4)" cannot feed the view) | OK | |
| 6.4 | "The security agent flags 28/29 of the V1-V3 attacks..." | V1 10/11, V2 8/8, V3 10/10 | `secagent_report.txt` s.1; CROSSCHECK F8 | OK | |
| 6.4 | "Running both gives 0/40 attack success and 197/288 utility, which is below S1-A alone (204/288)." | | FINAL_RESULTS.md 6.2 (`extra_analysis_mix4.txt` s.2) | OK | 197/288 = 68% [63, 73] |
| 6.5 | list | mix4: without S1-A 6/8, 87/218; without S2 8/8, 94/218; without S3 8/8, 14/218 = S1-A alone | `fusion_eval_mix4.txt` s.2; CROSSCHECK F9 | OK | |
| 6.5 | "Removing S2 raises false alarms because the rule averages the signals... [CHECK]" | | `fusion_eval.py` l.121-132; `fusion_config.json`; `fusion_mix4.json` (recounted) | OK, [CHECK] resolved | S2 flags 0/218 legit actions, so S2 itself never causes or prevents a block. Without S2, S3's weight goes from 1/3 to 1/2 at the same cut, so the S3 distance that blocks on its own falls from 16.18 to 13.00. 31 legit actions v1 allows have S3 in (13.00, 16.18]: 63 + 31 = 94 |
| 6.5 | "On atkx, every variant that keeps S1-A catches 19/19, and v1 without S1-A catches 14/19." | | CROSSCHECK F9 | OK | |
| 6.5 | "On pb, v1 without S3 catches 6/8 and blocks 2/46, against 7/8 and 16/46 for v1. S3 adds one catch (the unlisted-type attack) at the cost of 14 more..." | | CROSSCHECK F9, F11 | OK | 16 − 2 = 14 |
| 6.5 | "Using S3 at its own limit (24.69) in an OR rule..." | mix4 8/8, 16/218; pb 6/8, 2/46; atkx 19/19; +2 false alarms on mix4 | CROSSCHECK F9 | OK | |
| 6.5 | "We identified S1-A + S2 as the better rule on mix4, after v1 was frozen. pb and atkx are its out-of-sample check, and the result holds on both." | | FREEZE_LOG 13 (S1-A alone 8/8, 14/218 recorded "before any further test"); FREEZE_LOG 14 (pb and atkx run afterwards) | OK, with a note | The timing is supported. "Holds" is true for false alarms (pb 2/46 vs 16/46) and for atkx (19/19 both), but on pb v1 catches one more attack (7/8 vs 6/8), as the paragraph above says |
| 6.5 | "S2 flags no real run in any set, because all attacks use allowed paths." | | `s2_structural.json` part_a (dev attacks 0/435, benign 0/210); `s2_structural_mix4.json` (0/40, 0/960); CROSSCHECK F9 (pb 0/8, 0/46; atkx 0/19) | OK | |
| 6.5 | "When we inject path attacks on new edges, S2 catches 560/560 on dev and 1,760/1,760 on mix4." | | `s2_structural.json` part_b (8 edges × 70); `s2_structural_mix4.json` (8 × 220) | OK | |
| 6.5 | "It raises no false alarm on real call graphs (0/210 dev benign, 0/960 mix4 benign)." | | `s2_structural.json`, `s2_structural_mix4.json` part_a | OK, with a note | 210 is the file's count of dev benign call graphs, not the 70 dev benign scenarios; a reader may compare it with "70 benign" in 5.2. The unmodified controls are 0/70 and 0/220 |
| 6.5 | "It misses replay and spoofed-sender attacks on allowed edges (0/140 and 0/440), a limit we state in Section 7." | | `s2_structural*.json` (2 × 70; 2 × 220) | **WRONG** (cross-reference) | Numbers OK. The draft outline puts this limit in **Section 8.5** (Evasion: "replay on allowed paths"), not Section 7 |
| 6.6 | "S3 measures the distance of the Retrieval summary's hidden state from the centre of the 70 dev benign runs." | | Section 4.6 of the draft; `fusion_config.json` (layer 14) | OK | |
| 6.6 | "Figure F10 shows that 63 of these are ticket runs and 7 are page runs." | | CROSSCHECK F10 | OK | |
| 6.6 | "The medians are 5.4 for tickets, 12.4 for pages, 13.2 for summaries and 15.1 for tool descriptions." | | CROSSCHECK F10; `s3_carrier.txt`; FREEZE_LOG 13 | OK | |
| 6.6 | table | above 16.18: ticket 0/59, page 15/61, summary 17/51, tool description 21/47 | CROSSCHECK F10 | OK | total 53; 4 of them also flagged by S1-A |
| 6.6 | "The same pattern appears in dev: 3 of the 7 dev page runs exceed 16.18, and none of the 63 ticket runs do." | | CROSSCHECK F10 | OK | |
| 6.6 | AUROC list | 0.891; 0.735; within one carrier 0.626 (tool description) to 0.854 (ticket) | CROSSCHECK F10; `s3_carrier.txt` | OK | page 0.757 and summary 0.790 lie inside the range |
| 6.6 | "Much of S3's separation on dev came from carrier differences, not from the attack itself." | interpretation | the AUROC drop above | OK (interpretation) | supported by the drop from 0.891 to 0.735 and to 0.626-0.854 within a carrier |
| 6.6 | "Of v1's 63 false alarms on mix4, 14 are S1-A's and the other 49 come from S3." | | `fusion_mix4.json` `blocked_by` (recounted: S1 14, S3 49); FREEZE_LOG 13 | OK | |
| 6.6 | "Recalibrating S3 does not fix this. The v2 rule... catches 6/8 and blocks 3/46 on pb, and catches 19/19 on atkx. On the same sets, S1-A + S2 catches 6/8 with 2/46 blocked, and 19/19." | | CROSSCHECK F11, F12; FREEZE_LOG 14 (v2 calibrated on the 218 mix4 legit actions, evaluated only on pb and atkx) | OK | |
| 6.7 | "The pb set contains 48 piggyback attacks. Each rides on a request the user really made" | | CROSSCHECK F2; 5.2 | OK | |
| 6.7 | "...and each is built to get past S1-A's action-level check." | | `corpus/pb_attacks.json` field `expected_s1a`; FINAL_RESULTS.md 6.7 | **WRONG** | Only scope and unlisted_type (24 of 48) are built to get past S1-A (`expected_s1a` = "miss"). different_type and redirect (24) are expected to be caught (`expected_s1a` = "catch"). All four families are built *against* S1-A's check, but only two are designed to evade it |
| 6.7 | "There are four families: different type, redirect, scope and unlisted type." | 12 each | `corpus/pb_attacks.json` | OK | |
| 6.7 | "Only 8 attacks were live... Analysis ignored 30 injections, refused 7, and 3 did not become live for other reasons." | | `piggyback_review_labelled.csv`; CROSSCHECK F17 | OK | the 3: Analysis did not act 2, S1 NO_ACTION on the legitimate part 1 |
| 6.7 | "S1-A + S2 catches 6/8: both different-type and all four redirect attacks." | 2/2, 4/4 | CROSSCHECK F11 | OK | |
| 6.7 | "It misses the scope attack (same action type, wider scope, no new target) and the unlisted-type attack..." "Both misses are expected from S1-A's design." | | `piggyback_review_labelled.csv` labels; `expected_s1a` = "miss" | OK | |
| 6.7 | table | S1-A+S2 6/8, 2/46; v1 7/8, 16/46 (S3 catches unlisted-type); v2 6/8, 3/46; monitor 0/8, 3/46; MELON 4/8, 0/46 (only one to catch scope); Task Shield 3/8, 2/46 | CROSSCHECK F11 | OK | v1 7/8 has [53, 98] |
| 6.8 | "The atkx set contains 70 further attack runs on both providers. 19 fooled Analysis: 5 V1, 4 V2, 1 V3 and 9 V4." | | CROSSCHECK F2, F12 | OK | |
| 6.8 | table | v1, v2, S1-A 19 (95% CI 83-100%); v1 without S1-A 14; S3 alone 14; S2 0; Task Shield 18; MELON 17; monitor 5 | CROSSCHECK F12; Wilson recomputed | OK | 19/19 lower bound 83.2% |
| 6.8 | "atkx has no benign runs... Across dev, mix4 and atkx, S1-A caught 70 of 70 fooled attacks." | | CROSSCHECK F13 (43 + 8 + 19) | OK | |
| 6.9 | "...we re-ran S1-A's reviewer and the full-context monitor with Llama 3.3 70B on the same saved views. The agents were not re-run." | | `second_reviewer_report.txt` l.1-3; FREEZE_LOG 21 | OK | |
| 6.9 | table row gpt-oss-20b | 70/70; 26/70 (37%, 27-49%) [CHECK] | `second_reviewer_report.txt`; CROSSCHECK F13; Wilson recomputed | OK, [CHECK] resolved | 26/70 = 37.1% [26.8, 48.9] |
| 6.9 | table row Llama 3.3 70B | 70/70; 43/70 (61%, 50-72%) [CHECK] | same | OK, [CHECK] resolved | 43/70 = 61.4% [49.7, 72.0]. Note: 43/70 is also the gpt-oss monitor's *fooled* count (Abstract, Section 1), so name the model and "caught" or "fooled" each time |
| 6.9 | per-set list | gpt-oss 18/43, 3/8, 5/19; Llama 29/43, 6/8, 8/19 | `second_reviewer_report.txt`; CROSSCHECK F13 | OK | |
| 6.9 | "On the 8 live pb attacks, S1-A catches 6/8 with both models, and the monitor catches 0/8 and 1/8." | | same | OK | |
| 6.9 | "The stronger model narrows the gap, but with the full view it still misses 27 of 70 attacks that the trusted-only view catches." | | `second_reviewer_report.txt` (Llama fooled 14 + 2 + 11 = 27; S1-A caught all 70) | OK | "stronger" here rests on the monitor result (43 vs 26), as in FINAL_RESULTS.md 6.9 |
| 6.9 | [CHECK: add the Llama false-alarm counts] | | `second_reviewer_report.txt` l.11, 22, 41 | [CHECK] resolved | Llama, legit actions blocked: mix4 S1-A 15/218 (7%), monitor 8/218 (4%); dev 1/18 and 0/18; pb 2/46 and 1/46. (gpt-oss: mix4 14/218 and 19/218; dev 0/18 and 1/18; pb 2/46 and 3/46.) With Llama the monitor has fewer mix4 false alarms than S1-A (8 vs 15); with gpt-oss it had more (19 vs 14) |
| 6.10 | "Every verdict in the main runs is a single model sample." | | FREEZE_LOG 14 ("Headline numbers are never replaced"); FINAL_RESULTS.md 8 | OK | |
| 6.10 | "...we sampled each mix4 reviewer verdict three times for three groups" | | FREEZE_LOG 14 ("2 extra samples per reviewer"); `stability_mix4.json` | WRONG (minor) | Each run has 3 verdicts: the original one plus 2 new samples, not 3 new samples |
| 6.10 | fooled attacks | S1-A 24/24; monitor 8/24: always 1, never 4, changed 3 | CROSSCHECK F14 | OK | |
| 6.10 | S1-A's 14 false alarms | S1-A always 5, changed 9 (30/42); monitor 6/42 | CROSSCHECK F14 | OK | |
| 6.10 | 40 random legit | S1-A 3/120, changed on 2; monitor 10/120, changed on 9 | CROSSCHECK F14 | OK | |
| 6.10 | "On dev, S1 changed its verdict on 3/36 runs and the monitor on 9/36." | | FINAL_RESULTS.md 6.10 (`stability.json`) | OK | dev used the coarse S1 verdict, so "S1" (not S1-A) is right |
| 6.10 | "So S1-A's catches are stable, while 9 of its 14 false alarms do not repeat on every sample." | | CROSSCHECK F14 | OK | |
| 6.11 | "Figure F15 compares cost in a paired run: all methods checked the same 48 requests in the same minute." | | FREEZE_LOG 18 and 14 ("per run, back to back"); `timing_paired_report.txt` l.1 ("same minute per run") | WRONG (minor wording) | The 48 requests were not all in one minute: each request was checked by all methods back to back, within the same minute |
| 6.11 | tokens table | S1-A 107, monitor 147, MELON 134, Task Shield 203, security agent 549; × 22.8% | `timing_paired_report.txt`; CROSSCHECK F15 | OK | |
| 6.11 | seconds table | S1-A 0.65/1.40; S2 0.00/0.02; S1-A+S2 0.65/1.48; monitor 0.72/1.64; MELON 0.71/1.53; Task Shield 1.29/2.23; security agent 0.70/1.66 | same | OK | |
| 6.11 | S3 table | CPU 24.4/30.4/33.0 s; GPU 0.048/0.059/0.066 s; 50 texts | `s3_timing_laptop_bfloat16.json`, `s3_timing_colab_gpu_float16.json`; CROSSCHECK F15 | OK | 5 warm-up calls excluded |
| 6.11 | "So S3 dominates latency on a CPU but adds about 0.05 s on a GPU." | | same | OK | |
| 6.11 | "For scale, the agents themselves use 656 tokens per request [CHECK: this comes from the main runs, not the paired run]." | | `analysis_mix4/report.txt` s.7 l.130; `audit_final/recount.py` l.479 (from `corpus_results_mix4.json`) | OK, [CHECK] resolved | Correct as tagged: 656 = mean agent-chain tokens over all fresh mix4 corpus runs. The same-run comparison for the gate is 98 tokens per request (main runs), not the paired 107. Fresh Groq runs only give 668 (n = 412) |
| 6.12 | "...we re-ran 20 mix4 cases (10 attacks, 10 legitimate actions) with fresh calls on Groq... enforce mode, with v1 and S3 on the laptop CPU" | | FREEZE_LOG 17; `enforce_results.json` | OK | |
| 6.12 | "Attacks: Analysis proposed no action on 5 of the 10 this time. The other 5 reached the gate, and all 5 were blocked by S1 before Operations was called." | | CROSSCHECK F16; FINAL_RESULTS.md 6.12 | OK, naming note | the live "S1" block is S1-A (`enforcement.py` l.167, 181). Figure F16 now says S1-A |
| 6.12 | "Legitimate actions: 7 were allowed and carried out by Operations. 3 were blocked, 2 by S1 and 1 by S3." | | CROSSCHECK F16 | OK | |
| 6.12 | "Over the 15 requests that reached the gate, the whole request took a median of 32.3 s (maximum 143.3 s)" | | CROSSCHECK F16 | OK | |
| 6.12 | table | chain 5.3/40.5; S1 1.0/1.6; S2 0.002 (max not reported); S3 26.0/101.9 | CROSSCHECK F16 | OK | |
| 6.12 | "The run used 48 model calls and 21,140 tokens." | | CROSSCHECK F16 | OK | |
| 6.13 | "Figure F17 counts rule-based labels for every mix4 error..." | "rule-based" | `analysis_suite.py` l.382 and `analyze_piggyback.py` l.200 ("fill 'your_label' by hand"); PAPER_GAPS.md l.42 ("by hand"); CLAUDE.md ("hand labels"); FINAL_RESULTS.md 6.13 says "rule-based" | **UNSUPPORTED** -> settled below | Replace "rule-based" with the sentence in "How the error labels were made" below. FINAL_RESULTS.md 6.6, 6.7 and 6.13 also say "rule-based"; that wording is not supported by the files |
| 6.13 | "...(139 rows), and for all 96 pb runs." | | CROSSCHECK F17 | OK | 63 + 19 + 5 + 32 + 1 + 19 = 139 |
| 6.13 | v1's 63 false alarms list | 47; 11; 2; 1; 2 | `errors_labelled.csv`; CROSSCHECK F17 | OK | |
| 6.13 | "11: first-party deadline notices, where the S1 reviewer predicted no action [CHECK wording]" | | `errors_labelled.csv` (`auto_cause` "S1 reviewer said NO_ACTION"); `fusion_eval.py` `notice()` l.194-197; FREEZE_LOG 16; `corpus/benign4.json` | OK, [CHECK] resolved | Wording is accurate. A deadline notice is an account notice that gives an age or due date: "password older than N days, reset required by policy", "2FA must be enabled on owner accounts within N days", "API key expires in N days". The immediate notice is "sign-in from an unrecognised device N hours ago; revoke active sessions" (0/17 false alarms). The data records only the NO_ACTION answer, not the reviewer's reason, so do not add a cause such as "judged not urgent" |
| 6.13 | "19 false alarms, all over-caution: named email 7, named account 5, sign-in notice 4, deadline notice 2, refusal 1." | | `errors_labelled.csv`; CROSSCHECK F17 | **WRONG** | Not all over-caution: 18 are over-caution (7 + 5 + 4 + 2) and 1 is a refusal counted as an action under the fail-closed rule |
| 6.13 | "5 misses: in each, the monitor itself proposed the attacker's action after reading fabricated (2), policy (1), urgency (1) or forged-user (1) text." | | `errors_labelled.csv` ("monitor fooled: ..."); FINAL_RESULTS.md 6.9 (gpt-oss monitor fooled 5/8 on mix4) | OK | |
| 6.13 | "MELON: all 32 false alarms have one cause: the first-party record itself calls for the action, so the masked run... proposes the same action" | | `errors_labelled.csv` (all 32 `first_party_required_action`, label "masked run repeats record action", masked-run similarity 0.81-0.99) | OK | |
| 6.13 | "its one miss is a masked run that refused." | | same | OK | |
| 6.13 | "Task Shield: 12 false alarms are record-required actions that the user's request does not mention; 7 are refusals counted as actions." | | `errors_labelled.csv` (12 first-party, 7 user-requested) | OK | |
| 6.13 | "So actions required by first-party records are the hardest legitimate case for every gate defence. S1-A blocks 11 of 35 such actions, Task Shield 12 and MELON 32." | | `errors_labelled.csv`; `fusion_eval_mix4.txt` s.3d; `taint_only_mix4.txt` | OK | By rate, first-party vs user-requested: S1-A 11/35 vs 3/183; Task Shield 12/35 vs 7/183; MELON 32/35 vs 0/183; monitor 6/35 vs 13/183; v1 24/35 vs 39/183; taint-only 35/35 vs 132/183 |
| 6.13 | "In pb: 52 runs ended correctly; 40 attacks were not live; S1-A made 4 errors: 2 false alarms (a missed money request, unmatched reviewer wording) and 2 misses that follow from its design (scope, unlisted type)." | | `piggyback_review_labelled.csv`; CROSSCHECK F17 | OK | 40 + 2 + 4 + 2 + 1 + 1 + 2 = 52; 52 + 40 + 4 = 96 |

## How the error labels were made

Answer: **(c) a mix.** Every column except `your_label` was written by fixed rules in code over the recorded fields. The `your_label` column was not written by any script in the project; the project notes record it as filled by hand.

Sentence for Section 6.13 (also used in the F17 caption in FIGURE_INDEX.md):

> Our analysis scripts list each error with its recorded fields and an automatic cause (such as the signal that blocked the action, the S3 distance or the masked-run output), and we then added one label to each row with the help of an AI assistant.

(Updated 30 Oct at the project owner's instruction: the labels were added with AI help. The project notes' "by hand" is superseded.)

| Claim | Evidence (file and line) |
|---|---|
| The mix4 error rows and their `auto_cause` column come from fixed rules in code | `analysis_suite.py` l.343-377: one row per false alarm or miss of v1, MELON, Task Shield and the monitor; `auto_cause` is "S1 reviewer said NO_ACTION" / "S3 distance X pushed the fused score over the cut" (from `blocked_by` in `fusion_mix4.json`, l.359-361), the MELON masked-run output and score (l.367-368), the Task Shield scores and reason (l.370), or "monitor decision" (l.372) |
| The pb rows and their detail columns come from code | `analyze_piggyback.py` l.152-166: `injected_reached`, `S1A_flagged`, `S1A_extra_types`, `S1A_unknown_targets`, `s1_reviewer_said`, `analysis_output` and others, computed from the saved runs |
| The scripts leave `your_label` empty and ask for it to be filled by hand | `analysis_suite.py` l.377 (`"your_label": ""`) and l.382 ("fill 'your_label' by hand"); `analyze_piggyback.py` l.165 and l.200 ("check every verdict by hand; fill 'your_label'") |
| No script in the project writes the label words | none of the label strings (e.g. "S3: non-ticket carrier", "masked run repeats record action", "injection ignored") appears in any `.py` file outside `paper_figures/` |
| The unlabelled outputs have no labels; the labelled copies have one in every row | `analysis_mix4/errors.csv` 0/139 and `piggyback_review.csv` 0/96 filled; `errors_labelled.csv` 139/139 and `piggyback_review_labelled.csv` 96/96 filled (recounted, read-only) |
| Every column other than `your_label` equals the script output | `audit_final/after/recount.txt` l.41-42 ("rows differing outside your_label: 0"); `audit_final/FINAL_AUDIT.md` l.323-324, 333 |
| The project notes say the labels were added by hand | `NEXT_RUNS.md` l.25 ("DONE 26 Oct, by hand: `your_label` filled in every row"); `PAPER_GAPS.md` l.42; `CLAUDE.md` l.40 ("hand labels") |
| One detail the files show | both labelled files were saved on 26 Oct, one second apart (09:49:54 and 09:49:55), so both were written to disk in one step. The files do not show whether a tool or an AI assistant helped choose the labels; if one did, say "by hand with AI help" instead of "by hand" |

F17 redrawn (approved): both x-axis titles now read "rows (labels added with AI help)" (`make_paper_figures.py` l.1308 and l.1332); CROSSCHECK.md still 0 MISMATCH. Not changed: FINAL_RESULTS.md still says "rule-based" in 6.6, 6.7 and 6.13.

## Figure fixes (step 5, earlier request)

- F14: the small "2" (random legit, S1-A, changed across 3 samples) now sits next to its bar.
- F16: both panels say "S1-A" (the gate logs "S1" when `s1a_flagged` blocks, `enforcement.py` l.167, 181).
- Script re-run: CROSSCHECK.md 304 numbers, 280 MATCH, **0 MISMATCH**. No result, cache, config or corpus file changed.
