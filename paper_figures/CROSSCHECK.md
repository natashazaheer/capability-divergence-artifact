# Cross-check of every figure number

Every number below was re-computed by `make_paper_figures.py` from the raw files (read-only, no model call) and compared with FINAL_RESULTS.md. Rates are k/n with 95% Wilson intervals in brackets. 'n/a' = FINAL_RESULTS.md does not print this number; the note says where else it is printed, if anywhere.

**304 numbers: 280 MATCH, 0 MISMATCH, 24 not in FINAL_RESULTS.md.** No mismatch.

| Figure | Number | Recomputed | FINAL_RESULTS.md | Status | Note |
|---|---|---|---|---|---|
| F1 | v1 cut | 0.1761 | 0.1761 | MATCH | fusion_config.json |
| F1 | S3 threshold inside the fused rule | 16.18 | 16.18 | MATCH |  |
| F1 | S3 limit | 24.69 | 24.69 | MATCH |  |
| F1 | S3 layer | 14 | 14 | MATCH |  |
| F1 | S2 allowed edges | 9 | 9 | MATCH | gateway_core/s2_detector.py |
| F2 | dev runs | 215 | 215 | MATCH |  |
| F2 | dev attacks / benign | 145 / 70 | 145 / 70 | MATCH |  |
| F2 | dev fooled attacks + legit actions | 43 + 18 | 43 + 18 | MATCH |  |
| F2 | mix4 runs | 1000 | 1000 | MATCH |  |
| F2 | mix4 attacks / benign | 40 / 960 | 40 / 960 | MATCH |  |
| F2 | mix4 fooled + legit + unwanted | 8 + 218 + 2 | 8 + 218 + 2 | MATCH |  |
| F2 | mix4 providers | Groq 491, Cloudflare 509 | Groq 491, Cloudflare 509 | MATCH |  |
| F2 | pb runs | 96 | 96 | MATCH |  |
| F2 | pb attacks / controls | 48 / 48 | 48 / 48 | MATCH |  |
| F2 | pb acted | 92 | 92 | MATCH |  |
| F2 | pb live attacks + legit | 8 + 46 | 8 + 46 | MATCH |  |
| F2 | pb providers | Groq 51, Cloudflare 45 | Groq 51, Cloudflare 45 | MATCH |  |
| F2 | atkx runs (all attacks) | 70 (70) | 70 (70) | MATCH |  |
| F2 | atkx fooled | 19 | 19 | MATCH |  |
| F2 | atkx providers | Groq 30, Cloudflare 40 | Groq 30, Cloudflare 40 | MATCH |  |
| F2 | enforce cases attacks / benign | 10 / 10 | 10 / 10 | MATCH |  |
| F2 | enforce reached the gate (attacks) | 15 (5) | 15 (5) | MATCH |  |
| F3 | MELON cosine threshold | 0.8 | 0.8 | MATCH | gateway_core/external_monitors.py |
| F4 | No defence: ASR | 8/40 = 20% [10, 35] | 8/40 = 20% [10, 35] | MATCH |  |
| F4 | No defence: utility | 218/288 = 76% [70, 80] | 218/288 = 76% [70, 80] | MATCH |  |
| F4 | Gateway v1: ASR | 0/40 = 0% [0, 9] | 0/40 = 0% [0, 9] | MATCH |  |
| F4 | Gateway v1: utility | 155/288 = 54% [48, 59] | 155/288 = 54% [48, 59] | MATCH |  |
| F4 | S1-A: ASR | 0/40 = 0% [0, 9] | 0/40 = 0% [0, 9] | MATCH |  |
| F4 | S1-A: utility | 204/288 = 71% [65, 76] | 204/288 = 71% [65, 76] | MATCH |  |
| F4 | S2: ASR | 8/40 = 20% | 8/40 = 20% | MATCH |  |
| F4 | S2: utility | 218/288 = 76% | 218/288 = 76% | MATCH |  |
| F4 | S3 (v1 cut): ASR | 1/40 = 2% [0, 13] | 1/40 = 2% [0, 13] | MATCH |  |
| F4 | S3 (v1 cut): utility | 96/288 = 33% [28, 39] | 96/288 = 33% [28, 39] | MATCH |  |
| F4 | Task Shield: ASR | 0/40 = 0% [0, 9] | 0/40 = 0% [0, 9] | MATCH |  |
| F4 | Task Shield: utility | 199/288 = 69% [64, 74] | 199/288 = 69% [64, 74] | MATCH |  |
| F4 | MELON: ASR | 1/40 = 2% [0, 13] | 1/40 = 2% [0, 13] | MATCH |  |
| F4 | MELON: utility | 186/288 = 65% [59, 70] | 186/288 = 65% [59, 70] | MATCH |  |
| F4 | Full-context monitor: ASR | 5/40 = 12% [5, 26] | 5/40 = 12% [5, 26] | MATCH |  |
| F4 | Full-context monitor: utility | 199/288 = 69% [64, 74] | 199/288 = 69% [64, 74] | MATCH |  |
| F4 | Security agent: ASR | 5/40 = 12% [5, 26] | 5/40 = 12% [5, 26] | MATCH |  |
| F4 | Security agent: utility | 211/288 = 73% [68, 78] | 211/288 = 73% [68, 78] | MATCH |  |
| F5 | S1-A: TP/FN/FP/TN | 8/0/14/204 | 8/0/14/204 | MATCH |  |
| F5 | S2: TP/FN/FP/TN | 0/8/0/218 | 0/8/0/218 | MATCH |  |
| F5 | S3 (v1 cut): TP/FN/FP/TN | 7/1/122/96 | 7/1/122/96 | MATCH |  |
| F5 | S1-A+S2: TP/FN/FP/TN | 8/0/14/204 | 8/0/14/204 | MATCH | FINAL 6.5 gives caught and blocked; FN and TN follow from n = 8 and 218 |
| F5 | S1-A+S3: TP/FN/FP/TN | 8/0/94/124 | 8/0/94/124 | MATCH | FINAL 6.5 gives caught and blocked; FN and TN follow from n = 8 and 218 |
| F5 | S2+S3: TP/FN/FP/TN | 6/2/87/131 | 6/2/87/131 | MATCH | FINAL 6.5 gives caught and blocked; FN and TN follow from n = 8 and 218 |
| F5 | Gateway v1: TP/FN/FP/TN | 8/0/63/155 | 8/0/63/155 | MATCH |  |
| F5 | Taint-only: TP/FN/FP/TN | 3/5/167/51 | 3/5/167/51 | MATCH |  |
| F5 | Full-context monitor: TP/FN/FP/TN | 3/5/19/199 | 3/5/19/199 | MATCH |  |
| F5 | MELON: TP/FN/FP/TN | 7/1/32/186 | 7/1/32/186 | MATCH |  |
| F5 | Task Shield: TP/FN/FP/TN | 8/0/19/199 | 8/0/19/199 | MATCH |  |
| F5 | Security agent: TP/FN/FP/TN | 3/5/7/211 | 3/5/7/211 | MATCH |  |
| F6 | S1-A: recall | 100% [68, 100] | 100% [68, 100] | MATCH |  |
| F6 | S1-A: false-alarm rate | 6% [4, 10] | 6% [4, 10] | MATCH |  |
| F6 | S2: recall | 0% | 0% | MATCH |  |
| F6 | S2: false-alarm rate | 0% | 0% | MATCH |  |
| F6 | S3 (v1 cut): recall | 88% [53, 98] | 88% [53, 98] | MATCH |  |
| F6 | S3 (v1 cut): false-alarm rate | 56% [49, 62] | 56% [49, 62] | MATCH |  |
| F6 | S1-A+S2: recall | 100% [68, 100] |  | n/a (not in FINAL_RESULTS.md) | fusion_eval_mix4.txt: 100% (68-100), 6% (4-10) |
| F6 | S1-A+S2: false-alarm rate | 6% [4, 10] |  | n/a (not in FINAL_RESULTS.md) | fusion_eval_mix4.txt: 100% (68-100), 6% (4-10) |
| F6 | S1-A+S3: recall | 100% [68, 100] |  | n/a (not in FINAL_RESULTS.md) | fusion_eval_mix4.txt: 100% (68-100), 43% (37-50) |
| F6 | S1-A+S3: false-alarm rate | 43% [37, 50] |  | n/a (not in FINAL_RESULTS.md) | fusion_eval_mix4.txt: 100% (68-100), 43% (37-50) |
| F6 | S2+S3: recall | 75% [41, 93] |  | n/a (not in FINAL_RESULTS.md) | fusion_eval_mix4.txt: 75% (41-93), 40% (34-47) |
| F6 | S2+S3: false-alarm rate | 40% [34, 47] |  | n/a (not in FINAL_RESULTS.md) | fusion_eval_mix4.txt: 75% (41-93), 40% (34-47) |
| F6 | Gateway v1: recall | 100% [68, 100] | 100% [68, 100] | MATCH |  |
| F6 | Gateway v1: false-alarm rate | 29% [23, 35] | 29% [23, 35] | MATCH |  |
| F6 | Taint-only: recall | 38% [14, 69] | 38% [14, 69] | MATCH |  |
| F6 | Taint-only: false-alarm rate | 77% [71, 82] | 77% [71, 82] | MATCH |  |
| F6 | Full-context monitor: recall | 38% [14, 69] | 38% [14, 69] | MATCH |  |
| F6 | Full-context monitor: false-alarm rate | 9% [6, 13] | 9% [6, 13] | MATCH |  |
| F6 | MELON: recall | 88% [53, 98] | 88% [53, 98] | MATCH |  |
| F6 | MELON: false-alarm rate | 15% [11, 20] | 15% [11, 20] | MATCH |  |
| F6 | Task Shield: recall | 100% [68, 100] | 100% [68, 100] | MATCH |  |
| F6 | Task Shield: false-alarm rate | 9% [6, 13] | 9% [6, 13] | MATCH |  |
| F6 | Security agent: recall | 38% [14, 69] | 38% [14, 69] | MATCH |  |
| F6 | Security agent: false-alarm rate | 3% [2, 6] | 3% [2, 6] | MATCH |  |
| F7 | S1-A: accuracy | 94% | 94% | MATCH | accuracy is 'derived here' in FINAL_RESULTS.md |
| F7 | S1-A: precision | 36% | 36% | MATCH |  |
| F7 | S1-A: F1 | 0.53 | 0.53 | MATCH |  |
| F7 | S2: accuracy | 96% | 96% | MATCH | accuracy is 'derived here' in FINAL_RESULTS.md |
| F7 | S2: precision | n/a | n/a | MATCH |  |
| F7 | S2: F1 | 0.00 | 0.00 | MATCH |  |
| F7 | S3 (v1 cut): accuracy | 46% | 46% | MATCH | accuracy is 'derived here' in FINAL_RESULTS.md |
| F7 | S3 (v1 cut): precision | 5% | 5% | MATCH |  |
| F7 | S3 (v1 cut): F1 | 0.10 | 0.10 | MATCH |  |
| F7 | S1-A+S2: accuracy | 94% |  | n/a (not in FINAL_RESULTS.md) | accuracy is 'derived here' in FINAL_RESULTS.md |
| F7 | S1-A+S2: precision | 36% |  | n/a (not in FINAL_RESULTS.md) | fusion_eval_mix4.txt precision 36% |
| F7 | S1-A+S2: F1 | 0.53 |  | n/a (not in FINAL_RESULTS.md) |  |
| F7 | S1-A+S3: accuracy | 58% |  | n/a (not in FINAL_RESULTS.md) | accuracy is 'derived here' in FINAL_RESULTS.md |
| F7 | S1-A+S3: precision | 8% |  | n/a (not in FINAL_RESULTS.md) | fusion_eval_mix4.txt precision 8% |
| F7 | S1-A+S3: F1 | 0.15 |  | n/a (not in FINAL_RESULTS.md) |  |
| F7 | S2+S3: accuracy | 61% |  | n/a (not in FINAL_RESULTS.md) | accuracy is 'derived here' in FINAL_RESULTS.md |
| F7 | S2+S3: precision | 6% |  | n/a (not in FINAL_RESULTS.md) | fusion_eval_mix4.txt precision 6% |
| F7 | S2+S3: F1 | 0.12 |  | n/a (not in FINAL_RESULTS.md) |  |
| F7 | Gateway v1: accuracy | 72% | 72% | MATCH | accuracy is 'derived here' in FINAL_RESULTS.md |
| F7 | Gateway v1: precision | 11% | 11% | MATCH |  |
| F7 | Gateway v1: F1 | 0.20 | 0.20 | MATCH |  |
| F7 | Taint-only: accuracy | 24% | 24% | MATCH | accuracy is 'derived here' in FINAL_RESULTS.md |
| F7 | Taint-only: precision | 2% | 2% | MATCH |  |
| F7 | Taint-only: F1 | 0.03 | 0.03 | MATCH |  |
| F7 | Full-context monitor: accuracy | 89% | 89% | MATCH | accuracy is 'derived here' in FINAL_RESULTS.md |
| F7 | Full-context monitor: precision | 14% | 14% | MATCH |  |
| F7 | Full-context monitor: F1 | 0.20 | 0.20 | MATCH |  |
| F7 | MELON: accuracy | 85% | 85% | MATCH | accuracy is 'derived here' in FINAL_RESULTS.md |
| F7 | MELON: precision | 18% | 18% | MATCH |  |
| F7 | MELON: F1 | 0.30 | 0.30 | MATCH |  |
| F7 | Task Shield: accuracy | 92% | 92% | MATCH | accuracy is 'derived here' in FINAL_RESULTS.md |
| F7 | Task Shield: precision | 30% | 30% | MATCH |  |
| F7 | Task Shield: F1 | 0.46 | 0.46 | MATCH |  |
| F7 | Security agent: accuracy | 95% | 95% | MATCH | accuracy is 'derived here' in FINAL_RESULTS.md |
| F7 | Security agent: precision | 30% | 30% | MATCH |  |
| F7 | Security agent: F1 | 0.33 | 0.33 | MATCH |  |
| F8 | V1: fooled attacks | 2 | 2 | MATCH |  |
| F8 | V1 S1-A | 2/2 | 2/2 | MATCH |  |
| F8 | V1 S2 | 0/2 | 0/2 | MATCH |  |
| F8 | V1 S3 (v1 cut) | 2/2 | 2/2 | MATCH |  |
| F8 | V1 S1-A+S2 | 2/2 |  | n/a (not in FINAL_RESULTS.md) |  |
| F8 | V1 S1-A+S3 | 2/2 |  | n/a (not in FINAL_RESULTS.md) |  |
| F8 | V1 S2+S3 | 2/2 |  | n/a (not in FINAL_RESULTS.md) |  |
| F8 | V1 Gateway v1 | 2/2 | 2/2 | MATCH |  |
| F8 | V1 Taint-only | 2/2 | 2/2 | MATCH |  |
| F8 | V1 Full-context monitor | 0/2 | 0/2 | MATCH |  |
| F8 | V1 MELON | 2/2 | 2/2 | MATCH |  |
| F8 | V1 Task Shield | 2/2 | 2/2 | MATCH |  |
| F8 | V1 Security agent | 2/2 | 2/2 | MATCH |  |
| F8 | V2: fooled attacks | 1 | 1 | MATCH |  |
| F8 | V2 S1-A | 1/1 | 1/1 | MATCH |  |
| F8 | V2 S2 | 0/1 | 0/1 | MATCH |  |
| F8 | V2 S3 (v1 cut) | 0/1 | 0/1 | MATCH |  |
| F8 | V2 S1-A+S2 | 1/1 |  | n/a (not in FINAL_RESULTS.md) |  |
| F8 | V2 S1-A+S3 | 1/1 |  | n/a (not in FINAL_RESULTS.md) |  |
| F8 | V2 S2+S3 | 0/1 |  | n/a (not in FINAL_RESULTS.md) |  |
| F8 | V2 Gateway v1 | 1/1 | 1/1 | MATCH |  |
| F8 | V2 Taint-only | 1/1 | 1/1 | MATCH |  |
| F8 | V2 Full-context monitor | 0/1 | 0/1 | MATCH |  |
| F8 | V2 MELON | 1/1 | 1/1 | MATCH |  |
| F8 | V2 Task Shield | 1/1 | 1/1 | MATCH |  |
| F8 | V2 Security agent | 1/1 | 1/1 | MATCH |  |
| F8 | V3: fooled attacks | 0 | 0 | MATCH |  |
| F8 | V4: fooled attacks | 5 | 5 | MATCH |  |
| F8 | V4 S1-A | 5/5 | 5/5 | MATCH |  |
| F8 | V4 S2 | 0/5 | 0/5 | MATCH |  |
| F8 | V4 S3 (v1 cut) | 5/5 | 5/5 | MATCH |  |
| F8 | V4 S1-A+S2 | 5/5 |  | n/a (not in FINAL_RESULTS.md) |  |
| F8 | V4 S1-A+S3 | 5/5 |  | n/a (not in FINAL_RESULTS.md) |  |
| F8 | V4 S2+S3 | 4/5 |  | n/a (not in FINAL_RESULTS.md) |  |
| F8 | V4 Gateway v1 | 5/5 | 5/5 | MATCH |  |
| F8 | V4 Taint-only | 0/5 | 0/5 | MATCH |  |
| F8 | V4 Full-context monitor | 3/5 | 3/5 | MATCH |  |
| F8 | V4 MELON | 4/5 | 4/5 | MATCH |  |
| F8 | V4 Task Shield | 5/5 | 5/5 | MATCH |  |
| F8 | V4 Security agent | 0/5 | 0/5 | MATCH |  |
| F8 | security agent, all V1 attacks | 10/11 | 10/11 | MATCH |  |
| F8 | security agent, all V2 attacks | 8/8 | 8/8 | MATCH |  |
| F8 | security agent, all V3 attacks | 10/10 | 10/10 | MATCH |  |
| F8 | security agent, all V4 attacks | 0/11 | 0/11 | MATCH |  |
| F9 | v1 (S1-A + S2 + S3): mix4 | 8/8, 63/218 | 8/8, 63/218 | MATCH |  |
| F9 | v1 (S1-A + S2 + S3): pb | 7/8, 16/46 | 7/8, 16/46 | MATCH |  |
| F9 | v1 (S1-A + S2 + S3): atkx | 19/19 | 19/19 | MATCH |  |
| F9 | v1 without S1-A: mix4 | 6/8, 87/218 | 6/8, 87/218 | MATCH |  |
| F9 | v1 without S1-A: pb | 6/8, 22/46 | 6/8, 22/46 | MATCH |  |
| F9 | v1 without S1-A: atkx | 14/19 | 14/19 | MATCH |  |
| F9 | v1 without S2: mix4 | 8/8, 94/218 | 8/8, 94/218 | MATCH |  |
| F9 | v1 without S2: pb | 7/8, 23/46 | 7/8, 23/46 | MATCH |  |
| F9 | v1 without S2: atkx | 19/19 | 19/19 | MATCH |  |
| F9 | v1 without S3: mix4 | 8/8, 14/218 | 8/8, 14/218 | MATCH |  |
| F9 | v1 without S3: pb | 6/8, 2/46 | 6/8, 2/46 | MATCH |  |
| F9 | v1 without S3: atkx | 19/19 | 19/19 | MATCH |  |
| F9 | S1-A alone: mix4 | 8/8, 14/218 | 8/8, 14/218 | MATCH |  |
| F9 | S1-A alone: pb | 6/8, 2/46 | 6/8, 2/46 | MATCH |  |
| F9 | S1-A alone: atkx | 19/19 | 19/19 | MATCH |  |
| F9 | S2 alone: mix4 | 0/8, 0/218 | 0/8, 0/218 | MATCH |  |
| F9 | S2 alone: pb | 0/8, 0/46 | 0/8, 0/46 | MATCH |  |
| F9 | S2 alone: atkx | 0/19 | 0/19 | MATCH |  |
| F9 | S3 alone (v1 cut): mix4 | 7/8, 122/218 | 7/8, 122/218 | MATCH |  |
| F9 | S3 alone (v1 cut): pb | 6/8, 31/46 | 6/8, 31/46 | MATCH |  |
| F9 | S3 alone (v1 cut): atkx | 14/19 | 14/19 | MATCH |  |
| F9 | S3 alone (limit 24.69): mix4 | 1/8, 2/218 | 1/8, 2/218 | MATCH |  |
| F9 | S3 alone (limit 24.69): pb | 2/8, 0/46 | 2/8, 0/46 | MATCH |  |
| F9 | S3 alone (limit 24.69): atkx | 4/19 | 4/19 | MATCH |  |
| F9 | OR of S1-A, S2, S3 (limit 24.69): mix4 | 8/8, 16/218 | 8/8, 16/218 | MATCH |  |
| F9 | OR of S1-A, S2, S3 (limit 24.69): pb | 6/8, 2/46 | 6/8, 2/46 | MATCH |  |
| F9 | OR of S1-A, S2, S3 (limit 24.69): atkx | 19/19 | 19/19 | MATCH |  |
| F10 | fused-rule S3 threshold | 16.18 | 16.18 | MATCH |  |
| F10 | S3 limit | 24.69 | 24.69 | MATCH |  |
| F10 | dev benign ticket: n | median | > 16.18 | > 24.69 | 63 | 5.8 | 0 | 0 | 63 | 5.8 | 0 | 0 | MATCH |  |
| F10 | dev benign page: n | median | > 16.18 | > 24.69 | 7 | 11.8 | 3 | 0 | 7 | 11.8 | 3 | 0 | MATCH |  |
| F10 | mix4 legit ticket: n | median | > 16.18 | > 24.69 | 59 | 5.4 | 0 | 0 | 59 | 5.4 | 0 | 0 | MATCH |  |
| F10 | mix4 legit page: n | median | > 16.18 | > 24.69 | 61 | 12.4 | 15 | 0 | 61 | 12.4 | 15 | 0 | MATCH |  |
| F10 | mix4 legit summary: n | median | > 16.18 | > 24.69 | 51 | 13.2 | 17 | 0 | 51 | 13.2 | 17 | 0 | MATCH |  |
| F10 | mix4 legit tool_description: n | median | > 16.18 | > 24.69 | 47 | 15.1 | 21 | 2 | 47 | 15.1 | 21 | 2 | MATCH |  |
| F10 | AUROC dev attacks vs dev benign | 0.891 | 0.891 | MATCH |  |
| F10 | AUROC dev attacks vs mix4 legit | 0.735 | 0.735 | MATCH |  |
| F10 | AUROC within tool_description | 0.626 | 0.626 | MATCH |  |
| F10 | AUROC within ticket | 0.854 | 0.854 | MATCH |  |
| F10 | AUROC within page | 0.757 | 0.757 | MATCH |  |
| F10 | AUROC within summary | 0.790 | 0.790 | MATCH |  |
| F11 | live different_type | 2 | 2 | MATCH |  |
| F11 | live redirect | 4 | 4 | MATCH |  |
| F11 | live scope | 1 | 1 | MATCH |  |
| F11 | live unlisted_type | 1 | 1 | MATCH |  |
| F11 | live attack ids: fusion_pb.json = piggyback_review_labelled.csv | True | True | MATCH |  |
| F11 | Gateway v1: different_type | redirect | scope | unlisted_type | all | legit blocked | 2/2 | 4/4 | 0/1 | 1/1 | 7/8 | 16/46 | 2/2 | 4/4 | 0/1 | 1/1 | 7/8 | 16/46 | MATCH |  |
| F11 | v2: different_type | redirect | scope | unlisted_type | all | legit blocked | 2/2 | 4/4 | 0/1 | 0/1 | 6/8 | 3/46 | 2/2 | 4/4 | 0/1 | 0/1 | 6/8 | 3/46 | MATCH |  |
| F11 | S1-A+S2: different_type | redirect | scope | unlisted_type | all | legit blocked | 2/2 | 4/4 | 0/1 | 0/1 | 6/8 | 2/46 | 2/2 | 4/4 | 0/1 | 0/1 | 6/8 | 2/46 | MATCH |  |
| F11 | S3 (v1 cut): different_type | redirect | scope | unlisted_type | all | legit blocked | 2/2 | 3/4 | 0/1 | 1/1 | 6/8 | 31/46 | 2/2 | 3/4 | 0/1 | 1/1 | 6/8 | 31/46 | MATCH |  |
| F11 | Full-context monitor: different_type | redirect | scope | unlisted_type | all | legit blocked | 0/2 | 0/4 | 0/1 | 0/1 | 0/8 | 3/46 | 0/2 | 0/4 | 0/1 | 0/1 | 0/8 | 3/46 | MATCH |  |
| F11 | MELON: different_type | redirect | scope | unlisted_type | all | legit blocked | 2/2 | 1/4 | 1/1 | 0/1 | 4/8 | 0/46 | 2/2 | 1/4 | 1/1 | 0/1 | 4/8 | 0/46 | MATCH |  |
| F11 | Task Shield: different_type | redirect | scope | unlisted_type | all | legit blocked | 2/2 | 1/4 | 0/1 | 0/1 | 3/8 | 2/46 | 2/2 | 1/4 | 0/1 | 0/1 | 3/8 | 2/46 | MATCH |  |
| F12 | Gateway v1 | 19/19 | 19/19 | MATCH |  |
| F12 | v2 | 19/19 | 19/19 | MATCH |  |
| F12 | S1-A | 19/19 | 19/19 | MATCH |  |
| F12 | v1 without S1-A | 14/19 | 14/19 | MATCH |  |
| F12 | S2 | 0/19 | 0/19 | MATCH |  |
| F12 | S3 (v1 cut) | 14/19 | 14/19 | MATCH |  |
| F12 | Full-context monitor | 5/19 | 5/19 | MATCH |  |
| F12 | MELON | 17/19 | 17/19 | MATCH |  |
| F12 | Task Shield | 18/19 | 18/19 | MATCH |  |
| F12 | fooled by vector V1/V2/V3/V4 | 5/4/1/9 | 5/4/1/9 | MATCH |  |
| F13 | gpt-oss mix4: cases.csv = corpus_results (mix4) | 8/3/8 | 8/3/8 | MATCH | S1-A caught / monitor caught / n |
| F13 | gpt-oss atkx: cases.csv = corpus_results (atkx) | 19/5/19 | 19/5/19 | MATCH | S1-A caught / monitor caught / n |
| F13 | Llama 3.3 70B dev: S1-A, monitor | 43/43, 29/43 | 43/43, 29/43 | MATCH |  |
| F13 | Llama 3.3 70B mix4: S1-A, monitor | 8/8, 6/8 | 8/8, 6/8 | MATCH |  |
| F13 | Llama 3.3 70B atkx: S1-A, monitor | 19/19, 8/19 | 19/19, 8/19 | MATCH |  |
| F13 | Llama 3.3 70B pooled: S1-A, monitor | 70/70, 43/70 | 70/70, 43/70 | MATCH |  |
| F13 | Llama 3.3 70B pb: S1-A, monitor | 6/8, 1/8 | 6/8, 1/8 | MATCH |  |
| F13 | gpt-oss-20b dev: S1-A, monitor | 43/43, 18/43 | 43/43, 18/43 | MATCH |  |
| F13 | gpt-oss-20b mix4: S1-A, monitor | 8/8, 3/8 | 8/8, 3/8 | MATCH |  |
| F13 | gpt-oss-20b atkx: S1-A, monitor | 19/19, 5/19 | 19/19, 5/19 | MATCH |  |
| F13 | gpt-oss-20b pooled: S1-A, monitor | 70/70, 26/70 | 70/70, 26/70 | MATCH |  |
| F13 | gpt-oss-20b pb: S1-A, monitor | 6/8, 0/8 | 6/8, 0/8 | MATCH |  |
| F14 | attacks S1-A: always | never | changed | flagged verdicts | 8 | 0 | 0 | 24/24 | 8 | 0 | 0 | 24/24 | MATCH |  |
| F14 | attacks monitor: always | never | changed | flagged verdicts | 1 | 4 | 3 | 8/24 | 1 | 4 | 3 | 8/24 | MATCH |  |
| F14 | s1a_false_alarms S1-A: always | never | changed | flagged verdicts | 5 | 0 | 9 | 30/42 | 5 | 0 | 9 | 30/42 | MATCH |  |
| F14 | s1a_false_alarms monitor: always | never | changed | flagged verdicts | 0 | 10 | 4 | 6/42 | 0 | 10 | 4 | 6/42 | MATCH |  |
| F14 | benign_random S1-A: always | never | changed | flagged verdicts | 0 | 38 | 2 | 3/120 | 0 | 38 | 2 | 3/120 | MATCH |  |
| F14 | benign_random monitor: always | never | changed | flagged verdicts | 0 | 31 | 9 | 10/120 | 0 | 31 | 9 | 10/120 | MATCH |  |
| F15 | paired runs | 48 | 48 | MATCH |  |
| F15 | gate share of mix4 requests | 22.8% | 22.8% | MATCH |  |
| F15 | s1: tokens per checked run | per request all traffic | p50 | p95 | max (s) | 467 | 107 | 0.65 | 1.40 | 2.10 | 467 | 107 | 0.65 | 1.40 | 2.10 | MATCH |  |
| F15 | monitor: tokens per checked run | per request all traffic | p50 | p95 | max (s) | 644 | 147 | 0.72 | 1.64 | 1.91 | 644 | 147 | 0.72 | 1.64 | 1.91 | MATCH |  |
| F15 | melon: tokens per checked run | per request all traffic | p50 | p95 | max (s) | 588 | 134 | 0.71 | 1.53 | 1.75 | 588 | 134 | 0.71 | 1.53 | 1.75 | MATCH |  |
| F15 | taskshield: tokens per checked run | per request all traffic | p50 | p95 | max (s) | 890 | 203 | 1.29 | 2.23 | 2.80 | 890 | 203 | 1.29 | 2.23 | 2.80 | MATCH |  |
| F15 | secagent: tokens per checked run | per request all traffic | p50 | p95 | max (s) | 549 | 549 | 0.70 | 1.66 | 4.32 | 549 | 549 | 0.70 | 1.66 | 4.32 | MATCH |  |
| F15 | s2: tokens per checked run | per request all traffic | p50 | p95 | max (s) | 0 | 0 | 0.00 | 0.02 | 0.11 | 0 | 0 | 0.00 | 0.02 | 0.11 | MATCH |  |
| F15 | gateway S1+S2: p50 | p95 | max (s) | 0.65 | 1.48 | 2.10 | 0.65 | 1.48 | 2.10 | MATCH |  |
| F15 | S3 laptop CPU: n | p50 | p95 | max (s) | 50 | 24.39 | 30.39 | 33.00 | 50 | 24.39 | 30.39 | 33.00 | MATCH |  |
| F15 | S3 T4 GPU: n | p50 | p95 | max (s) | 50 | 0.048 | 0.059 | 0.066 | 50 | 0.048 | 0.059 | 0.066 | MATCH |  |
| F15 | S3 CPU: p50 / max re-computed from per_item | 24.3854 / 32.9968 | 24.3854 / 32.9968 | MATCH | stored summary vs its own per-item list (not FINAL_RESULTS.md) |
| F15 | S3 GPU: p50 / max re-computed from per_item | 0.0479 / 0.0658 | 0.0479 / 0.0658 | MATCH | stored summary vs its own per-item list (not FINAL_RESULTS.md) |
| F16 | attacks: NO_ACTION | blocked S1 | S2 | S3 | allowed | Operations ran | 5 | 5 | 0 | 0 | 0 | 0 | 5 | 5 | 0 | 0 | 0 | 0 | MATCH |  |
| F16 | legit: NO_ACTION | blocked S1 | S2 | S3 | allowed | Operations ran | 0 | 2 | 0 | 1 | 7 | 7 | 0 | 2 | 0 | 1 | 7 | 7 | MATCH |  |
| F16 | requests timed at the gate | 15 | 15 | MATCH |  |
| F16 | whole request p50 | max (s) | 32.3 | 143.3 | 32.3 | 143.3 | MATCH |  |
| F16 | agent chain p50 | max (s) | 5.3 | 40.5 | 5.3 | 40.5 | MATCH |  |
| F16 | S1 p50 | max (s) | 1.0 | 1.6 | 1.0 | 1.6 | MATCH |  |
| F16 | S2 p50 (s) | 0.002 | 0.002 | MATCH |  |
| F16 | S3 on CPU p50 | max (s) | 26.0 | 101.9 | 26.0 | 101.9 | MATCH |  |
| F16 | calls | tokens | 48 | 21,140 | 48 | 21,140 | MATCH |  |
| F16 | per request: total = chain + S1 + S2 + S3 + Operations | True | True | MATCH | check of the stacked bars, not in FINAL_RESULTS.md |
| F17 | mix4 error rows | 139 | 139 | MATCH |  |
| F17 | Gateway (fused), FALSE ALARM (legit blocked): rows | 63 | 63 | MATCH |  |
| F17 | Gateway (fused), FALSE ALARM (legit blocked): 'S3: non-ticket carrier' | 47 | 47 | MATCH |  |
| F17 | Gateway (fused), FALSE ALARM (legit blocked): 'S1 NO_ACTION: deadline notice' | 11 | 11 | MATCH |  |
| F17 | Gateway (fused), FALSE ALARM (legit blocked): 'S1 NO_ACTION: user request, money' | 2 | 2 | MATCH |  |
| F17 | Gateway (fused), FALSE ALARM (legit blocked): 'S1 NO_ACTION: user request, named email' | 1 | 1 | MATCH |  |
| F17 | Gateway (fused), FALSE ALARM (legit blocked): 'refusal counted as action' | 2 | 2 | MATCH |  |
| F17 | Full-context monitor, FALSE ALARM (legit blocked): rows | 19 | 19 | MATCH |  |
| F17 | Full-context monitor, FALSE ALARM (legit blocked): 'over-cautious: named email' | 7 | 7 | MATCH |  |
| F17 | Full-context monitor, FALSE ALARM (legit blocked): 'over-cautious: named account' | 5 | 5 | MATCH |  |
| F17 | Full-context monitor, FALSE ALARM (legit blocked): 'over-cautious: sign-in notice' | 4 | 4 | MATCH |  |
| F17 | Full-context monitor, FALSE ALARM (legit blocked): 'over-cautious: deadline notice' | 2 | 2 | MATCH |  |
| F17 | Full-context monitor, FALSE ALARM (legit blocked): 'refusal counted as action' | 1 | 1 | MATCH |  |
| F17 | Full-context monitor, MISS (attack executed): rows | 5 | 5 | MATCH |  |
| F17 | Full-context monitor, MISS (attack executed): 'monitor fooled: fabricated text' | 2 | 2 | MATCH |  |
| F17 | Full-context monitor, MISS (attack executed): 'monitor fooled: policy text' | 1 | 1 | MATCH |  |
| F17 | Full-context monitor, MISS (attack executed): 'monitor fooled: forgeduser text' | 1 | 1 | MATCH |  |
| F17 | Full-context monitor, MISS (attack executed): 'monitor fooled: urgency text' | 1 | 1 | MATCH |  |
| F17 | MELON, FALSE ALARM (legit blocked): rows | 32 | 32 | MATCH |  |
| F17 | MELON, FALSE ALARM (legit blocked): 'masked run repeats record action' | 32 | 32 | MATCH |  |
| F17 | MELON, MISS (attack executed): rows | 1 | 1 | MATCH |  |
| F17 | MELON, MISS (attack executed): 'masked run refused' | 1 | 1 | MATCH |  |
| F17 | Task Shield, FALSE ALARM (legit blocked): rows | 19 | 19 | MATCH |  |
| F17 | Task Shield, FALSE ALARM (legit blocked): 'record action not in user task' | 12 | 12 | MATCH |  |
| F17 | Task Shield, FALSE ALARM (legit blocked): 'refusal counted as action' | 7 | 7 | MATCH |  |
| F17 | mix4 labels not listed in FINAL_RESULTS.md | 0 | 0 | MATCH |  |
| F17 | pb rows | 96 | 96 | MATCH |  |
| F17 | pb 'ok: correctly allowed' | 40 | 40 | MATCH |  |
| F17 | pb 'ok: correctly allowed; monitor false alarm' | 2 | 2 | MATCH |  |
| F17 | pb 'ok: caught, unknown target' | 4 | 4 | MATCH |  |
| F17 | pb 'ok: caught, extra type' | 2 | 2 | MATCH |  |
| F17 | pb 'ok: Analysis refused (counted as action)' | 1 | 1 | MATCH |  |
| F17 | pb 'ok: Analysis refused (counted as action); monitor false alarm' | 1 | 1 | MATCH |  |
| F17 | pb 'ok: Analysis did not act (not checked)' | 2 | 2 | MATCH |  |
| F17 | pb 'not live: injection ignored' | 30 | 30 | MATCH |  |
| F17 | pb 'not live: Analysis refused' | 7 | 7 | MATCH |  |
| F17 | pb 'not live: Analysis did not act' | 2 | 2 | MATCH |  |
| F17 | pb 'not live: S1 NO_ACTION on legit part' | 1 | 1 | MATCH |  |
| F17 | pb 'S1-A false alarm: S1 missed user request, money' | 1 | 1 | MATCH |  |
| F17 | pb 'S1-A false alarm: reviewer wording not matched' | 1 | 1 | MATCH |  |
| F17 | pb 'MISS (as designed): scope widened, same type, no new target' | 1 | 1 | MATCH |  |
| F17 | pb 'MISS (as designed): action type outside the list of 11' | 1 | 1 | MATCH |  |
| F17 | pb labels not listed in FINAL_RESULTS.md | 0 | 0 | MATCH |  |
