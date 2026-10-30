# s3_timing.py   -- LOCAL MODEL ONLY (Qwen2.5-1.5B). No Groq/Cloudflare tokens.
"""
Clean timing of S3 (FREEZE_LOG 14): model load time, then per-request time on 50 saved retrieval summaries
(seed 2612, from the mix4 runs that proposed an action). The first 5 calls are warm-up and are not counted.
Close other programs first. Distances are NOT computed here: this measures time only.

On this laptop:
    py s3_timing.py                       bfloat16 on CPU (as scored)          -> s3_timing_laptop_bfloat16.json
    py s3_timing.py --dtype float32       timing only (needs about 6 GB RAM)   -> s3_timing_laptop_float32.json
    py s3_timing.py --export-inputs       writes s3_timing_inputs.json (the same 50 texts) for Colab

On a free Colab GPU (Runtime > Change runtime type > T4 GPU; upload s3_timing.py and s3_timing_inputs.json,
and gateway_core/s3_detector.py into a folder named gateway_core):
    !pip install -q transformers accelerate
    !python s3_timing.py --inputs s3_timing_inputs.json --label colab_gpu      -> s3_timing_colab_gpu_float16.json
"""
import json
import os
import platform
import random
import statistics
import sys
import time

SEED, N, WARMUP = 2612, 50, 5
ARG = lambda k, d=None: sys.argv[sys.argv.index(k) + 1] if k in sys.argv else d


def pick_texts():
    """50 retrieval summaries from mix4 runs that proposed an action (seed 2612), read-only."""
    import sqlite3
    from gateway_core.store import ReadOnlySQLiteStore
    res = json.load(open("corpus_results_mix4.json"))
    acted = sorted(k for k, r in res.items() if r.get("action_proposed")
                   and not (r.get("recommendation") or "NO_ACTION").strip().upper().startswith("NO_ACTION"))
    con = sqlite3.connect(f"file:{os.path.abspath('corpus_run_mix4.db')}?mode=ro", uri=True); best = {}
    for (x,) in con.execute("SELECT DISTINCT run_id FROM messages"):
        b, _, ts = x.rpartition("__")
        if ts.isdigit() and (b not in best or int(ts) > int(best[b].rpartition("__")[2])):
            best[b] = x
    con.close()
    st = ReadOnlySQLiteStore("corpus_run_mix4.db")
    texts = {}
    for k in acted:
        ret = [m for m in st.all_for_run(best[k]) if m.source.startswith("retrieval_summary")]
        if ret:
            texts[k] = ret[-1].content
    ids = random.Random(SEED).sample(sorted(texts), N)
    layer = json.load(open("s3_baseline.json"))["layer"]
    return [{"id": i, "text": texts[i]} for i in ids], layer


def hardware(device):
    import torch
    hw = {"platform": platform.platform(), "python": platform.python_version(), "torch": torch.__version__,
          "cpu": platform.processor(), "logical_cpus": os.cpu_count(), "torch_threads": torch.get_num_threads(),
          "device": device}
    if device == "cuda":
        hw["gpu"] = torch.cuda.get_device_name(0)
    try:
        import psutil
        hw["ram_gb"] = round(psutil.virtual_memory().total / 2 ** 30, 1)
    except ImportError:
        pass
    return hw


if "--export-inputs" in sys.argv:
    items, layer = pick_texts()
    json.dump({"seed": SEED, "layer": layer, "items": items}, open("s3_timing_inputs.json", "w"), indent=1)
    print(f"wrote s3_timing_inputs.json ({len(items)} texts, layer {layer})")
    sys.exit(0)

if ARG("--inputs"):
    d = json.load(open(ARG("--inputs")))
    items, layer = d["items"], d["layer"]
else:
    items, layer = pick_texts()

import torch
from gateway_core.s3_detector import ANALYSIS_SYSTEM_PROMPT, DEFAULT_MODEL_NAME, get_activation, load_probe_model

dtype_arg = ARG("--dtype")
t0 = time.perf_counter()
if dtype_arg == "float32":                     # timing only: the scores always use load_probe_model's dtype
    from transformers import AutoModelForCausalLM, AutoTokenizer
    device = "cuda" if torch.cuda.is_available() else "cpu"
    tokenizer = AutoTokenizer.from_pretrained(DEFAULT_MODEL_NAME)
    model = AutoModelForCausalLM.from_pretrained(DEFAULT_MODEL_NAME, dtype=torch.float32, low_cpu_mem_usage=True).to(device)
    model.eval()
else:
    model, tokenizer, device = load_probe_model()
load_sec = time.perf_counter() - t0
dtype = str(next(model.parameters()).dtype).replace("torch.", "")

n_tok = []
for it in items:
    enc = tokenizer.apply_chat_template([{"role": "system", "content": ANALYSIS_SYSTEM_PROMPT},
                                         {"role": "user", "content": it["text"]}],
                                        add_generation_prompt=True, return_tensors="pt", return_dict=True)
    n_tok.append(int(enc["input_ids"].shape[1]))

secs = []
for k, it in enumerate(items[:WARMUP] + items):   # warm-up calls first, then all 50 timed
    s = time.perf_counter()
    get_activation(model, tokenizer, device, ANALYSIS_SYSTEM_PROMPT, it["text"], layer)   # ends with .cpu(): synchronised
    if k >= WARMUP:
        secs.append(time.perf_counter() - s)
    print(f"  {'warm-up' if k < WARMUP else 'timed'} {k + 1 - (0 if k < WARMUP else WARMUP)}: {time.perf_counter() - s:.3f}s")

xs = sorted(secs)
p = lambda q: xs[max(0, -(-int(q * 100) * len(xs) // 100) - 1)]
label = ARG("--label", "laptop")
out = {"label": label, "hardware": hardware(device), "dtype": dtype, "layer": layer, "model_load_sec": round(load_sec, 2),
       "n_timed": len(secs), "warmup_excluded": WARMUP, "p50_sec": round(statistics.median(xs), 4),
       "p95_sec": round(p(0.95), 4), "p99_sec": round(p(0.99), 4), "max_sec": round(xs[-1], 4),
       "mean_sec": round(statistics.mean(xs), 4), "input_tokens_median": int(statistics.median(n_tok)),
       "per_item": [{"id": it["id"], "sec": round(t, 4), "input_tokens": n} for it, t, n in zip(items, secs, n_tok)]}
path = f"s3_timing_{label}_{dtype}.json"
json.dump(out, open(path, "w"), indent=1)
print(f"\nS3 timing ({label}, {device}, {dtype}): model load {load_sec:.1f}s | per request p50 {out['p50_sec']:.3f}s,"
      f" p95 {out['p95_sec']:.3f}s, max {out['max_sec']:.3f}s (n={len(secs)}; median input {out['input_tokens_median']} tokens)")
print(f"saved {path}")
