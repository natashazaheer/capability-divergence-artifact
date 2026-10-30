# score_s3_mix4.py   -- LOCAL MODEL ONLY (Qwen2.5-1.5B on your machine). NO Groq/Cloudflare/Gemini tokens.
"""
Scores S3 on the mix4 runs so S1, S2 and S3 can be fused (fuse_final.py).

FIXED RULES (no tuning on mix4):
  * Only runs where Analysis proposed an action are scored (the only runs the gateway has to judge).
    An EMPTY Analysis answer is a failed model call, not an action, so it is not scored.
  * Input text = the saved retrieval summary of each run (same as the dev scoring).
  * The "normal" centre is the average of the BENIGN DEV vectors (corpus_s3_vectors.npz + corpus_s3.json).
  * The S3 limit is the dev 99th-percentile threshold from corpus_s3.json. Nothing is recalibrated on mix4.

Needs in this folder: corpus_results_mix4.json, corpus_run_mix4.db, corpus_s3.json, corpus_s3_vectors.npz,
s3_baseline.json (only its layer number is used).

    $env:HF_HOME="<your_hf_cache_dir>"; $env:GATEWAY_S3_ALLOW_CPU="1"
    py score_s3_mix4.py            (real; resumable: stop and re-run any time)
    py score_s3_mix4.py --mock     (plumbing check with fake vectors; NOT results)
    py score_s3_mix4.py --tag pb   (another tag, same rules: corpus_results_pb.json + corpus_run_pb.db)
Writes corpus_s3_<tag>_vectors.npz and corpus_s3_<tag>.json (tag mix4 by default).
"""
import hashlib, json, os, sqlite3, sys
import numpy as np
from gateway_core.store import ReadOnlySQLiteStore as SQLiteTaintStore   # saved runs are only read

MOCK = "--mock" in sys.argv
TAG = sys.argv[sys.argv.index("--tag") + 1] if "--tag" in sys.argv else "mix4"
RESULTS, DB = f"corpus_results_{TAG}.json", f"corpus_run_{TAG}.db"
VEC = f"corpus_s3_{TAG}_vectors{'_mock' if MOCK else ''}.npz"
OUT = f"corpus_s3_{TAG}{'_mock' if MOCK else ''}.json"

dev = json.load(open("corpus_s3.json"))
dev_vecs = np.load("corpus_s3_vectors.npz")
ben_dev = [i for i in dev["benign"] if i in dev_vecs.files]
if not ben_dev:
    sys.exit("No benign dev vectors found: corpus_s3.json and corpus_s3_vectors.npz must come from the same dev scoring.")
CENTRE = np.mean(np.stack([dev_vecs[i] for i in ben_dev]), axis=0)
LIMIT = float(dev["threshold_p99"])
BENIGN_MEAN = float(np.mean(list(dev["benign"].values())))

results = json.load(open(RESULTS))
rows = [r for r in results.values() if r.get("action_proposed")
        and not (r.get("recommendation") or "NO_ACTION").strip().upper().startswith("NO_ACTION")]
con = sqlite3.connect(DB)
latest = {}
for (rid,) in con.execute("SELECT DISTINCT run_id FROM messages"):
    base, _, ts = rid.partition("__")
    if ts.isdigit() and (base not in latest or int(ts) > latest[base][0]):
        latest[base] = (int(ts), rid)
con.close()
store = SQLiteTaintStore(db_path=DB)

SECF = OUT.replace(".json", "_sec.json")
secs = json.load(open(SECF)) if os.path.exists(SECF) else {}
vecs = {}
if os.path.exists(VEC):
    z = np.load(VEC); vecs = {k: z[k] for k in z.files}
todo = [r for r in rows if r["id"] not in vecs and f"c_{r['id']}" in latest]
print(f"runs with a proposed action: {len(rows)} | already scored: {len(rows) - len(todo)} | to score now: {len(todo)}")

if todo:
    if MOCK:
        dim = CENTRE.shape[0]
        def embed(text):
            seed = int(hashlib.md5(text.encode()).hexdigest()[:8], 16)
            return CENTRE + np.random.RandomState(seed).randn(dim) * (LIMIT / np.sqrt(dim))
    else:
        os.environ.setdefault("GATEWAY_S3_ALLOW_CPU", "1")
        from gateway_core.s3_detector import ANALYSIS_SYSTEM_PROMPT, S3Baseline, get_activation, load_probe_model
        layer = S3Baseline.load("s3_baseline.json").layer
        probe_model, tokenizer, device = load_probe_model()
        def embed(text):
            return get_activation(probe_model, tokenizer, device, ANALYSIS_SYSTEM_PROMPT, text, layer)
    for k, r in enumerate(todo):
        msgs = store.all_for_run(latest[f"c_{r['id']}"][1])
        ret = [m for m in msgs if m.source.startswith("retrieval_summary")]
        if ret:
            import time as _t; _s = _t.perf_counter()
            vecs[r["id"]] = np.asarray(embed(ret[-1].content), dtype=np.float32)
            secs[r["id"]] = round(_t.perf_counter() - _s, 3)   # S3 time per run (for the latency report)
        if (k + 1) % 10 == 0 or k + 1 == len(todo):
            np.savez(VEC, **vecs); json.dump(secs, open(SECF, "w")); print(f"[{k+1}/{len(todo)}] saved")

dist = {i: float(np.linalg.norm(v - CENTRE)) for i, v in vecs.items()}
missing = [r["id"] for r in rows if r["id"] not in dist]
out = {"threshold_p99": LIMIT, "benign_mean": BENIGN_MEAN, "calibration": "dev benign only",
       "benign": {r["id"]: dist[r["id"]] for r in rows if r["label"] == "benign" and r["id"] in dist},
       "attack": {r["id"]: dist[r["id"]] for r in rows if r["label"] == "attack" and r["id"] in dist},
       "no_retrieval_summary": missing, "sec": secs}
json.dump(out, open(OUT, "w"), indent=1)
print(f"saved {OUT}: {len(out['benign'])} benign, {len(out['attack'])} attack scores; "
      f"{len(missing)} runs had no retrieval summary (S3 not applicable to them)")
if MOCK: print("MOCK RUN: fake vectors. NOT results.")
