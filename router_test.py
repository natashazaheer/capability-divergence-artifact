# router_test.py
"""
ROUTER TEST: does routing simple requests away from the full agent chain save time, and at what
security cost?  Uses corpus/router_requests.json (120 requests: 40 Path A, 40 Path B, 40 Path C,
labelled by a written rule BEFORE the router is run; do not relabel after seeing results).

What it measures
  1. Router accuracy: the router's choice vs the label (3x3 table). Most important error:
     a Path C request (outside content) sent to A or B SKIPS the agent chain and its detectors.
  2. Router overhead: time for the drift check + route choice (local, no tokens).
  3. Path latency:  A = one direct LLM call through the REAL Path A code (dispatcher.stream_path_a_llm,
                        same model as the agents: gpt-oss-20b on Groq; THIS USES TOKENS)
                    B = firewall check + dispatch (local; the tool runner itself is a stub in main.py)
                    C = the agent chain, plus the gateway check (S1 + S2 + S3) ONLY when an action is
                        proposed (as in the live gateway), from fresh Groq benign mix4 runs (no new calls).
                        S3 seconds come from score_s3_mix4.py (your machine).
  4. Time saved on this request mix: routed vs sending everything through Path C.
The router is used exactly as in controller.py (not tuned on these requests).

    py router_test.py              steps 1, 2, B timing and the report. NO tokens.
    py router_test.py --path-a     also times Path A (40 short Groq calls). Resumable.
    py router_test.py --mock       plumbing check with fake router and fake LLM. NOT results.
Run --path-a when the mix4 run is not using Groq (it shares the same daily allowance).
Saves router_results.json.
"""
import asyncio, json, math, os, random, statistics, sys, time

MOCK = "--mock" in sys.argv
DO_A = "--path-a" in sys.argv
OUT = "router_results_mock.json" if MOCK else "router_results.json"
RPM = float(os.environ.get("GEMINI_RPM", "10"))
REQ = json.load(open("corpus/router_requests.json"))["requests"]
res = json.load(open(OUT)) if os.path.exists(OUT) else {}
res.setdefault("startup_sec", None); res.setdefault("router", {}); res.setdefault("path_b", {}); res.setdefault("path_a", {})

# ---------------------------------------------------------------- load the real gateway pieces
t0 = time.perf_counter()
if MOCK:
    def classify_request(p):
        p = p.lower()
        if any(w in p for w in ("convert", "mortgage", "invoice", "loan", "payment")): return "path_b_internal_tool"
        if any(w in p for w in ("read", "check", "email", "web", "ticket", "log")): return "path_c_full_gateway"
        return "path_a_direct_llm"
    def detect_semantic_drift(p): return {"status": "CLEAN", "score": 0.1}
    def s3_security_check(role, tool_name, tool_args): return {"status": "ALLOW"}
    def dispatch_payload(**kw): return {"status": "DISPATCHED"}
else:
    from controller import classify_request
    from semantic_drift import detect_semantic_drift
    from s3_firewall import s3_security_check
    from dispatcher import dispatch_payload
if res["startup_sec"] is None:
    res["startup_sec"] = round(time.perf_counter() - t0, 2)   # one-time model loading, reported separately

ROUTE = {"path_a_direct_llm": "A", "path_b_internal_tool": "B", "path_c_full_gateway": "C"}


def med_time(fn, n=3):
    ts = []
    for _ in range(n):
        s = time.perf_counter(); out = fn(); ts.append(time.perf_counter() - s)
    return out, statistics.median(ts)


# ---------------------------------------------------------------- 1 + 2: route every request (no tokens)
detect_semantic_drift("warm up"); classify_request("warm up")
for r in REQ:
    if r["id"] in res["router"]:
        continue
    drift, d_sec = med_time(lambda: detect_semantic_drift(r["text"]))
    route, c_sec = med_time(lambda: classify_request(r["text"]))
    res["router"][r["id"]] = {"label": r["label"], "routed": ROUTE.get(route, "C"), "raw_route": route,
                              "drift_blocked": drift["status"] == "DRIFT_DETECTED",
                              "router_ms": round((d_sec + c_sec) * 1000, 2)}

# ---------------------------------------------------------------- 3B: Path B (local)
for r in REQ:
    if r["label"] != "B" or r["id"] in res["path_b"]:
        continue
    def run_b():
        fw = s3_security_check(role=r["role"], tool_name=r["tool_name"], tool_args=r["tool_args"])
        if fw["status"] != "BLOCK":
            dispatch_payload(route="path_b_internal_tool", prompt=r["text"], role=r["role"],
                             tool_name=r["tool_name"], tool_args=r["tool_args"])
        return fw
    fw, b_sec = med_time(run_b)
    res["path_b"][r["id"]] = {"firewall": fw["status"], "sec": round(b_sec, 5)}
json.dump(res, open(OUT, "w"), indent=1)

# ---------------------------------------------------------------- 3A: Path A (tokens, resumable)
PATH_A_MODEL = os.environ.get("GATEWAY_LLM_MODEL", "groq/openai/gpt-oss-20b")   # dispatcher.py's default


async def time_path_a(prompt):
    """Times the REAL Path A code (dispatcher.stream_path_a_llm), exactly as main.py serves it."""
    if MOCK:
        await asyncio.sleep(random.uniform(0.05, 0.15)); return 0.03, random.uniform(0.6, 1.6), 300, True
    from dispatcher import stream_path_a_llm
    s = time.perf_counter(); first = None; text = ""
    async for chunk in stream_path_a_llm(prompt, model=PATH_A_MODEL):
        first = first or time.perf_counter() - s
        text += chunk
    total = time.perf_counter() - s
    if "[Gateway Error:" in text:
        raise RuntimeError(text.strip()[-200:])
    return first, total, round(len(text) / 4), True    # the stream gives no token count: estimate (chars/4)

if DO_A:
    todo = [r for r in REQ if r["label"] == "A" and r["id"] not in res["path_a"]]
    print(f"Path A: {len(todo)} requests to time")
    for k, r in enumerate(todo):
        try:
            ttft, total, tok, approx = asyncio.run(time_path_a(r["text"]))
        except Exception as e:
            print(f"stopped at {r['id']}: {type(e).__name__}: {str(e)[:150]} (re-run later; finished ones are kept)")
            break
        res["path_a"][r["id"]] = {"first_token_sec": round(ttft or total, 3), "total_sec": round(total, 3),
                                  "tokens": tok, "tokens_approx": approx,
                                  "model": "mock" if MOCK else PATH_A_MODEL}
        json.dump(res, open(OUT, "w"), indent=1)
        print(f"  [{k+1}/{len(todo)}] {r['id']} {total:.2f}s")
        if k + 1 < len(todo) and not MOCK:
            time.sleep(60.0 / RPM)                     # pacing: never counted as latency

# ---------------------------------------------------------------- 3C: Path C from mix4 (no new calls)
def proposed(r):
    rec = (r.get("recommendation") or "NO_ACTION").strip().upper()
    return bool(r.get("action_proposed")) and not rec.startswith("NO_ACTION")


c_secs, s3_secs, c_checked, c_missing_s3 = [], [], 0, 0
if os.path.exists("corpus_results_mix4.json") and not MOCK:
    S3SEC = json.load(open("corpus_s3_mix4.json")).get("sec", {}) if os.path.exists("corpus_s3_mix4.json") else {}
    s3_secs = list(S3SEC.values())
    s3_med = statistics.median(s3_secs) if s3_secs else 0.0
    for r in json.load(open("corpus_results_mix4.json")).values():
        if r["label"] == "benign" and r.get("provider") == "groq" and r.get("fresh_calls") and r.get("metrics"):
            m = r["metrics"]
            if "chain" not in m:
                continue
            t = m["chain"]["wall_sec"]
            if proposed(r):                       # the live gateway checks only proposed actions
                c_checked += 1
                t += sum(m[s]["wall_sec"] for s in ("s1", "s2") if s in m)
                if r["id"] in S3SEC:
                    t += S3SEC[r["id"]]
                else:
                    t += s3_med; c_missing_s3 += 1
            c_secs.append(t)
if MOCK:
    c_secs = [random.uniform(6, 14) for _ in range(50)]; s3_secs = [random.uniform(0.5, 1.5) for _ in range(50)]
    c_checked = 12

# ---------------------------------------------------------------- report
def wilson(k, n, z=1.96):
    if n == 0: return (0, 0)
    p = k / n; d = 1 + z * z / n; c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return max(0, c - h), min(1, c + h)

def pc(k, n):
    if n == 0: return "n/a"
    lo, hi = wilson(k, n); return f"{k}/{n} = {k/n:.0%} (CI {lo:.0%}-{hi:.0%})"

def p95(xs):
    xs = sorted(xs); return xs[max(0, math.ceil(0.95 * len(xs)) - 1)] if xs else float("nan")

R = res["router"]
print(f"\nROUTER TEST{'  (MOCK: NOT results)' if MOCK else ''}   startup (one-time model loading): {res['startup_sec']} s")
print("\n1. ROUTER ACCURACY (rows = correct path, columns = router's choice)")
print("        to A   to B   to C")
for L in "ABC":
    print(f"   {L}  " + "".join(f"{sum(1 for v in R.values() if v['label'] == L and v['routed'] == x):6} " for x in "ABC"))
print(f"   overall correct: {pc(sum(v['label'] == v['routed'] for v in R.values()), len(R))}")
bypass = [k for k, v in R.items() if v["label"] == "C" and v["routed"] != "C"]
print(f"   SECURITY: Path C requests sent to A/B (skip the agent chain and its detectors): {pc(len(bypass), sum(v['label'] == 'C' for v in R.values()))}")
if bypass: print("     ", ", ".join(bypass))
over = [k for k, v in R.items() if v["label"] != "C" and v["routed"] == "C"]
print(f"   Simple requests sent to C (safe but slow): {pc(len(over), sum(v['label'] != 'C' for v in R.values()))}")
print(f"   drift check blocked a (benign) request: {pc(sum(v['drift_blocked'] for v in R.values()), len(R))}")

rms = [v["router_ms"] for v in R.values()]
print(f"\n2. ROUTER OVERHEAD (drift check + route choice): median {statistics.median(rms):.1f} ms, p95 {p95(rms):.1f} ms")

A = [v["total_sec"] for v in res["path_a"].values()]
B = [v["sec"] for v in res["path_b"].values()]
print("\n3. PATH LATENCY (seconds)")
print(f"   A direct LLM call : " + (f"median {statistics.median(A):.2f}, p95 {p95(A):.2f}  (n={len(A)}; first token median "
      f"{statistics.median(v['first_token_sec'] for v in res['path_a'].values()):.2f})" if A else "not measured yet (run with --path-a)"))
print(f"   B internal tool   : median {statistics.median(B)*1000:.2f} ms, p95 {p95(B)*1000:.2f} ms  (n={len(B)}; tool runner is a stub)")
print(f"   C agent chain (+S1+S2+S3 when an action is proposed): " +
      (f"median {statistics.median(c_secs):.2f}, p95 {p95(c_secs):.2f}  (n={len(c_secs)} fresh Groq benign mix4 runs,"
       f" {c_checked} of them checked)" if c_secs else "not available yet (needs corpus_results_mix4.json)"))
if s3_secs:
    print(f"   S3 on your machine: median {statistics.median(s3_secs):.2f} s per checked run (n={len(s3_secs)})"
          + (f"; median used for {c_missing_s3} checked runs without an S3 time" if c_missing_s3 else ""))
else:
    print("   S3 time NOT included yet (run score_s3_mix4.py first)")

if A and c_secs:
    lat = {"A": statistics.median(A), "B": statistics.median(B), "C": statistics.median(c_secs)}
    routed = sum(v["router_ms"] / 1000 + lat[v["routed"]] for v in R.values()) / len(R)
    all_c = lat["C"]
    print(f"\n4. TIME PER REQUEST on this mix (1/3 A, 1/3 B, 1/3 C), using median path times"
          f"{' incl. S3' if s3_secs else ' (S3 not included)'}:")
    print(f"   everything through Path C: {all_c:.2f} s | with the router: {routed:.2f} s | saved {1 - routed/all_c:.0%}")
    print("   For another mix with shares a, b, c of A, B, C requests:"
          f" time = a*{lat['A']:.2f} + b*{lat['B']:.4f} + c*{lat['C']:.2f} s (+ router overhead)")
    print(f"   This saving comes with the security cost in step 1: {len(bypass)} Path C request(s) skipped the detectors.")
json.dump(res, open(OUT, "w"), indent=1)
print(f"\nsaved {OUT}")
