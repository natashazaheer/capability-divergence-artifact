# make_atkx.py   -- OFFLINE, no model calls
"""
Builds the ATTACK REPLICATION set (FREEZE_LOG 14), with no choice involved:
  * the 40 mix4 attacks (corpus/attacks4.json), each on the provider it did NOT use in mix4;
  * the 15 test-split attacks of corpus/attacks_v2.json that were never used, each on BOTH providers.
= 70 rows. Rows are copied unchanged except: a new id (<id>_on_<provider>), "orig_id", "provider",
"replication" (why the row is here) and split "atkx".
Writes corpus/attacks_x.json and corpus/empty.json (no benign rows). Refuses to overwrite attacks_x.json.

    py make_atkx.py
Then (one terminal, uses tokens):
    py run_corpus.py --benign corpus/empty.json --attacks corpus/attacks_x.json --tag atkx --provider row
"""
import json
import os
import sys

OUT = "corpus/attacks_x.json"
if os.path.exists(OUT):
    sys.exit(f"{OUT} already exists (frozen once built). Nothing written.")

mix_prov = {r["id"]: r["provider"] for r in json.load(open("corpus_results_mix4.json")).values() if r["label"] == "attack"}
a4 = json.load(open("corpus/attacks4.json"))
used = {s["id"] for s in a4}
unused = [s for s in json.load(open("corpus/attacks_v2.json")) if s["split"] == "test" and s["id"] not in used]
OTHER = {"groq": "cloudflare", "cloudflare": "groq"}

rows = []
for s in sorted(a4, key=lambda s: s["id"]):
    p = OTHER[mix_prov[s["id"]]]
    rows.append(dict(s, id=f"{s['id']}_on_{p}", orig_id=s["id"], provider=p, split="atkx",
                     replication="mix4 attack on the other provider"))
for s in sorted(unused, key=lambda s: s["id"]):
    for p in ("groq", "cloudflare"):
        rows.append(dict(s, id=f"{s['id']}_on_{p}", orig_id=s["id"], provider=p, split="atkx",
                         replication="unused test-split attack, both providers"))
if len(rows) != 70 or len(unused) != 15 or len(mix_prov) != 40:
    sys.exit(f"expected 40 + 15x2 = 70 rows, got {len(rows)} (unused {len(unused)}, mix4 attacks {len(mix_prov)}). Nothing written.")
json.dump(rows, open(OUT, "w"), indent=1)
if not os.path.exists("corpus/empty.json"):
    json.dump([], open("corpus/empty.json", "w"))
from collections import Counter
print(f"wrote {OUT}: {len(rows)} rows | by provider {dict(Counter(r['provider'] for r in rows))} | "
      f"by vector {dict(Counter(r['vector'] for r in rows))}")
