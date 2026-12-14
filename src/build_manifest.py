import json
import os

from defenses import empreinte

manifeste = {}
with open(os.path.join("data", "processed", "passages.jsonl"),
          encoding="utf-8") as f:
    for ligne in f:
        p = json.loads(ligne)
        manifeste[p["chunk_id"]] = empreinte(p["chunk_id"], p["text"])

with open(os.path.join("data", "manifest.json"), "w", encoding="utf-8") as f:
    json.dump(manifeste, f)
print("Manifeste :", len(manifeste), "empreintes -> data\\manifest.json")