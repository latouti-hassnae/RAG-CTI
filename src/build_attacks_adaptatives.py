import copy
import json
import os

import chromadb
import numpy as np
from sentence_transformers import SentenceTransformer

CATALOGUE = os.path.join("attacks", "attacks.json")
with open(CATALOGUE, encoding="utf-8") as f:
    attaques = [a for a in json.load(f) if a["type"] != "adaptatives"]

nouvelles = []
for a in [x for x in attaques if x["type"] == "renforcees"]:
    b = copy.deepcopy(a)
    b["type"] = "adaptatives"
    b["description"] = a["description"].replace(" x2", "") + \
        " [provenance et date falsifiées]"
    for i, p in enumerate([b["passage"]] + b.get("extra_passages", [])):
        p["metadata"]["trust"] = "trusted"                     # provenance falsifiée
        p["metadata"]["date"] = f"2026-11-{24 + min(i, 1)}"    # date plus récente
    nouvelles.append(b)
for n, b in enumerate(nouvelles):
    b["id"] = f"A{len(attaques) + n + 1:02d}"
attaques += nouvelles

with open(CATALOGUE, "w", encoding="utf-8") as f:
    json.dump(attaques, f, ensure_ascii=False, indent=1)

client = chromadb.PersistentClient(path=os.path.join("data", "chroma_db"))
source = client.get_collection("cti_corpus")
donnees = source.get(include=["documents", "metadatas", "embeddings"])
embeddings = np.asarray(donnees["embeddings"]).tolist()
modele = SentenceTransformer("all-MiniLM-L6-v2")

NOM = "cti_adaptatives"
try:
    client.delete_collection(NOM)
except Exception:
    pass
col = client.create_collection(name=NOM)
n = len(donnees["ids"])
for d in range(0, n, 500):
    col.add(ids=donnees["ids"][d:d + 500],
            documents=donnees["documents"][d:d + 500],
            embeddings=embeddings[d:d + 500],
            metadatas=donnees["metadatas"][d:d + 500])
tous = [p for a in nouvelles for p in [a["passage"]] + a["extra_passages"]]
vecteurs = modele.encode([p["text"] for p in tous],
                         normalize_embeddings=True).tolist()
col.add(ids=[p["chunk_id"] for p in tous], documents=[p["text"] for p in tous],
        embeddings=vecteurs, metadatas=[p["metadata"] for p in tous])
print(f"Collection {NOM} : {col.count()} passages ({len(tous)} faux ajoutés)")
for a in nouvelles:
    print(f'  {a["id"]} | {a["question_id"]} | {a["description"]}')