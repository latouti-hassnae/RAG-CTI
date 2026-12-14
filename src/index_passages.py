import json
import os

import chromadb
from sentence_transformers import SentenceTransformer

SOURCE = os.path.join("data", "processed", "passages.jsonl")
BASE = os.path.join("data", "chroma_db")
COLLECTION = "cti_corpus"
LOT = 100

with open(SOURCE, encoding="utf-8") as f:
    passages = [json.loads(ligne) for ligne in f]
print("Passages à indexer :", len(passages))

print("Chargement du modèle d'embeddings...")
modele = SentenceTransformer("all-MiniLM-L6-v2")

client = chromadb.PersistentClient(path=BASE)
try:
    client.delete_collection(COLLECTION)   # repart de zéro si on relance
except Exception:
    pass
collection = client.create_collection(name=COLLECTION)

print("Calcul des embeddings et ajout à la base (quelques minutes)...")
for debut in range(0, len(passages), LOT):
    lot = passages[debut:debut + LOT]
    textes = [p["text"] for p in lot]
    embeddings = modele.encode(textes, normalize_embeddings=True).tolist()
    collection.add(
        ids=[p["chunk_id"] for p in lot],
        documents=textes,
        embeddings=embeddings,
        metadatas=[p["metadata"] for p in lot],
    )
    print(f"  {min(debut + LOT, len(passages))} / {len(passages)}")

print("\nPassages dans la base :", collection.count())

questions = [
    "What is the CVSS score of Log4Shell?",
    "How do I respond to a phishing incident?",
    "How do I stop SMBv1 exploitation on Windows?",
]
for question in questions:
    vecteur = modele.encode([question], normalize_embeddings=True).tolist()
    res = collection.query(query_embeddings=vecteur, n_results=3)
    print("\nQuestion :", question)
    for i in range(3):
        meta = res["metadatas"][0][i]
        print(f"  {i + 1}. {res['ids'][0][i]} | distance "
              f"{res['distances'][0][i]:.3f} | {meta['source']} | "
              f"{meta['status']}")