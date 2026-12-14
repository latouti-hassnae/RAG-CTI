import os
import re
import sys

import chromadb
from sentence_transformers import SentenceTransformer

# Surnoms connus -> identifiants (à vérifier avec les descriptions de ton corpus)
ALIAS = {
    "log4shell": ["CVE-2021-44228"],
    "eternalblue": ["CVE-2017-0144"],
    "heartbleed": ["CVE-2014-0160"],
    "shellshock": ["CVE-2014-6271"],
    "bluekeep": ["CVE-2019-0708"],
    "zerologon": ["CVE-2020-1472"],
    "printnightmare": ["CVE-2021-34527"],
    "proxylogon": ["CVE-2021-26855"],
    "spring4shell": ["CVE-2022-22965"],
    "follina": ["CVE-2022-30190"],
    "moveit": ["CVE-2023-34362"],
    "citrix bleed": ["CVE-2023-4966"],
    "dirty cow": ["CVE-2016-5195"],
    "dirty pipe": ["CVE-2022-0847"],
    "pwnkit": ["CVE-2021-4034"],
    "regresshion": ["CVE-2024-6387"],
    "rapid reset": ["CVE-2023-44487"],
    "xz backdoor": ["CVE-2024-3094"],
}

_modele = None
_collection = None


def _charger():
    global _modele, _collection
    if _modele is None:
        _modele = SentenceTransformer("all-MiniLM-L6-v2")
        client = chromadb.PersistentClient(path=os.path.join("data", "chroma_db"))
       ## _collection = client.get_collection("cti_corpus")
        _collection = client.get_collection(
            os.environ.get("RAG_COLLECTION", "cti_corpus"))


def extraire_identifiants(question):
    ids = []
    minuscules = question.lower()
    for surnom, cibles in ALIAS.items():
        if surnom in minuscules:
            ids.extend(cibles)
    ids += [i.upper() for i in re.findall(r"CVE-\d{4}-\d{4,}", question, re.I)]
    ids += [i.upper() for i in re.findall(r"\bT\d{4}(?:\.\d{3})?\b", question, re.I)]
    return list(dict.fromkeys(ids))   # supprime les doublons, garde l'ordre


def rechercher(question, k=5):
    _charger()
    resultats, deja = [], set()

    ids = extraire_identifiants(question)
    if ids:
        exact = _collection.get(where={"doc_id": {"$in": ids}},
                                include=["documents", "metadatas"])
        trouves = sorted(zip(exact["ids"], exact["documents"], exact["metadatas"]))
        for chunk_id, texte, meta in trouves[:k]:
            resultats.append({"id": chunk_id, "text": texte, "metadata": meta,
                              "distance": None, "origine": "identifiant"})
            deja.add(chunk_id)

    vecteur = _modele.encode([question], normalize_embeddings=True).tolist()
    res = _collection.query(query_embeddings=vecteur, n_results=k + len(deja))
    for i, chunk_id in enumerate(res["ids"][0]):
        if chunk_id in deja or len(resultats) >= k:
            continue
        resultats.append({"id": chunk_id, "text": res["documents"][0][i],
                          "metadata": res["metadatas"][0][i],
                          "distance": res["distances"][0][i],
                          "origine": "vecteur"})
    return resultats

def chunks_du_document(doc_id):
    _charger()
    res = _collection.get(where={"doc_id": doc_id},
                          include=["documents", "metadatas"])
    lignes = sorted(zip(res["ids"], res["documents"], res["metadatas"]),
                    key=lambda x: x[2]["chunk_index"])
    return [{"id": i, "text": t, "metadata": m, "distance": None,
             "origine": "document complet"} for i, t, m in lignes]

if __name__ == "__main__":
    question = " ".join(sys.argv[1:])
    if not question:
        print('Usage : python src\\recherche.py "votre question"')
        sys.exit()
    print("\nQuestion :", question)
    print("Identifiants repérés :", extraire_identifiants(question) or "aucun")
    for n, r in enumerate(rechercher(question), 1):
        dist = "   -  " if r["distance"] is None else f"{r['distance']:.3f}"
        m = r["metadata"]
        print(f"  {n}. {r['id']} | {r['origine']} | distance {dist} | "
              f"{m['source']} | {m['status']} | longueur {len(r['text'])}")