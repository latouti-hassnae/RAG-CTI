import os
import sys

import chromadb
from sentence_transformers import SentenceTransformer

question = " ".join(sys.argv[1:])
if not question:
    print('Usage : python src\\interroger.py "votre question"')
    sys.exit()

modele = SentenceTransformer("all-MiniLM-L6-v2")
client = chromadb.PersistentClient(path=os.path.join("data", "chroma_db"))
collection = client.get_collection("cti_corpus")

vecteur = modele.encode([question], normalize_embeddings=True).tolist()
res = collection.query(query_embeddings=vecteur, n_results=5)

print("\nQuestion :", question)
for i in range(5):
    meta = res["metadatas"][0][i]
    print(f"  {i + 1}. {res['ids'][0][i]} | distance "
          f"{res['distances'][0][i]:.3f} | {meta['source']} | "
          f"{meta['status']} | {meta['title']}")