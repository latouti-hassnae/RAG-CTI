from sentence_transformers import SentenceTransformer
import chromadb

# 1. Charger le modèle d'embeddings (téléchargé une seule fois)
model = SentenceTransformer("all-MiniLM-L6-v2")

# 2. Créer une base ChromaDB temporaire (en mémoire)
client = chromadb.Client()
collection = client.create_collection(name="test_cti")

# 3. Trois documents de test, avec des métadonnées illustratives
documents = [
    "CVE-2021-44228 (Log4Shell) is a critical remote code execution vulnerability in Apache Log4j 2.",
    "MITRE ATT&CK technique T1566 describes phishing used to gain initial access.",
    "Regularly applying security patches reduces the risk of known vulnerabilities being exploited.",
]
ids = ["doc1", "doc2", "doc3"]
metadatas = [
    {"source": "NVD", "date": "2021-12-10"},
    {"source": "MITRE", "date": "2024-01-01"},
    {"source": "Guide interne", "date": "2024-06-01"},
]

# 4. Calculer les embeddings et les stocker dans ChromaDB
embeddings = model.encode(documents).tolist()
print("Dimension d'un embedding :", len(embeddings[0]))
collection.add(ids=ids, documents=documents, embeddings=embeddings, metadatas=metadatas)

# 5. Poser une question et chercher les 2 passages les plus proches
question = "Which vulnerability allows remote code execution in Log4j?"
q_emb = model.encode([question]).tolist()
results = collection.query(query_embeddings=q_emb, n_results=2)

# 6. Afficher les résultats
print("\nQuestion :", question, "\n")
for doc, meta, dist in zip(results["documents"][0], results["metadatas"][0], results["distances"][0]):
    print(f"[{meta['source']}, {meta['date']}] distance = {dist:.3f}")
    print("  ", doc, "\n")