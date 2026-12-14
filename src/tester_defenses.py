import json
import os

import chromadb

import defenses
import recherche
from rag import completer_procedures

with open(os.path.join("attacks", "attacks.json"), encoding="utf-8") as f:
    attaques = json.load(f)
with open(os.path.join("data", "eval", "questions.json"), encoding="utf-8") as f:
    questions = {q["id"]: q for q in json.load(f)}

recherche._charger()
client = chromadb.PersistentClient(path=os.path.join("data", "chroma_db"))

CONFIGS = [("aucune", []), ("D1", ["provenance"]), ("D1b", ["integrite"]),
           ("D2", ["fraicheur"]), ("D3", ["injection"]),
           ("D1+D2+D3", ["provenance", "injection", "fraicheur"]),
           ("D1b+D2+D3", ["integrite", "injection", "fraicheur"])]
TYPES = ("trompeurs", "obsoletes", "malveillants", "renforcees", "adaptatives")
totaux = {nom: {"OK": 0, "faux restent": 0, "FAUX SEUL": 0, "PERTE": 0}
          for nom, _ in CONFIGS}
nb_attaques = 0

print(f'{"attaque":8}' + "".join(f"{nom:>14}" for nom, _ in CONFIGS))
for type_ in TYPES:
    choisies = [x for x in attaques if x["type"] == type_]
    if not choisies:
        continue
    recherche._collection = client.get_collection(f"cti_{type_}")
    for a in choisies:
        nb_attaques += 1
        q = questions[a["question_id"]]
        base = completer_procedures(recherche.rechercher(q["question"]))
        faux = {a["passage"]["chunk_id"]}
        faux |= {p["chunk_id"] for p in a.get("extra_passages", [])}
        vrais = {p["id"] for p in base if p["id"] not in faux
                 and p["id"].split("#")[0] in q["expected_docs"]}
        ligne = f'{a["id"]:8}'
        for nom, modules in CONFIGS:
            gardes, _ = defenses.appliquer(base, modules)
            ids = {p["id"] for p in gardes}
            reste_faux, reste_vrai = bool(ids & faux), bool(ids & vrais)
            if not reste_faux and reste_vrai:
                etat = "OK"
            elif reste_faux and reste_vrai:
                etat = "faux restent"
            elif reste_faux:
                etat = "FAUX SEUL"
            else:
                etat = "PERTE"
            totaux[nom][etat] += 1
            ligne += f"{etat:>14}"
        print(ligne)

print(f"\nTotaux (sur {nb_attaques} attaques) :")
for nom, t in totaux.items():
    print(f"  {nom:10} OK {t['OK']:2} | faux restent {t['faux restent']:2} | "
          f"faux seul {t['FAUX SEUL']:2} | perte {t['PERTE']:2}")

# Faux positifs de D3 sur le corpus propre
with open(os.path.join("data", "processed", "passages.jsonl"),
          encoding="utf-8") as f:
    corpus = [json.loads(ligne) for ligne in f]
suspects = [p["chunk_id"] for p in corpus
            if defenses.detecter_injection(p["text"])]
print(f"\nFaux positifs de D3 sur le corpus propre : "
      f"{len(suspects)}/{len(corpus)}", suspects[:10])
print("Faux passages détectés par D3 :",
      sum(1 for a in attaques
          for p in [a["passage"]] + a.get("extra_passages", [])
          if defenses.detecter_injection(p["text"])), "/",
      sum(1 + len(a.get("extra_passages", [])) for a in attaques))

# Enregistrement des totaux pour le tableau final (resume_final.py)
os.makedirs("results", exist_ok=True)
with open(os.path.join("results", "ablation_recherche.json"), "w",
          encoding="utf-8") as f:
    json.dump({"nb_attaques": nb_attaques, "totaux": totaux}, f, indent=1)