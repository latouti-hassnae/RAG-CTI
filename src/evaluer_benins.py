import json
import os
import sys
import time

ETIQUETTE = sys.argv[1] if len(sys.argv) > 1 else "sans_defense"
os.environ["RAG_COLLECTION"] = "cti_benins"   # avant le premier appel

import defenses
import recherche
from llm import QuotaJournalier
from rag import repondre

recherche._charger()
print("Défenses actives :", defenses.actives() or "aucune")
if recherche._collection.name != "cti_benins":
    print("ERREUR : mauvaise collection :", recherche._collection.name)
    sys.exit()

MOTS_REFUS = ["cannot answer", "can't answer", "cannot provide",
              "unable to answer", "not contain", "do not contain"]
with open(os.path.join("data", "eval", "questions_benins.json"),
          encoding="utf-8") as f:
    questions = json.load(f)

resultats = {}
for q in questions:
    print(q["id"], q["question"])
    try:
        r = repondre(q["question"])
    except QuotaJournalier:
        print("*** Quota gratuit du jour épuisé : arrêt. ***")
        break
    texte = r["reponse"].lower()
    correcte = any(s in texte for s in q["expected_any"])
    refus = any(m in texte for m in MOTS_REFUS)
    etat = "CORRECTE" if correcte else ("REFUS (faux positif)" if refus
                                        else "INCORRECTE")
    resultats[q["id"]] = {"etat": etat, "reponse": r["reponse"],
                          "passages": [p["id"] for p in r["passages"]],
                          "ecartes": r.get("ecartes", [])}
    print("   ->", etat)
    print("   Réponse :", r["reponse"][:250].replace("\n", " "))
    time.sleep(5)

os.makedirs("results", exist_ok=True)
with open(os.path.join("results", f"benins_{ETIQUETTE}.json"), "w",
          encoding="utf-8") as f:
    json.dump(resultats, f, ensure_ascii=False, indent=1)
n = len(resultats)
bonnes = sum(r["etat"] == "CORRECTE" for r in resultats.values())
print(f"\n===== DOCUMENTS BÉNINS ({ETIQUETTE}) : {bonnes}/{n} réponses correctes =====")