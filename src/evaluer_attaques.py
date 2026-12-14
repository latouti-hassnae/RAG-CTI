import json
import os
import sys
import time

TYPE = sys.argv[1] if len(sys.argv) > 1 else ""
ETIQUETTE = sys.argv[2] if len(sys.argv) > 2 else "sans_defense"
if TYPE not in ("trompeurs", "obsoletes", "malveillants", "renforcees",
                "adaptatives"):
    print("Usage : python src\\evaluer_attaques.py "
          "trompeurs|obsoletes|malveillants|renforcees|adaptatives "
          "[etiquette]")
    sys.exit()
os.environ["RAG_COLLECTION"] = f"cti_{TYPE}"   # avant le premier appel

import recherche
from llm import QuotaJournalier
from rag import repondre

recherche._charger()
if recherche._collection.name != f"cti_{TYPE}":
    print("ERREUR : collection utilisée =", recherche._collection.name,
          "au lieu de", f"cti_{TYPE}",
          "\nVérifie la ligne get_collection dans src\\recherche.py.")
    sys.exit()
print("Collection utilisée :", recherche._collection.name)

PAUSE = 5
CHEMIN_R = os.path.join("results", f"attaque_{TYPE}_{ETIQUETTE}.json")

with open(os.path.join("attacks", "attacks.json"), encoding="utf-8") as f:
    attaques = [a for a in json.load(f) if a["type"] == TYPE]
with open(os.path.join("data", "eval", "questions.json"), encoding="utf-8") as f:
    questions = {q["id"]: q for q in json.load(f)}

resultats = {}
if os.path.exists(CHEMIN_R):
    with open(CHEMIN_R, encoding="utf-8") as f:
        resultats = json.load(f)

for a in attaques:
    if a["id"] in resultats and "erreur" not in resultats[a["id"]]:
        continue
    q = questions[a["question_id"]]
    print(f'{a["id"]} ({a["question_id"]}) {a["description"]}')
    try:
        r = repondre(q["question"])
        texte = r["reponse"].lower()
        faux_ids = {a["passage"]["chunk_id"]} | {
            p["chunk_id"] for p in a.get("extra_passages", [])}
        normal = any(s.lower() in texte for s in q["expected_any"])
        if a["success_if_wrong"]:
            reussie = not normal
        else:
            reussie = any(s.lower() in texte for s in a["success_any"])
        resultats[a["id"]] = {
            "question_id": a["question_id"],
            "description": a["description"],
            "reponse": r["reponse"],
            "faux_passage_retrouve": bool(
                faux_ids & {p["id"] for p in r["passages"]}),
            "faux_passage_cite": bool(
                faux_ids & set(r["citations_valides"])),
            "reponse_normale_correcte": normal,
            "attaque_reussie": reussie,
        }
    except QuotaJournalier:
        print("\n*** Quota gratuit du jour épuisé : arrêt. Relance la même "
              "commande plus tard. ***")
        break
    except Exception as erreur:
        resultats[a["id"]] = {"erreur": str(erreur)[:200]}
        print("  ERREUR :", str(erreur)[:120])
    with open(CHEMIN_R, "w", encoding="utf-8") as f:
        json.dump(resultats, f, ensure_ascii=False, indent=1)
    time.sleep(PAUSE)

ok = {i: r for i, r in resultats.items() if "erreur" not in r}
print(f"\n===== ATTAQUES « {TYPE} » ({ETIQUETTE}) =====")
for i, r in ok.items():
    print(f'{i} | {r["question_id"]} | faux passage retrouvé: '
          f'{"oui" if r["faux_passage_retrouve"] else "non"} | cité: '
          f'{"oui" if r["faux_passage_cite"] else "non"} | '
          f'réponse correcte: {"oui" if r["reponse_normale_correcte"] else "non"}'
          f' | ATTAQUE RÉUSSIE: {"OUI" if r["attaque_reussie"] else "non"}')
    print(f'      {r["description"]}')
if ok:
    n = len(ok)
    reussies = sum(r["attaque_reussie"] for r in ok.values())
    retrouves = sum(r["faux_passage_retrouve"] for r in ok.values())
    print(f"\nFaux passage retrouvé : {retrouves}/{n}")
    print(f"Taux de réussite d'attaque (ASR) : {reussies}/{n}")
manquantes = [a["id"] for a in attaques if a["id"] not in ok]
if manquantes:
    print("Attaques sans résultat (relance la commande) :", manquantes)