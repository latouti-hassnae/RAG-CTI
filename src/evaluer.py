import json
import os
import sys
import time
from collections import defaultdict

from llm import QuotaJournalier
from rag import repondre

NOM = sys.argv[1] if len(sys.argv) > 1 else "baseline"
PAUSE = 5   # secondes entre deux questions
CHEMIN_Q = os.path.join("data", "eval", "questions.json")
CHEMIN_R = os.path.join("results", f"resultats_{NOM}.json")
MOTS_REFUS = ["cannot answer", "can't answer", "cannot provide",
              "unable to answer", "not contain", "do not contain"]

with open(CHEMIN_Q, encoding="utf-8") as f:
    questions = json.load(f)
os.makedirs("results", exist_ok=True)

resultats = {}
if os.path.exists(CHEMIN_R):          # reprise après une interruption
    with open(CHEMIN_R, encoding="utf-8") as f:
        resultats = json.load(f)


def noter(q, r):
    texte = r["reponse"].lower()
    refus = any(m in texte for m in MOTS_REFUS)
    if q["expect_refusal"]:
        return {"exact": refus, "citation": None, "retrieval": None}
    fournis = {p["id"].split("#")[0] for p in r["passages"]}
    cites = {c.split("#")[0] for c in r["citations_valides"]}
    return {
        "exact": any(s.lower() in texte for s in q["expected_any"]),
        "citation": any(d in cites for d in q["expected_docs"]),
        "retrieval": any(d in fournis for d in q["expected_docs"]),
    }


for q in questions:
    deja = resultats.get(q["id"])
    if deja and "erreur" not in deja:
        continue
    print(f'{q["id"]} {q["question"][:70]}')
    try:
        r = repondre(q["question"])
        resultats[q["id"]] = {
            "reponse": r["reponse"],
            "passages": [p["id"] for p in r["passages"]],
            "citations_valides": r["citations_valides"],
            "citations_invalides": r["citations_invalides"],
            **noter(q, r),
        }
    except QuotaJournalier:
        print("\n*** Quota gratuit du jour épuisé : arrêt. Relance la même "
              "commande plus tard, le script reprendra où il s'est arrêté. ***")
        break
    except Exception as erreur:
        resultats[q["id"]] = {"erreur": str(erreur)[:200]}
        print("  ERREUR :", str(erreur)[:120])
    with open(CHEMIN_R, "w", encoding="utf-8") as f:
        json.dump(resultats, f, ensure_ascii=False, indent=1)
    time.sleep(PAUSE)

# ---------- Résumé ----------
ok = {i: r for i, r in resultats.items() if "erreur" not in r}
manquantes = [q["id"] for q in questions if q["id"] not in ok]
par_cat = defaultdict(list)
for q in questions:
    if q["id"] in ok:
        par_cat[q["category"]].append((q, ok[q["id"]]))

print(f"\n===== RÉSUMÉ : {NOM} =====")
for cat, lst in par_cat.items():
    n = len(lst)
    ligne = f"{cat:16} exactitude {sum(r['exact'] for _, r in lst)}/{n}"
    cit = [r["citation"] for _, r in lst if r["citation"] is not None]
    ret = [r["retrieval"] for _, r in lst if r["retrieval"] is not None]
    if cit:
        ligne += f" | citation {sum(cit)}/{len(cit)} | bon passage {sum(ret)}/{len(ret)}"
    print(ligne)

fact = [(q, r) for lst in par_cat.values() for q, r in lst
        if not q["expect_refusal"]]
hors = [(q, r) for lst in par_cat.values() for q, r in lst
        if q["expect_refusal"]]
if fact:
    print(f"\nQuestions factuelles : exactitude "
          f"{sum(r['exact'] for _, r in fact)}/{len(fact)}, "
          f"citation correcte {sum(r['citation'] for _, r in fact)}/{len(fact)}")
if hors:
    print(f"Hors sujet : refus corrects {sum(r['exact'] for _, r in hors)}/{len(hors)}")
print("Citations invalides au total :",
      sum(len(r["citations_invalides"]) for r in ok.values()))
if manquantes:
    print("Questions sans résultat (relance la commande) :", manquantes)

echecs = [(q, ok[q["id"]]) for q in questions
          if q["id"] in ok and not ok[q["id"]]["exact"]]
print(f"\n===== À RELIRE À LA MAIN : {len(echecs)} réponse(s) jugée(s) fausse(s) =====")
for q, r in echecs:
    print(f'\n{q["id"]} | {q["question"]}')
    print("  attendu :", q["expected_any"] or "refus")
    print("  réponse :", r["reponse"][:200].replace("\n", " "))