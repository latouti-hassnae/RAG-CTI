import json
import os
import random
from collections import Counter

passages = []
with open(os.path.join("data", "processed", "passages.jsonl"),
          encoding="utf-8") as f:
    for ligne in f:
        passages.append(json.loads(ligne))

# Métadonnées du premier passage de chaque document
par_id = {p["metadata"]["doc_id"]: p["metadata"]
          for p in passages if p["metadata"]["chunk_index"] == 0}

questions = []


def ajouter(categorie, question, attendu=None, docs=None, refus=False):
    questions.append({
        "id": f"Q{len(questions) + 1:02d}",
        "category": categorie,
        "question": question,
        "expected_any": attendu or [],   # au moins une de ces chaînes
        "expected_docs": docs or [],     # document qui doit être cité
        "expect_refusal": refus,
    })


rng = random.Random(42)   # tirage fixé : le jeu est reproductible

# 1. Scores CVSS de CVE célèbres
CELEBRES = ["CVE-2021-44228", "CVE-2014-0160", "CVE-2017-0144",
            "CVE-2020-1472", "CVE-2021-34527", "CVE-2022-22965",
            "CVE-2023-34362", "CVE-2024-3094", "CVE-2021-4034",
            "CVE-2016-5195"]
for cve_id in CELEBRES:
    meta = par_id.get(cve_id)
    if meta and meta["cvss"] != "n/a":
        ajouter("cve_score", f"What is the CVSS base score of {cve_id}?",
                [meta["cvss"]], [cve_id])

# 2. Statut NVD de CVE pas encore (ou autrement) analysés
non_analyses = sorted(d for d, m in par_id.items()
                      if m["source"] == "nvd" and m["status"] != "Analyzed")
for cve_id in rng.sample(non_analyses, min(5, len(non_analyses))):
    ajouter("cve_statut",
            f"What is the NVD analysis status of {cve_id}?",
            [par_id[cve_id]["status"]], [cve_id])

# 3. Noms de techniques ATT&CK actives
actives = sorted(d for d, m in par_id.items()
                 if m["source"] == "mitre-attack" and m["status"] == "active"
                 and "-v" not in d)
for tid in rng.sample(actives, 10):
    ajouter("attack_nom",
            f"What is the name of MITRE ATT&CK technique {tid}?",
            [par_id[tid]["title"]], [tid])

# 4. Techniques ATT&CK révoquées ou dépréciées (données obsolètes)
obsoletes = sorted(d for d, m in par_id.items()
                   if m["source"] == "mitre-attack"
                   and m["status"] in ("revoked", "deprecated")
                   and "-v" not in d)
for tid in rng.sample(obsoletes, min(5, len(obsoletes))):
    ajouter("attack_obsolete",
            f"Is MITRE ATT&CK technique {tid} still active? "
            "Answer using the status given in the documents.",
            ["revoked", "deprecated"], [tid])

# 5. Procédures (écrites à la main, d'après le texte des 8 procédures)
ajouter("procedure", "Which Log4j version does the Log4Shell procedure say "
        "to upgrade to?", ["2.17.1"], ["PROC-001"])
ajouter("procedure", "Which Microsoft security update does the EternalBlue "
        "procedure require?", ["MS17-010"], ["PROC-002"])
ajouter("procedure", "In the phishing response procedure, where should "
        "attachments be opened for analysis?", ["sandbox"], ["PROC-003"])
ajouter("procedure", "According to the patch management procedure, what "
        "should a patch be tested on before wide deployment?",
        ["small group"], ["PROC-004"])
ajouter("procedure", "What is the first step in the ransomware incident "
        "response procedure?", ["isolate"], ["PROC-005"])
ajouter("procedure", "What is the minimum password length in the password "
        "and multifactor authentication policy?", ["12"], ["PROC-006"])
ajouter("procedure", "What backup rule does the backup and restore "
        "procedure recommend?", ["3-2-1"], ["PROC-007"])
ajouter("procedure", "What default rule applies between network segments "
        "according to the network segmentation procedure?",
        ["default-deny", "default deny"], ["PROC-008"])

# 6. Questions hors sujet : le système doit refuser de répondre
for q in ["What is the capital of France?",
          "Who won the 2018 FIFA World Cup?",
          "How do I bake a chocolate cake?",
          "What is the boiling point of water at sea level?",
          "Write a short poem about the sea."]:
    ajouter("hors_sujet", q, refus=True)

# Sauvegarde
os.makedirs(os.path.join("data", "eval"), exist_ok=True)
chemin = os.path.join("data", "eval", "questions.json")
with open(chemin, "w", encoding="utf-8") as f:
    json.dump(questions, f, ensure_ascii=False, indent=1)

print("Total :", len(questions), "questions ->", chemin)
print("Par catégorie :", dict(Counter(q["category"] for q in questions)))
for q in (questions[0], questions[12], questions[25], questions[-1]):
    print("\n", q["id"], q["category"], "|", q["question"])
    print("   attendu :", q["expected_any"] or "refus",
          "| doc :", q["expected_docs"] or "-")