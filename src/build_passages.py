import glob
import json
import os
import re
from collections import Counter

SORTIE = os.path.join("data", "processed", "passages.jsonl")
TAILLE_MAX = 800   # caractères max par passage (ATT&CK et CVE)
TAILLE_PROC = 450  # caractères max par passage (procédures)

passages = []


def nettoyer(texte):
    texte = re.sub(r"\(Citation:[^)]*\)", "", texte)
    texte = re.sub(r"\[([^\]]+)\]\(https?://[^)]*\)", r"\1", texte)
    texte = re.sub(r"</?code>", "", texte)
    texte = re.sub(r"[ \t]+", " ", texte)
    texte = re.sub(r" +([.,;])", r"\1", texte)
    return texte.strip()


def decouper_en_unites(texte, taille_max):
    unites = []
    for paragraphe in re.split(r"\n\s*\n", texte):
        paragraphe = paragraphe.strip()
        if not paragraphe:
            continue
        if len(paragraphe) <= taille_max:
            unites.append(paragraphe)
        else:
            unites.extend(re.split(r"(?<=[.!?])\s+", paragraphe))
    return unites


def assembler(unites, taille_max):
    morceaux, courant = [], ""
    for u in unites:
        if courant and len(courant) + len(u) + 1 > taille_max:
            morceaux.append(courant)
            courant = u
        else:
            courant = (courant + " " + u).strip()
    if courant:
        morceaux.append(courant)
    return morceaux


def ajouter(doc_id, entete, unites, meta, taille):
    morceaux = assembler(unites, taille)
    for n, morceau in enumerate(morceaux):
        passages.append({
            "chunk_id": f"{doc_id}#{n}",
            "text": f"{entete}\n{morceau}",
            "metadata": {**meta, "doc_id": doc_id,
                         "chunk_index": n, "chunk_total": len(morceaux)},
        })


# ---------- 1. MITRE ATT&CK ----------
with open(os.path.join("data", "raw", "attack", "enterprise-attack.json"),
          encoding="utf-8") as f:
    objets = json.load(f)["objects"]

version_collection = "inconnue"
for o in objets:
    if o.get("type") == "x-mitre-collection":
        version_collection = o.get("x_mitre_version", "inconnue")
        break

compteur = {}
for o in objets:
    if o.get("type") != "attack-pattern":
        continue
    ext = next((r.get("external_id") for r in o.get("external_references", [])
                if r.get("source_name") == "mitre-attack"), None)
    if not ext:
        continue
    compteur[ext] = compteur.get(ext, 0) + 1
    doc_id = ext if compteur[ext] == 1 else f"{ext}-v{compteur[ext]}"
    if o.get("revoked"):
        statut = "revoked"
    elif o.get("x_mitre_deprecated"):
        statut = "deprecated"
    else:
        statut = "active"
    meta = {
        "source": "mitre-attack",
        "title": o.get("name", ""),
        "date": o.get("modified", "")[:10],
        "version": str(o.get("x_mitre_version", "")),
        "collection_version": str(version_collection),
        "status": statut,
        "trust": "trusted",
    }
    entete = f"[MITRE ATT&CK {ext}] {o.get('name', '')} (status: {statut})"
    texte = nettoyer(o.get("description", ""))
    ajouter(doc_id, entete, decouper_en_unites(texte, TAILLE_MAX),
            meta, TAILLE_MAX)


# ---------- 2. CVE (NVD) ----------
def description_en(cve):
    for d in cve.get("descriptions", []):
        if d.get("lang") == "en":
            return d.get("value", "")
    return ""


def infos_cvss(cve):
    for cle in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV40"):
        mesures = cve.get("metrics", {}).get(cle)
        if mesures:
            donnees = mesures[0]["cvssData"]
            return donnees.get("baseScore"), donnees.get("baseSeverity")
    return None, None


with open(os.path.join("data", "raw", "cve", "cve_celebres.json"),
          encoding="utf-8") as f:
    cves = dict(json.load(f))
with open(os.path.join("data", "raw", "cve", "cve_recents.json"),
          encoding="utf-8") as f:
    for c in json.load(f):
        cves.setdefault(c["id"], c)

for cve_id, c in cves.items():
    score, gravite = infos_cvss(c)
    score_txt = f"{score} ({gravite})" if score is not None else "not available"
    statut = c.get("vulnStatus", "unknown")
    publie = c.get("published", "")[:10]
    modifie = c.get("lastModified", "")[:10]
    meta = {
        "source": "nvd",
        "title": cve_id,
        "date": modifie,
        "published": publie,
        "version": "",
        "status": statut,
        "cvss": str(score) if score is not None else "n/a",
        "trust": "trusted",
    }
    entete = (f"[NVD {cve_id}] CVSS base score: {score_txt}. "
              f"Status: {statut}. Published: {publie}. Last modified: {modifie}.")
    texte = nettoyer(description_en(c))
    ajouter(cve_id, entete, decouper_en_unites(texte, TAILLE_MAX),
            meta, TAILLE_MAX)


# ---------- 3. Procédures ----------
for chemin in sorted(glob.glob(os.path.join("data", "raw", "procedures", "*.txt"))):
    with open(chemin, encoding="utf-8") as f:
        contenu = f.read()
    entete_txt, corps = contenu.split("\n\n", 1)
    champs = dict(l.split(": ", 1) for l in entete_txt.splitlines() if ": " in l)
    meta = {
        "source": "procedure",
        "title": champs.get("Title", ""),
        "date": champs.get("Date", ""),
        "version": champs.get("Version", ""),
        "status": champs.get("Status", ""),
        "related": champs.get("Related", ""),
        "trust": champs.get("Trust", "unknown").split()[0],
    }
    entete = (f"[Procedure {champs.get('ID', '')}] {champs.get('Title', '')} "
              f"(related: {champs.get('Related', '')})")
    lignes = [l.strip() for l in corps.splitlines() if l.strip()]
    ajouter(champs.get("ID", os.path.basename(chemin)), entete, lignes,
            meta, TAILLE_PROC)


# ---------- Sauvegarde ----------
os.makedirs(os.path.dirname(SORTIE), exist_ok=True)
with open(SORTIE, "w", encoding="utf-8") as f:
    for p in passages:
        f.write(json.dumps(p, ensure_ascii=False) + "\n")


# ---------- Résumé ----------
print("===== PASSAGES CRÉÉS =====")
print("Total :", len(passages), "->", SORTIE)
print("Par source :", dict(Counter(p["metadata"]["source"] for p in passages)))
print("ATT&CK par statut :", dict(Counter(
    p["metadata"]["status"] for p in passages
    if p["metadata"]["source"] == "mitre-attack")))
longueurs = [len(p["text"]) for p in passages]
print("Longueur (caractères) : moyenne", round(sum(longueurs) / len(longueurs)),
      "| maximum", max(longueurs))
ids = [p["chunk_id"] for p in passages]
print("Identifiants dupliqués :", len(ids) - len(set(ids)))

for chunk_id in ("CVE-2021-44228#0", "T1566#0", "PROC-001#0"):
    for p in passages:
        if p["chunk_id"] == chunk_id:
            print("\n--- Exemple", chunk_id, "---")
            print(p["text"][:400])
            print("Métadonnées :", p["metadata"])
            break