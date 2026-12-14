import json
import os
import time
import urllib.parse
import urllib.request
from datetime import datetime, timedelta, timezone

API = "https://services.nvd.nist.gov/rest/json/cves/2.0"
DOSSIER = os.path.join("data", "raw", "cve")
PAUSE = 7          # secondes entre deux requêtes (limite sans clé : ~5 / 30 s)
MAX_RECENTS = 300  # nombre maximum de CVE récents à garder

CVE_CELEBRES = [
    "CVE-2021-44228", "CVE-2021-45046", "CVE-2014-0160", "CVE-2014-6271",
    "CVE-2017-0144", "CVE-2017-5638", "CVE-2019-0708", "CVE-2020-1472",
    "CVE-2021-34527", "CVE-2021-26855", "CVE-2022-22965", "CVE-2022-30190",
    "CVE-2023-34362", "CVE-2023-4966", "CVE-2024-3094", "CVE-2023-44487",
    "CVE-2021-4034", "CVE-2022-0847", "CVE-2016-5195", "CVE-2018-13379",
    "CVE-2019-19781", "CVE-2023-23397", "CVE-2024-6387", "CVE-2020-0601",
    "CVE-2017-11882",
]


def appeler_api(parametres):
    url = API + "?" + urllib.parse.urlencode(parametres)
    requete = urllib.request.Request(
        url, headers={"User-Agent": "projet-rag-cti-etudiant"})
    for tentative in range(1, 6):
        try:
            with urllib.request.urlopen(requete, timeout=60) as reponse:
                donnees = json.load(reponse)
            time.sleep(PAUSE)
            return donnees
        except Exception as erreur:
            print(f"  Échec (tentative {tentative}/5) : {erreur}")
            time.sleep(30)
    return None


def score_cvss(cve):
    for cle in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV40"):
        mesures = cve.get("metrics", {}).get(cle)
        if mesures:
            return mesures[0]["cvssData"].get("baseScore")
    return None


os.makedirs(DOSSIER, exist_ok=True)

# ---------- Lot 1 : CVE célèbres (un par un, avec reprise) ----------
chemin_celebres = os.path.join(DOSSIER, "cve_celebres.json")
celebres = {}
if os.path.exists(chemin_celebres):
    with open(chemin_celebres, encoding="utf-8") as f:
        celebres = json.load(f)

for i, cve_id in enumerate(CVE_CELEBRES, 1):
    if cve_id in celebres:
        continue
    print(f"[{i}/{len(CVE_CELEBRES)}] {cve_id}")
    donnees = appeler_api({"cveId": cve_id})
    if donnees and donnees.get("vulnerabilities"):
        celebres[cve_id] = donnees["vulnerabilities"][0]["cve"]
        with open(chemin_celebres, "w", encoding="utf-8") as f:
            json.dump(celebres, f, ensure_ascii=False, indent=1)
    else:
        print("  Non récupéré")

# ---------- Lot 2 : CVE récents de gravité critique ----------
fin = datetime.now(timezone.utc)
debut = fin - timedelta(days=119)
format_date = "%Y-%m-%dT%H:%M:%S.000"
parametres = {
    "pubStartDate": debut.strftime(format_date),
    "pubEndDate": fin.strftime(format_date),
    "cvssV3Severity": "CRITICAL",
    "resultsPerPage": 100,
    "startIndex": 0,
}
recents = []
print("\nCVE récents critiques :", parametres["pubStartDate"], "->",
      parametres["pubEndDate"])
while len(recents) < MAX_RECENTS:
    donnees = appeler_api(parametres)
    if not donnees:
        break
    lot = [v["cve"] for v in donnees.get("vulnerabilities", [])]
    recents.extend(lot)
    total = donnees.get("totalResults", 0)
    print(f"  {len(recents)} récupérés sur {total} disponibles")
    parametres["startIndex"] += len(lot)
    if not lot or parametres["startIndex"] >= total:
        break
recents = recents[:MAX_RECENTS]
with open(os.path.join(DOSSIER, "cve_recents.json"), "w",
          encoding="utf-8") as f:
    json.dump(recents, f, ensure_ascii=False, indent=1)

# ---------- Résumé ----------
print("\n===== RÉSUMÉ =====")
print("CVE célèbres :", len(celebres), "/", len(CVE_CELEBRES))
print("CVE récents  :", len(recents))
exemple = celebres.get("CVE-2021-44228")
if exemple:
    print("\nExemple Log4Shell :")
    print("  publié     :", exemple.get("published"))
    print("  modifié    :", exemple.get("lastModified"))
    print("  statut     :", exemple.get("vulnStatus"))
    print("  score CVSS :", score_cvss(exemple))