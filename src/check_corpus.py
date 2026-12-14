import glob
import json
import os

print("===== CONTRÔLE DU CORPUS =====\n")

# --- ATT&CK ---
with open(os.path.join("data", "raw", "attack", "enterprise-attack.json"),
          encoding="utf-8") as f:
    objets = json.load(f)["objects"]
techniques = [o for o in objets if o.get("type") == "attack-pattern"]
actives = [o for o in techniques
           if not o.get("revoked") and not o.get("x_mitre_deprecated")]
print("ATT&CK : ", len(techniques), "techniques au total,",
      len(actives), "actives,",
      len(techniques) - len(actives), "révoquées ou dépréciées")

# --- CVE ---
def description_en(cve):
    for d in cve.get("descriptions", []):
        if d.get("lang") == "en":
            return d.get("value", "")
    return ""

with open(os.path.join("data", "raw", "cve", "cve_celebres.json"),
          encoding="utf-8") as f:
    celebres = json.load(f)
with open(os.path.join("data", "raw", "cve", "cve_recents.json"),
          encoding="utf-8") as f:
    recents = json.load(f)

sans_desc = [i for i, c in celebres.items() if not description_en(c)]
sans_desc += [c["id"] for c in recents if not description_en(c)]
statuts = {}
for c in list(celebres.values()) + recents:
    s = c.get("vulnStatus", "inconnu")
    statuts[s] = statuts.get(s, 0) + 1

print("CVE :    ", len(celebres), "célèbres +", len(recents), "récents")
print("          statuts :", statuts)
print("          sans description anglaise :", len(sans_desc),
      sans_desc[:5] if sans_desc else "")

# --- Procédures ---
fichiers = sorted(glob.glob(os.path.join("data", "raw", "procedures", "*.txt")))
print("Procédures :", len(fichiers), "fichiers")
for chemin in fichiers:
    taille = os.path.getsize(chemin)
    print("          ", os.path.basename(chemin), "-", taille, "octets")

print("\nTotal estimé de passages à indexer (avant découpage) :",
      len(actives) + len(celebres) + len(recents) + len(fichiers))