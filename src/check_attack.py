import json
import os

chemin = os.path.join("data", "raw", "attack", "enterprise-attack.json")
print("Taille du fichier :", round(os.path.getsize(chemin) / 1e6, 1), "Mo")

with open(chemin, encoding="utf-8") as f:
    bundle = json.load(f)
objets = bundle["objects"]
print("Nombre d'objets STIX :", len(objets))

techniques = [o for o in objets
              if o.get("type") == "attack-pattern"
              and not o.get("revoked")
              and not o.get("x_mitre_deprecated")]
print("Techniques et sous-techniques actives :", len(techniques))

for o in objets:
    if o.get("type") == "x-mitre-collection":
        print("Version ATT&CK :", o.get("x_mitre_version"), "|", o.get("name"))
        break
else:
    print("Version ATT&CK : non trouvée dans le fichier")

for t in techniques:
    ids = [r.get("external_id") for r in t.get("external_references", [])]
    if "T1566" in ids:
        print("\nExemple :", t["name"])
        print(t["description"][:300], "...")
        break