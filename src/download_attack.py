import os
import time
import urllib.request

URL = ("https://raw.githubusercontent.com/mitre-attack/attack-stix-data/"
       "master/enterprise-attack/enterprise-attack.json")
DEST = os.path.join("data", "raw", "attack", "enterprise-attack.json")
BLOC = 64 * 1024


def taille_distante():
    requete = urllib.request.Request(URL, method="HEAD")
    with urllib.request.urlopen(requete, timeout=30) as reponse:
        return int(reponse.headers["Content-Length"])


def taille_locale():
    return os.path.getsize(DEST) if os.path.exists(DEST) else 0


total = None
for tentative in range(1, 31):
    try:
        if total is None:
            total = taille_distante()
            print(f"Taille totale du fichier : {total / 1e6:.1f} Mo")
        if taille_locale() >= total:
            break
        print(f"\nTentative {tentative} : reprise à {taille_locale() / 1e6:.1f} Mo")
        requete = urllib.request.Request(
            URL, headers={"Range": f"bytes={taille_locale()}-"})
        with urllib.request.urlopen(requete, timeout=30) as reponse:
            if reponse.status == 206:
                mode, recu = "ab", taille_locale()
            else:
                mode, recu = "wb", 0
            with open(DEST, mode) as f:
                while True:
                    morceau = reponse.read(BLOC)
                    if not morceau:
                        break
                    f.write(morceau)
                    recu += len(morceau)
                    print(f"\r{recu / 1e6:.1f} / {total / 1e6:.1f} Mo",
                          end="", flush=True)
    except Exception as erreur:
        print("\nInterruption :", erreur)
        time.sleep(5)

if total is not None and taille_locale() >= total:
    print("\nTéléchargement terminé :", DEST)
else:
    print("\nTéléchargement incomplet : relance le script, il reprendra là où il s'est arrêté.")