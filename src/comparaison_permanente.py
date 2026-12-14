# Fait comparer automatiquement "sans défense" / "avec défenses" à chaque question
# de l'administrateur, et garde les outils de démonstration toujours visibles.
# Usage (depuis le dossier du projet) :  python src\comparaison_permanente.py
import os
import shutil
import sys

CHEMIN = os.path.join("src", "chat_app.py")
SAUVEGARDE = os.path.join("src", "chat_app_avant_comparaison.py")
if not os.path.exists(CHEMIN):
    sys.exit("Introuvable : " + CHEMIN + " (lance ce script depuis le dossier du projet)")
with open(CHEMIN, encoding="utf-8") as f:
    code = f.read()
if "// comparaison permanente" in code:
    sys.exit("La comparaison permanente est déjà installée.")

REMPLACEMENTS = [
    ("async function envoyer(mode){\n  if (S.occupe) return;",
     "async function envoyer(mode){\n  if (S.occupe) return;\n"
     "  if (mode === \"ask\" && ADMIN) mode = \"compare\";   // comparaison permanente\n"),
    ("    S.demo = !!o.demo;\n", "    S.demo = true;\n"),
]
nouveau = code
for ancien, remplace in REMPLACEMENTS:
    n = nouveau.count(ancien)
    if n != 1:
        sys.exit("Impossible d'appliquer la modification (texte trouvé %d fois) : %s\n"
                 "Rien n'a été modifié." % (n, ancien[:60]))
    nouveau = nouveau.replace(ancien, remplace)
shutil.copyfile(CHEMIN, SAUVEGARDE)
with open(CHEMIN, "w", encoding="utf-8") as f:
    f.write(nouveau)
print("Comparaison permanente installée. Sauvegarde :", SAUVEGARDE)
print("Relance le serveur : python src\\chat_app.py")