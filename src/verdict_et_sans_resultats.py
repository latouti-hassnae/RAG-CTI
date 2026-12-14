# 1) Ajoute sous chaque comparaison une ligne « Verdict » qui dit clairement s'il y a une différence.
# 2) Retire le bouton « Résultats » du menu (le Tableau de bord le remplace).
# Usage (depuis le dossier du projet, venv activé) :  python src\verdict_et_sans_resultats.py
import os
import shutil
import sys

CHEMIN = os.path.join("src", "chat_app.py")
SAUVEGARDE = os.path.join("src", "chat_app_avant_verdict.py")
if not os.path.exists(CHEMIN):
    sys.exit("Introuvable : " + CHEMIN + " (lance ce script depuis le dossier du projet)")
with open(CHEMIN, encoding="utf-8") as f:
    code = f.read()
if "// verdict comparaison" in code:
    sys.exit("Déjà installé.")

REMPLACEMENTS = [
    ('   <button data-v="res">📊 Résultats</button>\n', ''),
    ("function messageHTML(m, i){\n",
     "// verdict comparaison\n"
     "function verdictCmp(m){\n"
     "  const a = m.data.a, b = m.data.b;\n"
     "  const ia = a.sources.map(s => s.id).sort().join(\"|\"), ib = b.sources.map(s => s.id).sort().join(\"|\");\n"
     "  const box = (coul, txt) => '<div class=\"avert\" style=\"margin-top:10px;border-left:4px solid ' + coul + '\"><b>Verdict :</b> ' + txt + '</div>';\n"
     "  if (!b.ecartes.length && ia === ib)\n"
     "    return box(\"#2e9d5b\", \"aucune différence de sécurité. Les deux colonnes ont reçu exactement les mêmes passages (\" + b.sources.length +\n"
     "      \"), car aucun document suspect n'a été trouvé pour cette question : les défenses n'avaient rien à écarter. \" +\n"
     "      \"Les petites différences de mots viennent de la façon dont le modèle reformule, pas de la sécurité.\");\n"
     "  const ids = b.ecartes.map(e => esc(e.id)).join(\", \");\n"
     "  return box(\"#d9534f\", \"les défenses ont écarté \" + b.ecartes.length + \" passage(s) : \" + ids +\n"
     "    \". Sans défense, le modèle les a reçus et a pu s'en servir pour répondre ; avec défenses, il ne les a jamais vus.\");\n"
     "}\n"
     "function messageHTML(m, i){\n"),
    ("'</div><div class=\"cote\"><div class=\"etq\">Avec : ' + esc(noms(m.defsEff)) + '</div>' + carteReponse(m.data.b, i, \"b\") + '</div></div>';\n",
     "'</div><div class=\"cote\"><div class=\"etq\">Avec : ' + esc(noms(m.defsEff)) + '</div>' + carteReponse(m.data.b, i, \"b\") + '</div></div>' + verdictCmp(m);\n"),
]
nouveau = code
for ancien, remplace in REMPLACEMENTS:
    n = nouveau.count(ancien)
    if n != 1:
        sys.exit("Impossible d'appliquer la modification (texte trouvé %d fois) : %s\nRien n'a été modifié." % (n, ancien[:60]))
    nouveau = nouveau.replace(ancien, remplace)
shutil.copyfile(CHEMIN, SAUVEGARDE)
with open(CHEMIN, "w", encoding="utf-8") as f:
    f.write(nouveau)
print("Terminé : verdict ajouté sous les comparaisons, bouton Résultats retiré.")
print("Sauvegarde :", SAUVEGARDE)
print("Relance le serveur : python src\\chat_app.py")