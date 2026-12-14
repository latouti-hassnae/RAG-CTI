# Remet le chat "normal" (une question = une réponse) et ajoute, sous chaque réponse
# de l'administrateur, un bouton « Voir la comparaison sans / avec défenses ».
# Si tu avais installé comparaison_permanente.py, elle est annulée automatiquement.
# Usage (depuis le dossier du projet, venv activé) :  python src\comparaison_a_la_demande.py
import os
import shutil
import sys

CHEMIN = os.path.join("src", "chat_app.py")
SAUVEGARDE = os.path.join("src", "chat_app_avant_comparaison_demande.py")
if not os.path.exists(CHEMIN):
    sys.exit("Introuvable : " + CHEMIN + " (lance ce script depuis le dossier du projet)")
with open(CHEMIN, encoding="utf-8") as f:
    code = f.read()
if "// comparaison a la demande" in code:
    sys.exit("La comparaison à la demande est déjà installée.")

# 1) annuler la comparaison permanente si elle est présente (facultatif)
PERM = '  if (mode === "ask" && ADMIN) mode = "compare";   // comparaison permanente\n'
code = code.replace(PERM, "")

# 2) bouton sous la réponse + fonction + gestion du clic
REMPLACEMENTS = [
    ('    corps = carteReponse(m.data, i, "");\n',
     '    corps = carteReponse(m.data, i, "");\n'
     '    // comparaison a la demande\n'
     '    { const c0 = courante(), suiv = c0 && c0.messages[i + 1];\n'
     '      if (ADMIN && !(suiv && suiv.mode === "compare"))\n'
     '        corps += \'<div class="cmpbar" style="margin:8px 0 0"><button class="btn" data-act="cmp" data-i="\' + i + \'">⚖ Voir la comparaison sans / avec défenses</button></div>\'; }\n'),
    ('function donnees(i, side){\n',
     'async function comparerCette(i){\n'
     '  if (S.occupe) return;\n'
     '  const c = courante(), src = c.messages[i];\n'
     '  const defsEff = (src.defs && src.defs.length) ? src.defs : TOUTES;\n'
     '  const m = {role:"assistant", mode:"compare", etat:"attente", base:src.base, defs:defsEff,\n'
     '    defsEff:defsEff, q:src.q, offline:false, raison:""};\n'
     '  c.messages.push(m);\n'
     '  S.occupe = true; S.drawer = null; render(true);\n'
     '  try{\n'
     '    const d = await api("/compare", {question:src.q, base:src.base, defenses:defsEff});\n'
     '    if (d.erreur){ m.etat = "erreur"; m.erreur = d.erreur; } else { m.etat = "ok"; m.data = d; }\n'
     '  }catch(err){\n'
     '    m.etat = "erreur";\n'
     '    m.erreur = "Impossible de joindre le serveur local (" + err + ").";\n'
     '  }\n'
     '  S.occupe = false; sauver(); render(true);\n'
     '}\n'
     'function donnees(i, side){\n'),
    ('  else if (act === "reg"){ S.reg = false; render(false); }\n',
     '  else if (act === "cmp") comparerCette(i);\n'
     '  else if (act === "reg"){ S.reg = false; render(false); }\n'),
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
print("Terminé : une question = une réponse, avec un bouton pour comparer sans / avec défenses.")
print("Sauvegarde :", SAUVEGARDE)
print("Relance le serveur : python src\\chat_app.py")