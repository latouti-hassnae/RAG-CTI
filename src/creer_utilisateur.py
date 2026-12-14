import getpass
import hashlib
import json
import os
import re
import secrets

CHEMIN = os.path.join("data", "users.json")
ITERATIONS = 200_000

nom = input("Identifiant (3 à 30 caractères : lettres, chiffres, . _ -) : ").strip().lower()
if not re.fullmatch(r"[a-z0-9._-]{3,30}", nom):
    raise SystemExit("Identifiant invalide.")
role = input("Rôle (admin ou analyste) : ").strip().lower()
if role not in ("admin", "analyste"):
    raise SystemExit("Rôle invalide : tape admin ou analyste.")
mdp = getpass.getpass("Mot de passe (8 caractères minimum, invisible à la saisie) : ")
if len(mdp) < 8:
    raise SystemExit("Mot de passe trop court.")
if mdp != getpass.getpass("Confirme le mot de passe : "):
    raise SystemExit("Les deux mots de passe sont différents.")

sel = secrets.token_bytes(16)
empreinte = hashlib.pbkdf2_hmac("sha256", mdp.encode("utf-8"), sel,
                                ITERATIONS).hex()
utilisateurs = {}
if os.path.exists(CHEMIN):
    with open(CHEMIN, encoding="utf-8") as f:
        utilisateurs = json.load(f)
utilisateurs[nom] = {"role": role, "sel": sel.hex(),
                     "iterations": ITERATIONS, "hash": empreinte}
with open(CHEMIN, "w", encoding="utf-8") as f:
    json.dump(utilisateurs, f, indent=1)
print(f"Compte enregistré : {nom} ({role})")