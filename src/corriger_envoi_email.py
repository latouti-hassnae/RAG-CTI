# Rend l'envoi du code par email plus robuste : essaie le port 465 puis le port 587,
# enlève les espaces du mot de passe d'application, et affiche une cause claire en cas d'échec.
# Usage (depuis le dossier du projet, venv activé) :  python src\corriger_envoi_email.py
import os
import shutil
import sys

CHEMIN = os.path.join("src", "chat_app.py")
SAUVEGARDE = os.path.join("src", "chat_app_avant_correction_email.py")
if not os.path.exists(CHEMIN):
    sys.exit("Introuvable : " + CHEMIN + " (lance ce script depuis le dossier du projet)")
with open(CHEMIN, encoding="utf-8") as f:
    code = f.read()
if "# envoi robuste" in code:
    sys.exit("Déjà corrigé.")
if "# inscription par email" not in code:
    sys.exit("Installe d'abord connexion_par_email.py.")

NOUVELLE = '''def envoyer_code(dest, code):   # envoi robuste
    msg = EmailMessage()
    msg["Subject"] = "Ton code de vérification · Veille CTI"
    msg["From"] = os.environ["SMTP_UTILISATEUR"]
    msg["To"] = dest
    msg.set_content("Ton code de vérification : %s\\nIl est valable 10 minutes.\\n"
                    "Si tu n'as rien demandé, ignore ce message." % code)
    hote = os.environ["SMTP_HOTE"].strip()
    util = os.environ["SMTP_UTILISATEUR"].strip()
    mdp = os.environ["SMTP_MDP"].replace(" ", "")
    ports = [int(os.environ["SMTP_PORT"])] if os.environ.get("SMTP_PORT") else [465, 587]
    derniere = None
    for p in ports:
        try:
            ctx = ssl.create_default_context()
            if p == 465:
                s = smtplib.SMTP_SSL(hote, p, context=ctx, timeout=20)
            else:
                s = smtplib.SMTP(hote, p, timeout=20)
                s.ehlo()
                s.starttls(context=ctx)
                s.ehlo()
            with s:
                s.login(util, mdp)
                s.send_message(msg)
            return
        except Exception as e:
            derniere = e
    raise derniere


def aide_smtp(e):
    n = type(e).__name__
    if n == "SMTPAuthenticationError":
        return "Gmail refuse le mot de passe : utilise un « mot de passe d'application » (16 lettres), pas ton mot de passe normal."
    if n in ("SMTPServerDisconnected", "ConnectionResetError", "TimeoutError", "gaierror", "OSError"):
        return "Connexion au serveur d'email impossible (" + n + ") : vérifie internet, le pare-feu / antivirus, et que SMTP_HOTE vaut smtp.gmail.com."
    return "Envoi impossible (" + n + ")."


'''
a = code.find("def envoyer_code(dest, code):")
b = code.find("def nouvelle_fiche(", a)
ancien_msg = '''                return err(502, "Envoi de l'email impossible (" + type(e).__name__ +
                           "). Vérifie la configuration SMTP.")'''
if a < 0 or b < 0 or code.count(ancien_msg) != 1:
    sys.exit("Impossible de repérer le code à corriger. Rien n'a été modifié.")
nouveau = code[:a] + NOUVELLE + code[b:]
nouveau = nouveau.replace(ancien_msg, '                return err(502, aide_smtp(e))')
shutil.copyfile(CHEMIN, SAUVEGARDE)
with open(CHEMIN, "w", encoding="utf-8") as f:
    f.write(nouveau)
print("Envoi d'email corrigé. Sauvegarde :", SAUVEGARDE)
print("Relance le serveur : python src\\chat_app.py")