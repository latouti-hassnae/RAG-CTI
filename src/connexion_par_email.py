# Connexion par email + création de compte ouverte à tout le monde.
#  - Onglets « Se connecter » / « Créer un compte » sur la page d'entrée.
#  - Le compte se crée avec un email + un mot de passe (8 caractères minimum), rôle « analyste ».
#  - Si tu configures un envoi d'email (variables SMTP_*), un code à 6 chiffres est envoyé
#    pour vérifier que l'adresse est réelle. Sinon le compte est créé directement.
#  - Ton compte admin reste le seul admin. Les anciens comptes (identifiants simples) marchent toujours.
# Prérequis : nouvelle_connexion.py déjà installé.
# Usage (depuis le dossier du projet, venv activé) :  python src\connexion_par_email.py
import os
import shutil
import sys

CHEMIN = os.path.join("src", "chat_app.py")
SAUVEGARDE = os.path.join("src", "chat_app_avant_email.py")
if not os.path.exists(CHEMIN):
    sys.exit("Introuvable : " + CHEMIN + " (lance ce script depuis le dossier du projet)")
with open(CHEMIN, encoding="utf-8") as f:
    code = f.read()
if "# inscription par email" in code:
    sys.exit("La connexion par email est déjà installée.")
if "<!-- login v2 -->" not in code:
    sys.exit("Installe d'abord nouvelle_connexion.py, puis relance ce script.")

AIDES = '''# inscription par email
import re
import smtplib
import ssl
from email.message import EmailMessage

EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+\\-]+@[A-Za-z0-9.\\-]+\\.[A-Za-z]{2,}$")
EN_ATTENTE = {}


def smtp_pret():
    return all(os.environ.get(k) for k in ("SMTP_HOTE", "SMTP_UTILISATEUR", "SMTP_MDP"))


def envoyer_code(dest, code):
    msg = EmailMessage()
    msg["Subject"] = "Ton code de vérification · Veille CTI"
    msg["From"] = os.environ["SMTP_UTILISATEUR"]
    msg["To"] = dest
    msg.set_content("Ton code de vérification : %s\\nIl est valable 10 minutes.\\n"
                    "Si tu n'as rien demandé, ignore ce message." % code)
    port = int(os.environ.get("SMTP_PORT", "465"))
    with smtplib.SMTP_SSL(os.environ["SMTP_HOTE"], port,
                          context=ssl.create_default_context(), timeout=20) as s:
        s.login(os.environ["SMTP_UTILISATEUR"], os.environ["SMTP_MDP"])
        s.send_message(msg)


def nouvelle_fiche(mdp, email):
    sel = secrets.token_bytes(16)
    return {"sel": sel.hex(), "iterations": 200_000, "hash": hacher(mdp, sel, 200_000),
            "role": "analyste", "email": email}


def enregistrer(email, fiche):
    with LOCK:
        u = utilisateurs()
        if email in u:
            return False
        u[email] = fiche
        os.makedirs("data", exist_ok=True)
        tmp = USERS_PATH + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(u, f, indent=2)
        os.replace(tmp, USERS_PATH)
    return True


'''

METHODE = '''
    def _ouvrir_session(self, nom, role, corps):
        for cle in [k for k, v in SESSIONS.items() if v["exp"] < time.time()]:
            del SESSIONS[cle]
        jeton = secrets.token_urlsafe(32)
        SESSIONS[jeton] = {"user": nom, "role": role, "exp": time.time() + DUREE_SESSION}
        self._envoyer(200, json.dumps(corps), entetes={
            "Set-Cookie": f"sid={jeton}; HttpOnly; SameSite=Strict; Path=/; "
                          f"Max-Age={DUREE_SESSION}"})

    def _inscription(self, demande):
        def err(c, msg):
            self._envoyer(c, json.dumps({"erreur": msg}))
        email = str(demande.get("email", "")).strip().lower()[:80]
        mdp = str(demande.get("password", ""))[:200]
        code = str(demande.get("code", "")).strip()[:10]
        if not EMAIL_RE.match(email):
            return err(400, "Adresse email invalide.")
        time.sleep(0.3)
        maintenant = time.time()
        for k in [k for k, v in EN_ATTENTE.items() if v["exp"] < maintenant]:
            del EN_ATTENTE[k]
        if code:                                   # étape 2 : vérification du code
            p = EN_ATTENTE.get(email)
            if not p:
                return err(400, "Code expiré : recommence l'inscription.")
            if not hmac.compare_digest(p["code"], code):
                p["essais"] += 1
                if p["essais"] >= 5:
                    del EN_ATTENTE[email]
                return err(401, "Code incorrect.")
            del EN_ATTENTE[email]
            if not enregistrer(email, p["fiche"]):
                return err(409, "Un compte existe déjà avec cet email.")
            audit(email, "inscription", role="analyste", email_verifie=True)
            return self._ouvrir_session(email, "analyste", {"ok": True, "etape": "fini"})
        if len(mdp) < 8:
            return err(400, "Mot de passe trop court (8 caractères minimum).")
        if email in utilisateurs():
            return err(409, "Un compte existe déjà avec cet email : connecte-toi.")
        fiche = nouvelle_fiche(mdp, email)
        if smtp_pret():                            # étape 1 : envoi du code
            ancien = EN_ATTENTE.get(email)
            if ancien and maintenant - ancien["envoi"] < 30:
                return err(429, "Attends 30 secondes avant de redemander un code.")
            if len(EN_ATTENTE) > 200:
                return err(429, "Trop de demandes en cours, réessaie plus tard.")
            c = "%06d" % secrets.randbelow(10 ** 6)
            try:
                envoyer_code(email, c)
            except Exception as e:
                audit(email, "inscription_email_echec", erreur=type(e).__name__)
                return err(502, "Envoi de l'email impossible (" + type(e).__name__ +
                           "). Vérifie la configuration SMTP.")
            EN_ATTENTE[email] = {"fiche": fiche, "code": c, "exp": maintenant + 600,
                                 "essais": 0, "envoi": maintenant}
            audit(email, "inscription_code_envoye")
            return self._envoyer(200, json.dumps({"ok": True, "etape": "code"}))
        if not enregistrer(email, fiche):          # sans SMTP : création directe
            return err(409, "Un compte existe déjà avec cet email.")
        audit(email, "inscription", role="analyste", email_verifie=False)
        return self._ouvrir_session(email, "analyste", {"ok": True, "etape": "fini"})
'''

FORM = r'''<div class="droite"><form class="carte" onsubmit="envoi(event)">
 <div class="cle">🔐</div>
 <h2 id="titre">Connexion</h2><div class="mut" id="sous">Accède à l'assistant avec ton compte.</div>
 <div class="onglets"><button type="button" id="t-con" class="on" onclick="onglet('con')">Se connecter</button><button type="button" id="t-ins" onclick="onglet('ins')">Créer un compte</button></div>
 <label for="u" id="l-u">Email ou identifiant</label>
 <div class="champ"><input id="u" autocomplete="username" autofocus></div>
 <label for="p">Mot de passe</label>
 <div class="champ"><input id="p" type="password" autocomplete="current-password" style="padding-right:74px">
  <button type="button" class="oeil" id="oeil" onclick="montrer()">Afficher</button></div>
 <div id="b-p2" hidden><label for="p2">Confirme le mot de passe</label>
  <div class="champ"><input id="p2" type="password" autocomplete="new-password"></div></div>
 <div id="b-code" hidden><label for="c">Code reçu par email</label>
  <div class="champ"><input id="c" inputmode="numeric" maxlength="6" autocomplete="one-time-code" placeholder="6 chiffres"></div></div>
 <button type="submit" class="go" id="go">Se connecter</button><div id="err"></div><div id="info"></div>
 <div class="pied"><span>🔒</span><span>Mots de passe hachés (PBKDF2), toutes les actions sont journalisées. Un compte créé ici a le rôle « analyste ».</span></div>
</form></div>
<script>
let mode = "con", etape = 0;
const $$ = id => document.getElementById(id);
function onglet(m){ mode = m; etape = 0; $$("err").textContent = ""; $$("info").textContent = ""; maj(); }
function maj(){
 const ins = mode === "ins";
 $$("t-con").classList.toggle("on", !ins); $$("t-ins").classList.toggle("on", ins);
 $$("titre").textContent = ins ? "Créer un compte" : "Connexion";
 $$("sous").textContent = ins ? "Une adresse email et un mot de passe suffisent." : "Accède à l'assistant avec ton compte.";
 $$("l-u").textContent = ins ? "Adresse email" : "Email ou identifiant";
 $$("b-p2").hidden = !(ins && etape === 0);
 $$("b-code").hidden = !(ins && etape === 1);
 $$("u").disabled = ins && etape === 1; $$("p").disabled = ins && etape === 1;
 $$("go").textContent = !ins ? "Se connecter" : (etape === 1 ? "Valider le code" : "Créer mon compte");
 $$("p").autocomplete = ins ? "new-password" : "current-password";
}
function montrer(){
 const p = $$("p"), b = $$("oeil");
 const vu = p.type === "text"; p.type = vu ? "password" : "text"; b.textContent = vu ? "Afficher" : "Masquer";
}
async function envoi(e){
 e.preventDefault();
 const go = $$("go"), err = $$("err"), lib = go.textContent;
 err.textContent = ""; $$("info").textContent = "";
 if (mode === "ins" && etape === 0 && $$("p").value !== $$("p2").value){ err.textContent = "Les deux mots de passe sont différents."; return; }
 go.disabled = true; go.textContent = "Patiente…";
 try{
  let url = "/login", corps = {user:$$("u").value, password:$$("p").value};
  if (mode === "ins"){ url = "/inscription"; corps = {email:$$("u").value, password:$$("p").value}; if (etape === 1) corps.code = $$("c").value; }
  const r = await fetch(url, {method:"POST", headers:{"Content-Type":"application/json"}, body:JSON.stringify(corps)});
  const d = await r.json();
  if (d.ok && d.etape === "code"){ etape = 1; maj(); $$("info").textContent = "Un code à 6 chiffres a été envoyé à " + $$("u").value + ". Il est valable 10 minutes."; go.disabled = false; return; }
  if (d.ok){ location.reload(); return; }
  err.textContent = d.erreur || "Erreur";
 }catch(x){ err.textContent = "Impossible de joindre le serveur local."; }
 go.disabled = false; go.textContent = lib;
}
</script></body></html>"""
'''
CSS = ('.onglets{display:flex;gap:6px;background:var(--gris);padding:4px;border-radius:12px;margin-top:16px}\n'
       '.onglets button{flex:1;border:0;background:none;color:var(--mut);padding:8px;border-radius:9px;'
       'font-size:13px;font-weight:600;cursor:pointer}\n'
       '.onglets button.on{background:var(--panel);color:var(--acc);box-shadow:0 1px 4px var(--ombre)}\n'
       '#info{color:var(--vert);background:var(--vertbg);font-size:13px;border-radius:9px;padding:9px 12px;margin-top:14px}\n'
       '#info:empty{display:none}\n'
       '@media(max-width:860px){body{grid-template-columns:1fr}.gauche{display:none}}')

nouveau = code
# 1) pages : formulaire + script de la page de connexion
a = nouveau.find('<div class="droite"><form class="carte" onsubmit="connexion(event)">')
fin = '</script></body></html>"""\n'
b = nouveau.find(fin, a)
if a < 0 or b < 0:
    sys.exit("Impossible de repérer le formulaire de connexion. Rien n'a été modifié.")
nouveau = nouveau[:a] + FORM + nouveau[b + len(fin):]

REMPLACEMENTS = [
    ('@media(max-width:860px){body{grid-template-columns:1fr}.gauche{display:none}}', CSS),
    ('# ------------------------------------------------------------- interface\n',
     AIDES + '# ------------------------------------------------------------- interface\n'),
    ('        nom = str(demande.get("user", "")).strip().lower()[:40]\n',
     '        nom = str(demande.get("user", "")).strip().lower()[:80]\n'),
    ('            if self.path == "/login":\n                self._connexion(demande)\n                return\n',
     '            if self.path == "/login":\n                self._connexion(demande)\n                return\n'
     '            if self.path == "/inscription":\n                self._inscription(demande)\n                return\n'),
    ('\n\nprint(f"Assistant prêt', METHODE + '\n\nprint(f"Assistant prêt'),
    ('ThreadingHTTPServer(("127.0.0.1", PORT), Handler)',
     'ThreadingHTTPServer((os.environ.get("CTI_HOTE", "127.0.0.1"), PORT), Handler)'),
]
for ancien, remplace in REMPLACEMENTS:
    n = nouveau.count(ancien)
    if n != 1:
        sys.exit("Impossible d'appliquer la modification (texte trouvé %d fois) : %s\nRien n'a été modifié." % (n, ancien[:60]))
    nouveau = nouveau.replace(ancien, remplace)
shutil.copyfile(CHEMIN, SAUVEGARDE)
with open(CHEMIN, "w", encoding="utf-8") as f:
    f.write(nouveau)
print("Connexion par email installée. Sauvegarde :", SAUVEGARDE)
print("Relance le serveur : python src\\chat_app.py  puis Ctrl+F5 dans le navigateur.")