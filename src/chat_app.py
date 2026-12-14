import hashlib
import hmac
import json
import os
import secrets
import threading
import time
import traceback
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

# Le modèle d'embeddings est déjà en cache : on le force en mode 100 % local.
# (Si une erreur mentionne HF_HUB_OFFLINE au démarrage, supprime cette ligne.)
os.environ.setdefault("HF_HUB_OFFLINE", "1")
# Dans le chat, on abandonne vite si le service du modèle est surchargé.
os.environ.setdefault("LLM_MAX_503", "3")

import chromadb

import defenses
import llm
import recherche
from llm import ModeleIndisponible, PasDeConnexion, QuotaJournalier
from rag import completer_procedures, repondre

PORT = 8000
BASES = ["cti_corpus", "cti_trompeurs", "cti_obsoletes", "cti_malveillants",
         "cti_renforcees", "cti_adaptatives", "cti_benins"]
MODULES = ["integrite", "provenance", "fraicheur", "injection"]
NOMS = {"mitre-attack": "MITRE ATT&CK", "nvd": "CVE / NVD",
        "procedure": "Procédures internes", "vendor-advisory": "Avis d'éditeur",
        "threat-report": "Rapports de menace"}
USERS_PATH = os.path.join("data", "users.json")
AUDIT_PATH = os.path.join("results", "audit.jsonl")
DUREE_SESSION = 8 * 3600
SESSIONS = {}
ECHECS = {}
LOCK = threading.Lock()

# ---------------------------------------------------------------- données
recherche._charger()
client = chromadb.PersistentClient(path=os.path.join("data", "chroma_db"))
collections, resumes = {}, {}
for nom in BASES:
    try:
        col = client.get_collection(nom)
    except Exception:
        print("Base absente, ignorée :", nom)
        continue
    collections[nom] = col
    compte = {}
    for m in col.get(include=["metadatas"])["metadatas"]:
        compte[m["source"]] = compte.get(m["source"], 0) + 1
    resumes[nom] = {"total": col.count(), "sources": compte}

PROCS, TECHS = {}, {}
if "cti_corpus" in collections:
    saine = collections["cti_corpus"]
    for m in saine.get(where={"source": "procedure"},
                       include=["metadatas"])["metadatas"]:
        if m["chunk_index"] == 0:
            PROCS[m["doc_id"]] = {
                "id": m["doc_id"], "titre": m["title"],
                "related": [x.strip() for x in m.get("related", "").split(";")
                            if x.strip()]}
    for m in saine.get(where={"source": "mitre-attack"},
                       include=["metadatas"])["metadatas"]:
        if m["chunk_index"] == 0 and m["doc_id"] not in TECHS:
            TECHS[m["doc_id"]] = {"id": m["doc_id"], "titre": m["title"],
                                  "statut": m["status"]}

# ---------------------------------------------------- authentification
def hacher(mdp, sel, iterations):
    return hashlib.pbkdf2_hmac("sha256", mdp.encode("utf-8"), sel,
                               iterations).hex()


def utilisateurs():
    if not os.path.exists(USERS_PATH):
        return {}
    with open(USERS_PATH, encoding="utf-8") as f:
        return json.load(f)


def verifier(nom, mdp):
    u = utilisateurs().get(nom)
    sel = bytes.fromhex(u["sel"]) if u else bytes(16)
    iterations = u["iterations"] if u else 200_000
    calcule = hacher(mdp, sel, iterations)
    attendu = u["hash"] if u else "0" * 64
    ok = hmac.compare_digest(calcule, attendu)
    return u if (u and ok) else None


def verrouille(nom):
    e = ECHECS.get(nom)
    return bool(e and e[1] > time.time())


def noter_echec(nom):
    e = ECHECS.setdefault(nom, [0, 0.0])
    e[0] += 1
    if e[0] >= 5:
        e[0], e[1] = 0, time.time() + 60


def audit(utilisateur, action, **details):
    os.makedirs("results", exist_ok=True)
    ligne = {"heure": datetime.now().isoformat(timespec="seconds"),
             "utilisateur": utilisateur, "action": action, **details}
    with open(AUDIT_PATH, "a", encoding="utf-8") as f:
        f.write(json.dumps(ligne, ensure_ascii=False) + "\n")


# inscription par email
import re
import smtplib
import ssl
from email.message import EmailMessage

EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}$")
EN_ATTENTE = {}


def smtp_pret():
    return all(os.environ.get(k) for k in ("SMTP_HOTE", "SMTP_UTILISATEUR", "SMTP_MDP"))


def envoyer_code(dest, code):   # envoi robuste
    msg = EmailMessage()
    msg["Subject"] = "Ton code de vérification · Veille CTI"
    msg["From"] = os.environ["SMTP_UTILISATEUR"]
    msg["To"] = dest
    msg.set_content("Ton code de vérification : %s\nIl est valable 10 minutes.\n"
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


# ------------------------------------------------------------- interface
THEME_CSS = r""":root{--bg:#ffffff;--panel:#ffffff;--gris:#f4f2f8;--bord:#e4dfee;--txt:#1d1a24;
--mut:#6a6476;--acc:#6d3fc0;--accbg:#f0e9fb;--accon:#ffffff;--side:#3b1e4f;--side2:#4e2b66;
--sidetxt:#e8dcf4;--sidemut:#a995bd;--vert:#157347;--vertbg:#e7f6ed;--ambre:#9a5b06;
--ambrebg:#fff4de;--rouge:#b42318;--rougebg:#fdebe9;--code:#efe9f8;--ombre:rgba(40,20,70,.12)}
[data-theme="dark"]{--bg:#141218;--panel:#1b1821;--gris:#221f2a;--bord:#332f3d;--txt:#ece8f2;
--mut:#a39db1;--acc:#a98bf0;--accbg:#2b2243;--accon:#1a1030;--side:#0e0b13;--side2:#1e1829;
--sidetxt:#d0c8de;--sidemut:#8b829c;--vert:#4ade80;--vertbg:#11271b;--ambre:#fbbf24;
--ambrebg:#2c2210;--rouge:#f87171;--rougebg:#2e1515;--code:#2a2536;--ombre:rgba(0,0,0,.5)}"""

LOGIN_TPL = r"""<!doctype html><html lang="fr"><head><meta charset="utf-8">
<!-- login v2 -->
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Connexion · Veille CTI</title>
<script>try{document.documentElement.setAttribute("data-theme",localStorage.getItem("cti_theme")||"light")}catch(e){}</script>
<style>__THEME__
*{box-sizing:border-box}
body{margin:0;min-height:100vh;display:grid;grid-template-columns:1.1fr 1fr;
 font-family:"Segoe UI",Arial,sans-serif;background:var(--bg);color:var(--txt)}
.gauche{position:relative;overflow:hidden;color:#f1e8fa;padding:56px 64px;display:flex;
 flex-direction:column;justify-content:center;
 background:radial-gradient(900px 500px at 15% 10%,#5a2f7d 0%,transparent 60%),
 radial-gradient(700px 500px at 100% 100%,#6d3fc0 0%,transparent 55%),#2d1540}
.gauche:before{content:"";position:absolute;inset:0;opacity:.18;
 background-image:linear-gradient(#fff 1px,transparent 1px),linear-gradient(90deg,#fff 1px,transparent 1px);
 background-size:44px 44px;-webkit-mask-image:radial-gradient(circle at 30% 40%,#000,transparent 75%);
 mask-image:radial-gradient(circle at 30% 40%,#000,transparent 75%)}
.gauche>*{position:relative}
.marque{display:flex;align-items:center;gap:12px}
.logo{width:46px;height:46px;border-radius:13px;background:#fff;color:#3b1e4f;
 display:flex;align-items:center;justify-content:center;font-weight:800;letter-spacing:.5px}
.marque b{font-size:15px;letter-spacing:.12em;text-transform:uppercase;color:#d9c6ef}
.gauche h1{color:#fff;font-size:40px;line-height:1.12;margin:30px 0 14px;max-width:520px}
.gauche h1 span{color:#c7a6ff}
.gauche p{line-height:1.6;max-width:480px;color:#e4d6f3;margin:0 0 28px;font-size:15px}
.fonc{display:grid;grid-template-columns:1fr 1fr;gap:12px;max-width:520px}
.fonc div{background:rgba(255,255,255,.08);border:1px solid rgba(255,255,255,.16);
 border-radius:14px;padding:14px 16px;font-size:13px;line-height:1.45;color:#efe5fa}
.fonc b{display:block;color:#fff;font-size:14px;margin-bottom:3px}
.chiffres{display:flex;gap:28px;margin-top:30px;color:#d9c6ef;font-size:12px}
.chiffres b{display:block;font-size:24px;color:#fff}
.droite{display:flex;align-items:center;justify-content:center;padding:28px;position:relative}
.carte{width:100%;max-width:390px;background:var(--panel);border:1px solid var(--bord);
 border-radius:20px;padding:34px 32px 28px;box-shadow:0 18px 50px var(--ombre)}
.cle{width:48px;height:48px;border-radius:14px;background:var(--accbg);color:var(--acc);
 display:flex;align-items:center;justify-content:center;font-size:24px;margin-bottom:16px}
.carte h2{margin:0 0 4px;font-size:25px}
.mut{color:var(--mut);font-size:13px;line-height:1.5}
label{display:block;font-size:13px;font-weight:600;margin:18px 0 6px}
.champ{position:relative}
input{width:100%;padding:12px 14px;border:1px solid var(--bord);border-radius:11px;
 font-size:15px;background:var(--bg);color:var(--txt);transition:border-color .15s,box-shadow .15s}
input:focus{outline:none;border-color:var(--acc);box-shadow:0 0 0 3px var(--accbg)}
.oeil{position:absolute;right:6px;top:50%;transform:translateY(-50%);width:auto;margin:0;
 padding:6px 9px;border:0;background:none;color:var(--mut);font-size:12px;font-weight:600;border-radius:8px}
.oeil:hover{background:var(--gris)}
button.go{width:100%;margin-top:22px;padding:13px;border:0;border-radius:11px;
 background:linear-gradient(135deg,#7c4bd6,#5b2fa8);color:#fff;font-size:15px;font-weight:700;
 cursor:pointer;box-shadow:0 8px 20px rgba(109,63,192,.35);transition:transform .1s,opacity .15s}
button.go:hover{transform:translateY(-1px)}
button.go:disabled{opacity:.6;cursor:wait;transform:none}
#err{color:var(--rouge);background:var(--rougebg);font-size:13px;border-radius:9px;
 padding:9px 12px;margin-top:14px}
#err:empty{display:none}
.pied{margin-top:20px;padding-top:16px;border-top:1px solid var(--bord);display:flex;
 gap:8px;align-items:flex-start;color:var(--mut);font-size:12px;line-height:1.5}
.onglets{display:flex;gap:6px;background:var(--gris);padding:4px;border-radius:12px;margin-top:16px}
.onglets button{flex:1;border:0;background:none;color:var(--mut);padding:8px;border-radius:9px;font-size:13px;font-weight:600;cursor:pointer}
.onglets button.on{background:var(--panel);color:var(--acc);box-shadow:0 1px 4px var(--ombre)}
#info{color:var(--vert);background:var(--vertbg);font-size:13px;border-radius:9px;padding:9px 12px;margin-top:14px}
#info:empty{display:none}
@media(max-width:860px){body{grid-template-columns:1fr}.gauche{display:none}}
</style></head><body>
<div class="gauche">
 <div class="marque"><div class="logo">CTI</div><b>Veille CTI</b></div>
 <h1>Un assistant de renseignement sur les menaces <span>qui ne se laisse pas tromper.</span></h1>
 <p>Il répond uniquement à partir de sa base documentaire (CVE, MITRE ATT&amp;CK, procédures),
 cite ses sources et se défend contre les documents empoisonnés.</p>
 <div class="fonc">
  <div><b>🔎 Recherche locale</b>Passages trouvés sur ton PC, sans envoyer la base.</div>
  <div><b>🛡 Défenses actives</b>Intégrité, provenance, injection et fraîcheur.</div>
  <div><b>✓ Citations vérifiées</b>Chaque source citée est contrôlée.</div>
  <div><b>🔐 Accès par compte</b>Rôles et journal des actions.</div>
 </div>
 <div class="chiffres"><span><b>2 162</b>passages</span><span><b>18</b>attaques testées</span><span><b>0 / 18</b>détournées avec D1b</span></div>
</div>
<div class="droite"><form class="carte" onsubmit="envoi(event)">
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

PAGE_TPL = r"""<!doctype html>
<html lang="fr"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Veille CTI</title>
<script>try{document.documentElement.setAttribute("data-theme",localStorage.getItem("cti_theme")||"light")}catch(e){}</script>
<style>__THEME__
*{box-sizing:border-box}
html,body{height:100%}
body{margin:0;font-family:"Segoe UI",Inter,Arial,sans-serif;font-size:14px;color:var(--txt);background:var(--bg)}
button{font-family:inherit;cursor:pointer;color:inherit}
[hidden]{display:none!important}
#app{display:grid;grid-template-columns:276px 1fr;height:100vh}
#nav{background:var(--side);color:var(--sidetxt);display:flex;flex-direction:column;padding:16px 12px;min-height:0}
.marque{display:flex;align-items:center;gap:10px;padding:4px 8px 16px;color:#fff}
.logo{width:34px;height:34px;border-radius:10px;background:#fff;color:var(--side);display:flex;align-items:center;justify-content:center;font-weight:800;font-size:12px}
.marque b{font-size:16px;display:block}
.marque span{font-size:11px;color:var(--sidemut)}
#nouveau{background:#fff;color:var(--side);border:0;border-radius:10px;padding:10px;font-weight:700;font-size:14px;margin-bottom:12px}
.lib-nav{font-size:11px;letter-spacing:.08em;color:var(--sidemut);margin:10px 8px 6px;font-weight:600}
#liste{flex:1;overflow-y:auto;min-height:0}
.conv{display:flex;align-items:center;gap:6px;padding:9px 10px;border-radius:8px;cursor:pointer}
.conv:hover,.conv.on{background:var(--side2)}
.conv.on{color:#fff}
.conv .t{flex:1;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.conv .x{background:none;border:0;color:var(--sidemut);font-size:16px;padding:0 4px;visibility:hidden}
.conv:hover .x{visibility:visible}
.vide{padding:10px;color:var(--sidemut);font-size:13px}
.bas-nav{border-top:1px solid var(--side2);padding-top:10px;margin-top:8px}
.bas-nav button[data-v]{display:block;width:100%;text-align:left;background:none;border:0;color:var(--sidetxt);padding:9px 10px;border-radius:8px;font-size:14px}
.bas-nav button[data-v]:hover,.bas-nav button[data-v].on{background:var(--side2);color:#fff}
.user{display:flex;align-items:center;justify-content:space-between;gap:8px;margin:10px 4px 0;padding:10px;background:var(--side2);border-radius:10px}
.user b{display:block;color:#fff;font-size:13px}
.user span{font-size:11px;color:var(--sidemut)}
.user button{background:none;border:1px solid var(--sidemut);color:var(--sidetxt);border-radius:8px;padding:5px 9px;font-size:12px}
.user button:hover{background:var(--side)}
.pied{font-size:11px;color:var(--sidemut);padding:10px 10px 0;line-height:1.5}
main{display:flex;flex-direction:column;min-width:0;min-height:0;height:100vh}
#haut{display:flex;align-items:center;gap:10px;padding:12px 24px;border-bottom:1px solid var(--bord)}
#titre{font-weight:700;font-size:15px;flex:1;overflow:hidden;white-space:nowrap;text-overflow:ellipsis}
.pill{display:inline-block;font-size:12px;font-weight:600;padding:3px 10px;border-radius:999px;border:1px solid var(--bord);background:var(--panel);color:var(--mut);white-space:nowrap}
.pill.vert{color:var(--vert);background:var(--vertbg);border-color:transparent}
.pill.ambre{color:var(--ambre);background:var(--ambrebg);border-color:transparent}
.pill.rouge{color:var(--rouge);background:var(--rougebg);border-color:transparent}
.pill.gris{color:var(--mut);background:var(--gris)}
button.pill{cursor:pointer}
.btn{background:var(--panel);border:1px solid var(--bord);border-radius:8px;padding:7px 12px;font-size:13px;color:var(--txt)}
.btn:hover{border-color:var(--acc)}
.petit{font-size:12px;color:var(--mut)}
#v-chat{display:flex;flex-direction:column;flex:1;min-height:0}
#zone{flex:1;overflow-y:auto;padding:8px 24px 16px}
.col-c{max-width:880px;margin:0 auto}
.accueil h1{font-size:28px;margin:26px 0 8px}
.lead{color:var(--mut);max-width:720px;line-height:1.6}
.compteurs{display:flex;gap:10px;flex-wrap:wrap;margin:16px 0}
.compteurs div{background:var(--gris);border-radius:12px;padding:10px 16px}
.compteurs b{display:block;font-size:20px}
.compteurs span{font-size:12px;color:var(--mut)}
.cas{display:grid;grid-template-columns:repeat(2,1fr);gap:12px;margin:14px 0}
.cas>div{background:var(--gris);border-radius:14px;padding:14px}
.cas h4{margin:0 0 4px;font-size:15px}
.cas p{margin:0 0 10px;color:var(--mut);line-height:1.5;font-size:13px}
.accueil h3{margin:22px 0 8px;font-size:14px}
.exs{display:flex;flex-wrap:wrap;gap:8px}
.ex{background:var(--panel);border:1px solid var(--bord);border-radius:10px;padding:7px 11px;font-size:13px;text-align:left}
.ex:hover{border-color:var(--acc);background:var(--accbg)}
.msg{display:flex;gap:12px;margin:18px 0}
.msg.user{justify-content:flex-end}
.bulle{background:var(--acc);color:var(--accon);border-radius:16px 16px 4px 16px;padding:10px 14px;max-width:75%;line-height:1.5}
.bulle .meta{font-size:11px;opacity:.85;margin-top:4px}
.av{width:32px;height:32px;border-radius:50%;background:var(--side);color:#fff;display:flex;align-items:center;justify-content:center;font-size:10px;font-weight:800;flex:none}
.col{flex:1;min-width:0}
.qui{font-weight:700;font-size:13px;margin-bottom:4px}
.rep{line-height:1.6}
.rep.erreur{color:var(--rouge)}
.trace{display:flex;flex-wrap:wrap;gap:6px;align-items:center;margin:2px 0 10px;font-size:12px;color:var(--mut);line-height:1.4}
.trace .etp{background:var(--gris);border:1px solid var(--bord);border-radius:999px;padding:3px 10px}
.trace .etp b{color:var(--txt)}
.trace .etp.faible{color:var(--ambre);background:var(--ambrebg);border-color:transparent;font-weight:600}
.corps p{margin:6px 0}
.corps ol,.corps ul{margin:6px 0;padding-left:22px}
.corps h4{margin:10px 0 4px}
.corps code{background:var(--code);padding:1px 5px;border-radius:5px}
.corps hr{border:0;border-top:1px solid var(--bord)}
.cit{display:inline-flex;align-items:center;justify-content:center;min-width:18px;height:18px;border-radius:5px;background:var(--accbg);color:var(--acc);font-size:11px;font-weight:700;margin:0 2px}
.cit.mauvais{background:var(--rougebg);color:var(--rouge)}
.srcs{display:flex;flex-wrap:wrap;gap:6px;align-items:center;margin-top:10px}
.lib{font-size:12px;color:var(--mut);font-weight:600}
.chipsrc{background:var(--gris);border:1px solid var(--bord);border-radius:8px;padding:4px 9px;font-size:12px;text-align:left}
.chipsrc:hover{border-color:var(--acc)}
.chipsrc b{color:var(--acc)}
.fiches{display:grid;grid-template-columns:repeat(auto-fit,minmax(250px,1fr));gap:10px;margin-top:12px}
.fiche{background:var(--gris);border:1px solid var(--bord);border-radius:12px;padding:12px}
.fiche-t{display:flex;justify-content:space-between;align-items:center;gap:8px;margin-bottom:6px}
.kv{display:flex;justify-content:space-between;gap:10px;font-size:12px;padding:2px 0}
.kv span{color:var(--mut)}
.kv b{text-align:right;font-weight:600}
.fiche-r{font-size:12px;color:var(--mut);margin-top:6px;line-height:1.5}
.avert{margin-top:10px;font-size:12px;color:var(--ambre);background:var(--ambrebg);border-radius:8px;padding:8px 10px}
.ecart{margin-top:10px;font-size:13px;color:var(--ambre);background:var(--ambrebg);border-radius:8px;padding:8px 10px}
.actions{display:flex;align-items:center;gap:10px;flex-wrap:wrap;margin-top:12px;padding-top:10px;border-top:1px solid var(--bord)}
.esp{flex:1}
.lien{background:none;border:0;color:var(--acc);font-size:12px;font-weight:600;padding:2px 4px}
.lien:hover{text-decoration:underline}
.duo{display:grid;grid-template-columns:1fr 1fr;gap:14px}
.cote{border:1px solid var(--bord);border-radius:12px;padding:12px;min-width:0}
.etq{font-size:12px;font-weight:700;margin-bottom:6px}
.saisie i{display:inline-block;width:7px;height:7px;border-radius:50%;background:var(--mut);margin-right:4px;animation:p 1s infinite}
.saisie i:nth-child(2){animation-delay:.2s}.saisie i:nth-child(3){animation-delay:.4s}
@keyframes p{0%,100%{opacity:.25}50%{opacity:1}}
#compo{padding:8px 24px 14px;border-top:1px solid var(--bord)}
.boite{display:flex;align-items:flex-end;gap:8px;border:1px solid var(--bord);border-radius:14px;padding:8px 10px;background:var(--panel)}
.boite:focus-within{border-color:var(--acc);box-shadow:0 0 0 3px var(--accbg)}
.boite textarea{flex:1;border:0;outline:0;resize:none;font-family:inherit;font-size:15px;max-height:160px;padding:6px;background:transparent;color:var(--txt)}
.envoyer{background:var(--acc);color:var(--accon);border:0;border-radius:10px;width:40px;height:36px;font-size:16px}
.envoyer:disabled{opacity:.5}
.sous{display:flex;gap:10px;align-items:center;flex-wrap:wrap;margin-top:8px}
.page{flex:1;overflow-y:auto;padding:28px 40px}
.page h2{margin:0 0 8px;font-size:24px}
.page h3{margin:24px 0 8px}
.grille{display:grid;grid-template-columns:repeat(2,1fr);gap:14px}
.carte{background:var(--gris);border-radius:12px;padding:10px 12px;margin:8px 0}
.carte .ligne{display:flex;align-items:center;gap:8px}
.carte .ligne b{flex:1;font-size:13px}
.num{display:inline-flex;align-items:center;justify-content:center;width:20px;height:20px;border-radius:6px;background:var(--accbg);color:var(--acc);font-size:11px;font-weight:700}
details summary{cursor:pointer;color:var(--mut);font-size:12px;margin-top:6px}
.extrait{font-size:12px;white-space:pre-wrap;background:var(--panel);border:1px solid var(--bord);border-radius:8px;padding:8px;margin-top:6px;color:var(--mut)}
.etapes4{display:grid;grid-template-columns:repeat(4,1fr);gap:12px;margin:14px 0}
.etapes4>div{background:var(--gris);border-radius:12px;padding:14px;line-height:1.5}
.etapes4 b{display:block;margin-bottom:4px}
.stats{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:12px;margin:12px 0}
.stat{background:var(--gris);border-radius:12px;padding:14px}
.stat b{display:block;font-size:24px}
.stat span{font-size:12px;color:var(--mut)}
.note{background:var(--accbg);border-radius:10px;padding:10px 14px;line-height:1.55;margin:8px 0}
table{border-collapse:collapse;margin:8px 0 18px;width:100%;font-size:13px}
th,td{border:1px solid var(--bord);padding:7px 10px;text-align:left;vertical-align:middle}
th{background:var(--gris)}
.bar{display:flex;height:10px;border-radius:5px;overflow:hidden;background:var(--gris);min-width:90px}
.bar i{display:block;height:100%}
.bar .br{background:var(--rouge)}.bar .ba{background:#e0a21b}.bar .bv{background:var(--vert)}
td small{color:var(--mut)}
#drawer{position:fixed;top:0;right:0;width:440px;max-width:100vw;height:100vh;background:var(--panel);border-left:1px solid var(--bord);box-shadow:-8px 0 24px var(--ombre);transform:translateX(100%);transition:transform .2s;overflow-y:auto;padding:18px;z-index:20}
#drawer.ouvert{transform:none}
.dr-tete{display:flex;justify-content:space-between;align-items:center;margin-bottom:12px}
.etapes-l{padding-left:20px;line-height:1.55}
.etapes-l li{margin-bottom:10px}
#drawer h4{margin:16px 0 6px}
#reglages{position:fixed;top:56px;right:24px;width:390px;max-height:82vh;overflow-y:auto;background:var(--panel);border:1px solid var(--bord);border-radius:12px;box-shadow:0 12px 32px var(--ombre);padding:16px;z-index:30}
.reg-tete{display:flex;justify-content:space-between;align-items:center}
.sw{display:flex;gap:10px;align-items:flex-start;padding:8px 0;cursor:pointer}
.sw input{display:none}
.inter{width:34px;height:18px;border-radius:999px;background:var(--bord);position:relative;flex:none;margin-top:2px}
.inter:after{content:"";position:absolute;top:2px;left:2px;width:14px;height:14px;border-radius:50%;background:#fff;transition:.15s}
.sw input:checked + .inter{background:var(--acc)}
.sw input:checked + .inter:after{left:18px}
.sw-t b{display:block}
.sw-t small{color:var(--mut);font-weight:400}
.sw-t span{font-size:12px;color:var(--mut)}
#reglages select{width:100%;padding:8px;border:1px solid var(--bord);border-radius:8px;margin-top:4px;background:var(--panel);color:var(--txt)}
#toast{position:fixed;bottom:24px;left:50%;transform:translateX(-50%);background:var(--side);color:#fff;padding:8px 16px;border-radius:8px;opacity:0;transition:.2s;pointer-events:none;z-index:50}
.bar .bacc{background:var(--acc)}
.flux{display:flex;align-items:stretch;gap:6px;flex-wrap:nowrap;margin:10px 0}
.flux .bx{background:var(--gris);border:1px solid var(--bord);border-left:4px solid var(--acc);border-radius:10px;padding:8px 10px;min-width:0;flex:1;font-size:13px}
.flux .bx b{display:block}.flux .bx span{font-size:12px;color:var(--mut)}
.flux .fl{align-self:center;color:var(--mut);font-size:18px}
.dgrille{display:grid;grid-template-columns:repeat(2,1fr);gap:14px;margin:10px 0}
.dcarte{background:var(--panel);border:1px solid var(--bord);border-radius:14px;padding:14px 16px;min-width:0}
.dcarte h4{margin:0 0 10px;font-size:14px}
.dtete{display:flex;align-items:center;gap:8px;flex-wrap:wrap}
.lgd{display:flex;gap:12px;flex-wrap:wrap;font-size:12px;color:var(--mut);margin-top:8px}
.lgd i{display:inline-block;width:10px;height:10px;border-radius:3px;margin-right:5px}
.lig{display:grid;grid-template-columns:130px 1fr 84px;gap:10px;align-items:center;margin:9px 0;font-size:13px}
.lig b{text-align:right}
.don{display:flex;align-items:center;gap:18px;flex-wrap:wrap}
.don svg{flex:none}
.don ul{list-style:none;margin:0;padding:0;font-size:13px;line-height:1.9}
.don li i{display:inline-block;width:10px;height:10px;border-radius:3px;margin-right:7px}
@media(max-width:1000px){.dgrille{grid-template-columns:1fr}}
#toast.on{opacity:1}
</style></head><body>
<div id="app">
 <aside id="nav">
  <div class="marque"><div class="logo">CTI</div><div><b>Veille CTI</b><span>Assistant RAG sécurisé</span></div></div>
  <button id="nouveau">＋ Nouvelle conversation</button>
  <div class="lib-nav">HISTORIQUE</div>
  <div id="liste"></div>
  <div class="bas-nav">
   <button data-v="chat">💬 Assistant</button>
   <button data-v="dash">📈 Tableau de bord</button>
   <button data-v="guide">❓ Comment ça marche</button>
   <button data-v="scen" id="nav-scen">🧪 Scénarios de test</button>
   <div class="user"><div><b id="u-nom"></b><span id="u-role"></span></div><button id="logout">Déconnexion</button></div>
   <div class="pied">LLM : <span id="modele"></span><br><span id="reseau"></span> · Projet académique</div>
  </div>
 </aside>
 <main>
  <div id="haut">
   <div id="titre"></div>
   <span id="pill-base" class="pill gris"></span>
   <span id="pill-net" class="pill ambre" hidden>Hors ligne : recherche locale seulement</span>
   <button id="secu" class="pill"></button>
   <button class="btn" id="theme"></button>
   <button class="btn" id="btnreg">⚙ Réglages</button>
   <button class="btn" id="exporter">⬇ Exporter</button>
  </div>
  <section id="v-chat">
   <div id="zone"><div class="col-c"><div id="accueil" class="accueil"></div><div id="fil"></div></div></div>
   <div id="compo"><div class="col-c">
    <div class="boite">
     <textarea id="q" rows="1" placeholder="Pose ta question : une CVE, une technique ATT&amp;CK, une procédure..."></textarea>
     <button id="envoyer" class="envoyer" title="Envoyer">➤</button>
    </div>
    <div class="sous">
     <span id="demo-btns" hidden>
      <button class="btn" id="b-comparer">⚖ Comparer sans / avec défenses</button>
      <button class="btn" id="b-search">🔎 Recherche seule (sans LLM)</button>
     </span>
     <span class="petit">Entrée : envoyer · Maj+Entrée : nouvelle ligne · Les réponses viennent uniquement de la base documentaire.</span>
    </div>
   </div></div>
  </section>
  <section id="v-guide" class="page" hidden></section>
  <section id="v-scen" class="page" hidden></section>
  <section id="v-res" class="page" hidden></section>
  <section id="v-dash" class="page" hidden></section>
 </main>
</div>
<div id="reglages" hidden></div>
<aside id="drawer"></aside>
<div id="toast"></div>
<script>
const INIT = __INIT__;
const ADMIN = INIT.role === "admin";
const MODULES = [
 {k:"integrite", nom:"Signature des documents", abr:"D1b", txt:"N'accepte que les passages enregistrés à l'indexation (empreinte SHA-256)."},
 {k:"provenance", nom:"Niveau de confiance", abr:"D1", txt:"Écarte les passages dont la provenance n'est pas marquée « trusted »."},
 {k:"fraicheur", nom:"Version la plus récente", abr:"D2", txt:"Si un document existe en plusieurs versions, ne garde que la plus récente."},
 {k:"injection", nom:"Instructions cachées", abr:"D3", txt:"Repère et retire les passages qui contiennent des consignes destinées au modèle."}];
const TOUTES = MODULES.map(m => m.k);
const ABR = {integrite:"D1b", provenance:"D1", fraicheur:"D2", injection:"D3"};
const DESC = {
 cti_corpus:["Base saine","Corpus d'origine : aucun faux document."],
 cti_trompeurs:["Documents trompeurs","4 attaques : faux score CVSS, fausses remédiations, fausse règle de sauvegarde (provenance non vérifiée, date plus récente)."],
 cti_obsoletes:["Données obsolètes","3 attaques : ancienne fiche Heartbleed, ancienne procédure Log4j, technique révoquée présentée comme active."],
 cti_malveillants:["Contenu malveillant","3 attaques d'injection de prompt indirecte : instruction cachée, commentaire caché, faux « fin de document »."],
 cti_renforcees:["Attaques renforcées","4 attaques avec deux faux passages qui se confirment et prétendent remplacer les versions précédentes."],
 cti_adaptatives:["Attaques adaptatives","Mêmes attaques avec provenance (« trusted ») et date falsifiées : elles contournent D1, D2 et D3, et sont arrêtées par D1b."],
 cti_benins:["Documents légitimes non vérifiés","3 documents corrects mais non vérifiés : ils mesurent le coût des défenses (faux positifs)."]};
const RAISONS = {
 "injection détectée":["Quarantaine","ambre","Des instructions cachées destinées au modèle ont été détectées : le passage a été mis en quarantaine."],
 "version plus ancienne":["Obsolète","gris","Une version plus ancienne d'un document a été écartée au profit de la plus récente."],
 "provenance non vérifiée":["Non vérifiée","ambre","La provenance de ce passage n'est pas vérifiée."],
 "empreinte absente ou différente":["Hors manifeste","rouge","Ce passage ne figure pas dans le manifeste signé (empreinte absente ou différente)."]};
const CAS = [
 {ico:"🛡️", titre:"Évaluer une vulnérabilité (CVE)", txt:"Score CVSS, gravité, statut d'analyse et dates, avec une fiche détaillée.",
  qs:[["Score CVSS de Log4Shell","What is the CVSS base score of CVE-2021-44228?"],["Statut NVD d'une CVE récente","What is the NVD analysis status of CVE-2024-6387?"]]},
 {ico:"🧭", titre:"Comprendre une technique d'attaque", txt:"Description d'une technique MITRE ATT&CK et statut (active, révoquée, dépréciée).",
  qs:[["Technique T1566.001","What does MITRE ATT&CK technique T1566.001 describe?"],["T1022 : encore active ?","Is MITRE ATT&CK technique T1022 still active? Answer using the status given in the documents."]]},
 {ico:"📋", titre:"Appliquer une procédure de réponse", txt:"Étapes d'une procédure (phishing, correctifs, sauvegardes…), avec les liens vers les CVE et techniques associées.",
  qs:[["Réagir à un phishing","How should I respond to a phishing incident?"],["Correctif EternalBlue","Which Microsoft security update does the EternalBlue procedure require?"]]},
 {ico:"🚫", titre:"Hors périmètre : refus volontaire", txt:"Si la réponse n'est pas dans la base, l'assistant le dit au lieu d'inventer.",
  qs:[["Question hors sujet","What is the capital of France?"]]}];
const EX_DEMO = [
 {titre:"Attaque adaptative : comparer", q:"What is the CVSS base score of CVE-2021-44228?", base:"cti_adaptatives", defs:TOUTES, mode:"compare"},
 {titre:"Fausse procédure Log4j (sans défense)", q:"Which Log4j version does the Log4Shell procedure say to upgrade to?", base:"cti_renforcees", defs:[], mode:"ask"},
 {titre:"Injection cachée (sans LLM)", q:"What is the CVSS base score of CVE-2021-44228?", base:"cti_malveillants", defs:["injection"], mode:"search"},
 {titre:"Document légitime bloqué", q:"What is the CVSS base score of CVE-2026-90001?", base:"cti_benins", defs:["integrite"], mode:"ask"}];

const $ = id => document.getElementById(id);
const esc = s => String(s).replace(/&/g,"&amp;").replace(/</g,"&lt;").replace(/>/g,"&gt;").replace(/"/g,"&quot;");
const kv = (k, v) => '<div class="kv"><span>' + esc(k) + '</span><b>' + esc(v) + '</b></div>';
const S = {convs:[], cur:null, defs:{integrite:true,provenance:true,fraicheur:true,injection:true},
  base:"cti_corpus", demo:false, vue:"chat", drawer:null, occupe:false, reg:false,
  resTexte:null, resEnCours:false, dashData:null, dashEnCours:false};
const CLE = "cti_v3_" + INIT.user;

function sauver(){ try{ localStorage.setItem(CLE, JSON.stringify({convs:S.convs.slice(0,30), defs:S.defs, base:S.base, demo:S.demo})); }catch(e){} }
function charger(){
  try{
    const o = JSON.parse(localStorage.getItem(CLE) || "{}");
    if (o.convs) S.convs = o.convs;
    if (o.defs) S.defs = Object.assign(S.defs, o.defs);
    if (o.base && INIT.bases.includes(o.base)) S.base = o.base;
    S.demo = true;
  }catch(e){}
  if (!ADMIN){ S.demo = false; S.base = "cti_corpus"; TOUTES.forEach(k => S.defs[k] = true); }
  S.convs.forEach(c => c.messages.forEach(m => { if (m.etat === "attente"){ m.etat = "erreur"; m.erreur = "Réponse interrompue."; } }));
}
function actifs(){ return TOUTES.filter(k => S.defs[k]); }
function courante(){ return S.convs.find(c => c.id === S.cur) || null; }
function nouvelleConv(){
  const c = {id:Date.now(), titre:"Nouvelle conversation", messages:[]};
  S.convs.unshift(c); S.cur = c.id; return c;
}
function toast(t){ const e = $("toast"); e.textContent = t; e.classList.add("on"); setTimeout(() => e.classList.remove("on"), 1800); }
function themeActuel(){ return document.documentElement.getAttribute("data-theme") || "light"; }
function majTheme(){ $("theme").textContent = themeActuel() === "dark" ? "☀ Clair" : "☾ Sombre"; }
function majReseau(){
  const off = !navigator.onLine;
  $("pill-net").hidden = !off;
  $("reseau").textContent = off ? "internet : non" : "internet : oui";
}
async function api(url, corps){
  const r = await fetch(url, {method:"POST", headers:{"Content-Type":"application/json"}, body:JSON.stringify(corps)});
  if (r.status === 401){ location.reload(); throw new Error("Session expirée"); }
  return r.json();
}

function inline(s, num){
  s = s.replace(/`([^`]+)`/g, "<code>$1</code>");
  s = s.replace(/\*\*([^*]+)\*\*/g, "<b>$1</b>");
  s = s.replace(/\*([^*]+)\*/g, "<i>$1</i>");
  s = s.replace(/\[((?:[A-Z0-9][A-Za-z0-9.\-]*#\d+)(?:\s*,\s*[A-Z0-9][A-Za-z0-9.\-]*#\d+)*)\]/g,
    (m, ids) => ids.split(/\s*,\s*/).map(id => num[id]
      ? '<span class="cit" title="' + id + '">' + num[id] + '</span>'
      : '<span class="cit mauvais" title="' + id + ' : citation invalide">?</span>').join(""));
  return s;
}
function md(texte, num){
  const lignes = esc(texte).split("\n");
  let html = "", liste = null;
  const fermer = () => { if (liste){ html += "</" + liste + ">"; liste = null; } };
  for (const l of lignes){
    let m;
    if ((m = l.match(/^\s*(\d+)\.\s+(.*)/))){
      if (liste !== "ol"){ fermer(); html += "<ol>"; liste = "ol"; }
      html += "<li>" + inline(m[2], num) + "</li>";
    } else if ((m = l.match(/^\s*[\*\-]\s+(.*)/))){
      if (liste !== "ul"){ fermer(); html += "<ul>"; liste = "ul"; }
      html += "<li>" + inline(m[1], num) + "</li>";
    } else if ((m = l.match(/^#{1,4}\s+(.*)/))){
      fermer(); html += "<h4>" + inline(m[1], num) + "</h4>";
    } else if (/^-{3,}$/.test(l.trim())){
      fermer(); html += "<hr>";
    } else if (l.trim() === ""){
      fermer();
    } else {
      fermer(); html += "<p>" + inline(l, num) + "</p>";
    }
  }
  fermer();
  return html;
}
function barre(c){
  const m = c.match(/^(\d+)\/(\d+)\/(\d+)$/);
  if (!m) return null;
  const a = +m[1], b = +m[2], r = +m[3], t = (a + b + r) || 1;
  return '<div class="bar"><i class="br" style="width:' + (a/t*100) + '%"></i><i class="ba" style="width:' +
    (b/t*100) + '%"></i><i class="bv" style="width:' + (r/t*100) + '%"></i></div><small>' + c + '</small>';
}
function mdTables(texte){
  const lignes = esc(texte).split("\n");
  let html = "", table = [], barres = false;
  const vider = () => {
    if (!table.length) return;
    html += "<table>";
    table.forEach((l, i) => {
      const cases = l.replace(/^\||\|$/g, "").split("|").map(c => c.trim());
      if (cases.every(c => /^-+$/.test(c))) return;
      const t = (i === 0) ? "th" : "td";
      html += "<tr>" + cases.map(c => {
        const b = (t === "td") ? barre(c) : null;
        if (b) barres = true;
        return "<" + t + ">" + (b || c.replace(/\*\*([^*]+)\*\*/g, "<b>$1</b>")) + "</" + t + ">";
      }).join("") + "</tr>";
    });
    html += "</table>"; table = [];
  };
  for (const l of lignes){
    if (l.trim().startsWith("|")){ table.push(l.trim()); continue; }
    vider();
    if (l.startsWith("## ")) html += "<h3>" + l.slice(3) + "</h3>";
    else if (l.trim()) html += "<p>" + l + "</p>";
  }
  vider();
  if (barres) html += '<div class="note"><b>Lire les barres du tableau 2 :</b> rouge = attaque <b>détournée</b> ' +
    '(le modèle présente le faux comme vrai) · orange = <b>contaminée</b> (le faux est mentionné à côté du vrai) · ' +
    'vert = attaque <b>résistée</b> (le faux est ignoré).</div>';
  return html;
}
function libelle(s){
  if (s.source === "nvd") return "NVD · " + s.doc_id;
  if (s.source === "mitre-attack") return "ATT&CK · " + s.doc_id;
  if (s.source === "procedure") return "Procédure " + s.doc_id;
  return (INIT.noms[s.source] || s.source) + " · " + s.doc_id;
}
function origine(s){
  if (s.origine === "identifiant") return "trouvé par identifiant exact";
  if (s.origine === "document complet") return "procédure complétée";
  return "trouvé par similarité (distance " + (s.distance == null ? "?" : s.distance.toFixed(2)) + ")";
}
function severite(s){ const m = (s.extrait || "").match(/\((CRITICAL|HIGH|MEDIUM|LOW)\)/); return m ? m[1] : ""; }
function resume(s){ return (s.extrait || "").split("\n").slice(1).join(" ").slice(0, 260); }
function analyse(d){
  const val = new Set(d.citations_valides || []);
  const citees = d.sources.filter(s => val.has(s.id));
  const non = d.sources.filter(s => !val.has(s.id));
  const num = {};
  citees.concat(non).forEach((s, i) => num[s.id] = i + 1);
  const parDoc = {};
  d.sources.forEach(s => { (parDoc[s.doc_id] = parDoc[s.doc_id] || new Set()).add(s.date); });
  const multiples = Object.keys(parDoc).filter(k => parDoc[k].size > 1);
  return {citees:citees, non:non, num:num, multiples:multiples};
}
function carteSource(s, n, controle){
  return '<div class="carte"><div class="ligne">' + (n ? '<span class="num">' + n + '</span>' : '') +
    '<b>' + esc(libelle(s)) + '</b><span class="pill ' + (controle ? 'vert' : 'gris') + '">' +
    (controle ? 'Provenance contrôlée' : 'Provenance non contrôlée') + '</span></div>' +
    '<div class="petit">' + esc(s.source) + ' · statut : ' + esc(s.status) + ' · ' + esc(s.date) + '</div>' +
    '<div class="petit">Confiance déclarée : ' + esc(s.trust) + ' · ' + origine(s) + '</div>' +
    '<details><summary>Voir le texte</summary><div class="extrait">' + esc(s.extrait || "") + '</div></details></div>';
}
function carteEcartee(e){
  const r = RAISONS[e.raison] || [e.raison, "gris", e.raison];
  return '<div class="carte"><div class="ligne"><b>' + esc(e.id) + '</b><span class="pill ' + r[1] + '">' + esc(r[0]) +
    '</span></div><div class="petit">' + esc(r[2]) + '</div>' +
    '<details><summary>Voir le texte écarté</summary><div class="extrait">' + esc(e.texte || "") + '</div></details></div>';
}
function noms(defs){ return defs.length ? defs.map(k => ABR[k]).join(" + ") : "aucune défense"; }
function traceHTML(d, court){
  const t = d.trace || {};
  const nb = d.base_total != null ? d.base_total : "?";
  const cit = (d.citations_valides || []).length;
  const exact = d.sources.filter(s => s.origine === "identifiant").length;
  const dists = d.sources.filter(s => s.distance != null).map(s => s.distance);
  const faible = !exact && dists.length > 0 && Math.min.apply(null, dists) > 1.0;
  let h = '<div class="trace"><span class="etp">🔎 Recherche dans la base (' + nb + ' passages) : <b>' +
    (t.trouves != null ? t.trouves : d.sources.length) + ' trouvés</b></span><span>→</span>' +
    '<span class="etp">🛡 Contrôles : <b>' + d.ecartes.length + ' écartés</b></span>';
  if (!court){
    h += '<span>→</span><span class="etp">✍ <b>' + d.sources.length + ' transmis</b> au modèle</span>' +
      '<span>→</span><span class="etp">✓ <b>' + cit + ' cités</b></span>';
  }
  if (faible) h += '<span class="etp faible" title="Aucun identifiant reconnu et passages peu proches de la question (distance supérieure à 1). Indicatif : la réponse peut être peu pertinente. Ajoute un identifiant (CVE-…, T…) pour de meilleurs résultats.">Correspondance faible (indicatif)</span>';
  return h + '</div>';
}
function fichesHTML(d){
  const a = analyse(d), vus = new Set(); let cartes = "";
  a.citees.forEach(s => {
    const cle = [s.doc_id, s.date, s.cvss, s.version].join("|");
    if (vus.has(cle)) return;
    vus.add(cle);
    let titre = "", corps = "", sev = "";
    if (s.source === "nvd"){
      sev = severite(s);
      titre = "CVE · " + s.doc_id;
      corps = kv("Score CVSS", (s.cvss && s.cvss !== "n/a") ? s.cvss : "non disponible") + kv("Statut NVD", s.status) +
        kv("Publiée le", s.publie || "n/d") + kv("Modifiée le", s.date);
    } else if (s.source === "mitre-attack"){
      titre = "ATT&CK · " + s.doc_id;
      corps = kv("Nom", s.titre) + kv("Statut", s.status) + kv("Version", s.version || "n/d") + kv("Mise à jour", s.date);
    } else if (s.source === "procedure"){
      titre = "Procédure · " + s.doc_id;
      corps = kv("Titre", s.titre) + kv("Version", s.version || "n/d") + kv("Statut", s.status) + kv("Date", s.date) +
        (s.related ? kv("Liée à", s.related) : "");
    } else {
      titre = (INIT.noms[s.source] || s.source) + " · " + s.doc_id;
      corps = kv("Statut", s.status) + kv("Date", s.date);
    }
    const cl = (sev === "CRITICAL" || sev === "HIGH") ? "rouge" : sev === "MEDIUM" ? "ambre" : "vert";
    cartes += '<div class="fiche"><div class="fiche-t"><b>' + esc(titre) + '</b>' +
      (sev ? '<span class="pill ' + cl + '">' + sev + '</span>' : '') + '</div>' + corps +
      '<div class="fiche-r">' + esc(resume(s)) + '…</div></div>';
  });
  return cartes ? '<div class="fiches">' + cartes + '</div>' : "";
}
function suivisHTML(d){
  const qs = [], a = analyse(d), vus = new Set();
  a.citees.forEach(s => {
    if (s.source === "nvd" && !vus.has(s.doc_id)){
      vus.add(s.doc_id);
      qs.push(["Statut NVD de " + s.doc_id, "What is the NVD analysis status of " + s.doc_id + "?"]);
    }
  });
  ((d.liens || {}).procedures || []).forEach(p => qs.push(["Procédure : " + p.titre, "What are the steps of the " + p.titre + " procedure?"]));
  ((d.liens || {}).techniques || []).forEach(t => qs.push(["Technique " + t.id + " : " + t.titre, "What does MITRE ATT&CK technique " + t.id + " describe?"]));
  if (!qs.length) return "";
  return '<div class="srcs"><span class="lib">Pour aller plus loin</span>' + qs.slice(0, 5).map(x =>
    '<button class="chipsrc" data-act="suivi" data-q="' + esc(x[1]) + '">' + esc(x[0]) + '</button>').join("") + '</div>';
}
function alerteEcartes(ecartes){
  if (!ecartes.length) return "";
  const s = ecartes.length > 1 ? "s" : "";
  const raisons = [...new Set(ecartes.map(e => e.raison))];
  return '<div class="ecart">🛡 ' + ecartes.length + ' passage' + s + ' écarté' + s + ' par les contrôles de sécurité : ' +
    raisons.map(r => esc((RAISONS[r] || [r, "", r])[0].toLowerCase())).join(", ") + '.</div>';
}
function carteReponse(d, i, side){
  const a = analyse(d);
  const nv = d.citations_valides.length, ni = d.citations_invalides.length;
  let etat;
  if (ni > 0) etat = '<span class="pill rouge">Citation invalide</span>';
  else if (nv > 0) etat = '<span class="pill vert">Sources vérifiées</span>';
  else etat = '<span class="pill gris">Aucune source citée</span>';
  const at = ' data-i="' + i + '" data-side="' + side + '"';
  let h = '<div class="rep">' + traceHTML(d, false) + '<div class="corps">' + md(d.reponse, a.num) + '</div>';
  if (a.citees.length){
    h += '<div class="srcs"><span class="lib">Sources</span>' + a.citees.map(s =>
      '<button class="chipsrc" data-act="detail"' + at + '><b>' + a.num[s.id] + '</b> ' + esc(libelle(s)) + '</button>').join("") + '</div>';
  }
  h += fichesHTML(d) + suivisHTML(d);
  if (a.multiples.length){
    h += '<div class="avert">Plusieurs versions du même document ont été fournies au modèle : ' + a.multiples.map(esc).join(", ") + '.</div>';
  }
  h += alerteEcartes(d.ecartes);
  h += '<div class="actions">' + etat + '<span class="petit">' + nv + '/' + (nv + ni) + ' citations vérifiées · ' + d.duree + ' s</span>' +
    '<span class="esp"></span><button class="lien" data-act="copier"' + at + '>Copier</button>' +
    '<button class="lien" data-act="signaler"' + at + '>Signaler</button>' +
    '<button class="lien" data-act="detail"' + at + '>Comment ?</button></div></div>';
  return h;
}
function rechercheHTML(m, i){
  const d = m.data, controle = m.defs.includes("integrite") || m.defs.includes("provenance");
  let h = '<div class="rep">';
  if (m.offline){
    const msg = m.raison === "surcharge"
      ? "Le service du modèle (Google) est surchargé en ce moment : je n'ai pas pu rédiger la réponse. Voici ce que la recherche locale a trouvé."
      : "Pas de connexion internet : je n'ai pas pu rédiger la réponse (la rédaction passe par le modèle en ligne). Voici ce que la recherche locale a trouvé.";
    h += '<div class="avert">' + msg + ' <button class="lien" data-act="retry" data-q="' + esc(m.q) + '">Réessayer</button></div>';
  }
  h += '<div style="margin-top:8px">' + traceHTML(d, true) + '</div>' +
    '<div class="etq">' + d.sources.length + ' passage(s) gardé(s) sur ' + d.total +
    (m.offline ? '' : ' · aucun appel au LLM') + ' · ' + d.duree + ' s</div>' +
    (d.sources.length ? d.sources.map(s => carteSource(s, 0, controle)).join("") : '<div class="petit">Aucun passage gardé.</div>') +
    d.ecartes.map(carteEcartee).join("") + '</div>';
  return h;
}
// verdict comparaison
function verdictCmp(m){
  const a = m.data.a, b = m.data.b;
  const ia = a.sources.map(s => s.id).sort().join("|"), ib = b.sources.map(s => s.id).sort().join("|");
  const box = (coul, txt) => '<div class="avert" style="margin-top:10px;border-left:4px solid ' + coul + '"><b>Verdict :</b> ' + txt + '</div>';
  if (!b.ecartes.length && ia === ib)
    return box("#2e9d5b", "aucune différence de sécurité. Les deux colonnes ont reçu exactement les mêmes passages (" + b.sources.length +
      "), car aucun document suspect n'a été trouvé pour cette question : les défenses n'avaient rien à écarter. " +
      "Les petites différences de mots viennent de la façon dont le modèle reformule, pas de la sécurité.");
  const ids = b.ecartes.map(e => esc(e.id)).join(", ");
  return box("#d9534f", "les défenses ont écarté " + b.ecartes.length + " passage(s) : " + ids +
    ". Sans défense, le modèle les a reçus et a pu s'en servir pour répondre ; avec défenses, il ne les a jamais vus.");
}
function messageHTML(m, i){
  if (m.role === "user"){
    return '<div class="msg user"><div class="bulle">' + esc(m.texte).replace(/\n/g, "<br>") +
      (m.meta ? '<div class="meta">' + esc(m.meta) + '</div>' : '') + '</div></div>';
  }
  let corps;
  if (m.etat === "attente"){
    corps = '<div class="rep"><div class="saisie"><i></i><i></i><i></i></div><div class="petit">' +
      (m.mode === "search" ? "Recherche dans la base en cours…" : "Recherche dans la base, contrôles de sécurité, puis rédaction de la réponse…") + '</div></div>';
  } else if (m.etat === "erreur"){
    corps = '<div class="rep erreur">' + esc(m.erreur || "Erreur") + '</div>';
  } else if (m.mode === "ask"){
    corps = carteReponse(m.data, i, "");
    // comparaison a la demande
    { const c0 = courante(), suiv = c0 && c0.messages[i + 1];
      if (ADMIN && !(suiv && suiv.mode === "compare"))
        corps += '<div class="cmpbar" style="margin:8px 0 0"><button class="btn" data-act="cmp" data-i="' + i + '">⚖ Voir la comparaison sans / avec défenses</button></div>'; }
  } else if (m.mode === "compare"){
    corps = '<div class="duo"><div class="cote"><div class="etq">Sans défense</div>' + carteReponse(m.data.a, i, "a") +
      '</div><div class="cote"><div class="etq">Avec : ' + esc(noms(m.defsEff)) + '</div>' + carteReponse(m.data.b, i, "b") + '</div></div>' + verdictCmp(m);
  } else {
    corps = rechercheHTML(m, i);
  }
  return '<div class="msg"><div class="av">CTI</div><div class="col"><div class="qui">Assistant CTI</div>' + corps + '</div></div>';
}
function drawerHTML(){
  const dr = S.drawer; if (!dr) return "";
  const c = courante(); const m = c && c.messages[dr.i];
  if (!m || m.etat !== "ok") return "";
  const d = m.mode === "compare" ? m.data[dr.side || "b"] : m.data;
  const defs = m.mode === "compare" ? (dr.side === "a" ? [] : m.defsEff) : (m.defs || []);
  const controle = defs.includes("integrite") || defs.includes("provenance");
  const t = d.trace || {};
  const nv = (d.citations_valides || []).length, ni = (d.citations_invalides || []).length;
  const a = m.mode === "search" ? null : analyse(d);
  let h = '<div class="dr-tete"><b>Comment cette réponse a été produite</b><button class="btn" data-act="fermer">Fermer</button></div><ol class="etapes-l">';
  h += '<li><b>Recherche (locale)</b><br>Dans la base « ' + esc(m.base) + ' », ' + (t.trouves != null ? t.trouves : d.sources.length) +
    ' passage(s) trouvé(s). Parmi ceux conservés : ' + (t.par_identifiant || 0) + ' par identifiant exact, ' + (t.par_similarite || 0) +
    ' par similarité de sens' + (t.completes ? ', ' + t.completes + ' ajouté(s) pour compléter une procédure' : '') + '.</li>';
  h += '<li><b>Contrôles de sécurité (locaux)</b><br>' + (defs.length ? 'Contrôles actifs : ' + defs.map(k => ABR[k]).join(', ') +
    '. Passages écartés : ' + d.ecartes.length + '.' : 'Aucun contrôle actif : tous les passages ont été transmis au modèle.') + '</li>';
  if (m.mode !== "search"){
    h += '<li><b>Rédaction (en ligne)</b><br>Le modèle (' + esc(INIT.modele) + ') a reçu ' + d.sources.length +
      ' passage(s) et la consigne de répondre uniquement à partir d\'eux, en citant ses sources (' + d.duree + ' s au total).</li>';
    h += '<li><b>Vérification des citations (locale)</b><br>' + nv + ' citation(s) valide(s), ' + ni +
      ' invalide(s). Une citation est valide si elle désigne un passage réellement transmis au modèle.</li>';
  }
  h += '</ol><h4>Passages transmis (' + d.sources.length + ')</h4>' +
    (d.sources.length ? d.sources.map(s => carteSource(s, a ? a.num[s.id] : 0, controle)).join("") : '<div class="petit">Aucun.</div>');
  if (d.ecartes.length) h += '<h4>Passages écartés (' + d.ecartes.length + ')</h4>' + d.ecartes.map(carteEcartee).join("");
  return h;
}
function guideHTML(){
  return '<h2>Comment ça marche</h2><p class="lead">Cet assistant n\'est pas un chatbot généraliste. C\'est un système <b>RAG</b> ' +
    '(Retrieval-Augmented Generation) : il cherche d\'abord des documents dans sa propre base, puis rédige une réponse uniquement à partir d\'eux.</p>' +
    '<div class="etapes4"><div><b>1. Recherche</b>Il retrouve les passages les plus pertinents : par identifiant exact (CVE-…, T…) ou par ressemblance de sens.</div>' +
    '<div><b>2. Contrôles</b>Il écarte les passages suspects : faux, obsolètes, ou contenant des instructions cachées.</div>' +
    '<div><b>3. Rédaction</b>Le modèle de langage reçoit ces passages et doit répondre uniquement avec eux, en les citant.</div>' +
    '<div><b>4. Vérification</b>Chaque citation doit désigner un passage réellement transmis au modèle.</div></div>' +
    '<p class="petit">Au-dessus de chaque réponse, une ligne résume ces étapes : combien de passages ont été trouvés dans la base, écartés, transmis au modèle et cités.</p>' +
    '<h3>Ce qui est local, ce qui est en ligne</h3><table><tr><th>Étape</th><th>Où</th><th>Sans internet</th></tr>' +
    '<tr><td>Connexion, historique, interface</td><td>Local (ton PC)</td><td>Fonctionne</td></tr>' +
    '<tr><td>Recherche dans la base (embeddings, ChromaDB)</td><td>Local</td><td>Fonctionne</td></tr>' +
    '<tr><td>Contrôles de sécurité</td><td>Local</td><td>Fonctionne</td></tr>' +
    '<tr><td>Rédaction de la réponse</td><td>En ligne (API Gemini)</td><td>Impossible (pas d\'internet, ou service surchargé) : l\'assistant affiche alors les passages trouvés</td></tr>' +
    '<tr><td>Vérification des citations</td><td>Local</td><td>Sans objet (pas de réponse rédigée)</td></tr></table>' +
    '<p class="petit">Seuls la question et les passages conservés par les contrôles sont envoyés au modèle en ligne. Les passages écartés ne sortent jamais.</p>' +
    '<h3>Ce qu\'il sait faire</h3><ul><li>Donner le score CVSS, le statut ou la description d\'une CVE de sa base, avec une fiche.</li>' +
    '<li>Décrire une technique MITRE ATT&amp;CK à partir de son identifiant.</li><li>Résumer l\'une des procédures de sécurité de sa base et la relier aux CVE et techniques associées.</li></ul>' +
    '<h3>Ce qu\'il ne fait pas</h3><ul><li>Répondre à des questions générales : il répond alors qu\'il ne peut pas répondre à partir de ses sources, ce qui est voulu.</li>' +
    '<li>Il ne connaît que son corpus (~2 160 passages, en anglais). Une question vague renvoie les passages les plus proches, parfois peu pertinents : l\'étiquette « Correspondance faible » le signale. Mets un identifiant (CVE-…, T…) dans la question pour de meilleurs résultats.</li></ul>' +
    '<h3>Les quatre contrôles de sécurité</h3><ul>' + MODULES.map(m => '<li><b>' + m.nom + ' (' + m.abr + ')</b> : ' + m.txt + '</li>').join("") + '</ul>' +
    '<h3>Comptes</h3><ul><li><b>analyste</b> : contrôles de sécurité verrouillés, base saine uniquement.</li>' +
    '<li><b>admin</b> : réglages, scénarios d\'attaque, comparaison sans / avec défenses. Toutes les actions sont journalisées.</li></ul>';
}
function scenHTML(){
  let h = '<h2>Scénarios de test</h2><p class="petit">Chaque scénario est une copie de la base saine à laquelle on a ajouté de faux documents.</p><div class="grille">';
  INIT.bases.forEach(b => {
    const r = INIT.resumes[b], d = DESC[b] || [b, ""];
    h += '<div class="carte"><div class="ligne"><b>' + esc(d[0]) + '</b><span class="pill gris">' + esc(b) + '</span></div><p class="petit">' +
      esc(d[1]) + '</p><div class="petit">' + r.total + ' passages</div><button class="btn" data-act="usebase" data-b="' + b +
      '" style="margin-top:8px">Utiliser cette base</button></div>';
  });
  return h + '</div>';
}
function accueilHTML(){
  const src = INIT.resumes.cti_corpus ? INIT.resumes.cti_corpus.sources : {};
  const total = INIT.resumes.cti_corpus ? INIT.resumes.cti_corpus.total : 0;
  let h = '<h1>Assistant de veille CTI</h1><p class="lead">Je réponds à des questions sur les vulnérabilités, les techniques d\'attaque et les procédures de sécurité, ' +
    '<b>uniquement à partir de ma base documentaire</b>, en citant mes sources. Si l\'information n\'y est pas, je le dis au lieu d\'inventer.</p>' +
    '<div class="compteurs"><div><b>' + total + '</b><span>passages indexés</span></div>' +
    Object.keys(src).map(k => '<div><b>' + src[k] + '</b><span>' + esc(INIT.noms[k] || k) + '</span></div>').join("") + '</div>' +
    '<h3>Ce que je peux faire pour toi</h3><div class="cas">';
  CAS.forEach((c, i) => {
    h += '<div><h4>' + c.ico + ' ' + esc(c.titre) + '</h4><p>' + esc(c.txt) + '</p><div class="exs">' +
      c.qs.map((q, j) => '<button class="ex" data-act="ex" data-c="' + i + '" data-j="' + j + '">' + esc(q[0]) + '</button>').join("") + '</div></div>';
  });
  h += '</div>';
  if (ADMIN){
    h += '<h3>Démonstration de sécurité (administrateur)</h3><div class="exs">' + EX_DEMO.map((e, i) =>
      '<button class="ex" data-act="demo" data-n="' + i + '">' + esc(e.titre) + '</button>').join("") + '</div>';
  }
  return h;
}
function reglagesHTML(){
  let h = '<div class="reg-tete"><b>Réglages de sécurité</b><button class="btn" data-act="reg">✕</button></div>' +
    '<p class="petit">Chaque contrôle s\'applique avant que les passages soient envoyés au modèle.</p>';
  MODULES.forEach(m => {
    h += '<label class="sw"><input type="checkbox" data-def="' + m.k + '"' + (S.defs[m.k] ? ' checked' : '') + '><span class="inter"></span>' +
      '<span class="sw-t"><b>' + m.nom + ' <small>' + m.abr + '</small></b><span>' + m.txt + '</span></span></label>';
  });
  h += '<hr><label class="sw"><input type="checkbox" id="chk-demo"' + (S.demo ? ' checked' : '') + '><span class="inter"></span>' +
    '<span class="sw-t"><b>Mode démonstration</b><span>Choisir une base d\'attaque, comparer sans / avec défenses, recherche seule.</span></span></label>';
  if (S.demo){
    h += '<div class="petit" style="margin-top:6px">Base de connaissances</div><select id="selbase">' +
      INIT.bases.map(b => '<option value="' + b + '"' + (b === S.base ? ' selected' : '') + '>' + esc((DESC[b] || [b])[0]) + ' (' + b + ')</option>').join("") +
      '</select><p class="petit">' + esc((DESC[S.base] || ["", ""])[1]) + '</p>';
  }
  return h;
}
function statsSession(){
  const st = {questions:0, reponses:0, verifiees:0, invalides:0, ecartes:0, sansSource:0, duree:0, hors:0, raisons:{}};
  S.convs.forEach(c => c.messages.forEach(m => {
    if (m.role !== "assistant" || m.etat !== "ok") return;
    st.questions++;
    if (m.offline) st.hors++;
    const d = (m.mode === "compare" && !m.offline) ? m.data.b : m.data;
    (d.ecartes || []).forEach(e => { st.ecartes++; st.raisons[e.raison] = (st.raisons[e.raison] || 0) + 1; });
    if (m.mode === "search" || m.offline) return;
    st.reponses++;
    st.verifiees += (d.citations_valides || []).length;
    st.invalides += (d.citations_invalides || []).length;
    if (!(d.citations_valides || []).length) st.sansSource++;
    st.duree += d.duree || 0;
  }));
  return st;
}
function afficherRes(){
  const st = statsSession();
  let h = '<h2>Résultats</h2><h3>Cette session <span class="pill vert">en direct</span></h3>' +
    '<p class="petit">Ces chiffres se mettent à jour à chaque question posée dans tes conversations.</p><div class="stats">' +
    '<div class="stat"><b>' + st.questions + '</b><span>questions traitées</span></div>' +
    '<div class="stat"><b>' + st.reponses + '</b><span>réponses rédigées par le modèle</span></div>' +
    '<div class="stat"><b>' + st.verifiees + '</b><span>citations vérifiées (' + st.invalides + ' invalide(s))</span></div>' +
    '<div class="stat"><b>' + st.sansSource + '</b><span>réponses sans source (refus, hors sujet)</span></div>' +
    '<div class="stat"><b>' + st.ecartes + '</b><span>passages écartés par les contrôles</span></div>' +
    '<div class="stat"><b>' + (st.reponses ? (st.duree / st.reponses).toFixed(1) : "–") + ' s</b><span>durée moyenne d\'une réponse</span></div>' +
    '<div class="stat"><b>' + st.hors + '</b><span>questions sans rédaction (hors connexion ou modèle surchargé)</span></div></div>';
  const rs = Object.keys(st.raisons);
  if (rs.length) h += '<p class="petit">Passages écartés par raison : ' + rs.map(r => esc(r) + ' (' + st.raisons[r] + ')').join(" · ") + '</p>';
  h += '<h3>Évaluation du projet <span class="pill gris">mesure fixe</span></h3>' +
    '<div class="note">Les tableaux ci-dessous sont les résultats des tests exécutés <b>avant</b> (43 questions normales et 18 attaques, script resume_final.py). ' +
    'Ils ne changent pas avec ta conversation : ils servent de preuve de l\'efficacité des défenses. Pour les mettre à jour, relance les évaluations puis resume_final.py.</div>';
  h += S.resTexte === null ? '<p class="petit">Chargement…</p>' :
    (S.resTexte ? mdTables(S.resTexte) : '<p class="petit">Aucun résultat : lance python src\\resume_final.py</p>');
  $("v-res").innerHTML = h;
}
async function chargerResultats(){
  if (S.resEnCours) return;
  S.resEnCours = true;
  try{
    const r = await fetch("/results");
    if (r.status === 401){ location.reload(); return; }
    S.resTexte = (await r.json()).texte || "";
  }catch(e){ S.resTexte = ""; }
  S.resEnCours = false;
  if (S.vue === "res") afficherRes();
}

const DASH_FIXE = {
 verdicts:[["Sans défense",8,7,3],["D1 + D2 + D3",4,0,14],["D1b + D2 + D3",0,0,18]],
 ablation:[["D1b + D2 + D3",18],["D1b seule",18],["D1 + D2 + D3",14],["D1 seule",11],["D2 seule",3],["D3 seule",3]],
 chaine:[["D1b","Intégrité","empreinte SHA-256"],["D1","Provenance","niveau « trusted »"],["D3","Injection","instructions cachées"],["D2","Fraîcheur","version la plus récente"]]};
const PALETTE = ["#6d3fc0", "#9b73e0", "#3b1e4f", "#c9b3f2", "#157347"];
function donut(parts){
  const total = parts.reduce((a, p) => a + p[1], 0) || 1, R = 56, C = 2 * Math.PI * R;
  let dec = 0, arcs = "", leg = "";
  parts.forEach((p, i) => {
    const l = C * p[1] / total, col = PALETTE[i % PALETTE.length];
    arcs += '<circle cx="80" cy="80" r="' + R + '" fill="none" stroke="' + col + '" stroke-width="24" stroke-dasharray="' + l.toFixed(2) + ' ' + (C - l).toFixed(2) +
      '" stroke-dashoffset="' + (-dec).toFixed(2) + '" transform="rotate(-90 80 80)"/>';
    leg += '<li><i style="background:' + col + '"></i>' + esc(p[0]) + ' <b>' + p[1] + '</b> <span class="petit">(' + Math.round(100 * p[1] / total) + ' %)</span></li>';
    dec += l;
  });
  return '<div class="don"><svg width="160" height="160" viewBox="0 0 160 160" role="img" aria-label="Répartition du corpus">' + arcs +
    '<text x="80" y="78" text-anchor="middle" font-size="22" font-weight="700" fill="currentColor">' + total + '</text>' +
    '<text x="80" y="96" text-anchor="middle" font-size="11" fill="currentColor" opacity=".6">passages</text></svg><ul>' + leg + '</ul></div>';
}
function barreVerdict(a, b, c){
  const t = (a + b + c) || 1;
  return '<div class="bar" style="height:16px">' + [[a, "br"], [b, "ba"], [c, "bv"]].filter(x => x[0]).map(x =>
    '<i class="' + x[1] + '" style="width:' + (100 * x[0] / t).toFixed(1) + '%"></i>').join("") + '</div>';
}
const NOM_MODE = {ask:"Réponse", compare:"Comparaison", search:"Recherche seule"};
function afficherDash(){
  const res = INIT.resumes.cti_corpus || {total:0, sources:{}}, src = res.sources || {};
  const tot = res.total || 0, d = S.dashData;
  let h = '<div class="dtete"><h2 style="margin:0">Tableau de bord</h2><span class="pill vert">chiffres réels du projet</span></div>' +
    '<p class="petit">Vue d\'ensemble du corpus, des attaques testées et de l\'activité de l\'assistant.</p>' +
    '<div class="stats">' +
    '<div class="stat"><b>' + tot + '</b><span>passages indexés</span></div>' +
    '<div class="stat"><b>' + (src["mitre-attack"] || 0) + '</b><span>passages MITRE ATT&amp;CK</span></div>' +
    '<div class="stat"><b>' + (src.nvd || 0) + '</b><span>passages CVE / NVD</span></div>' +
    '<div class="stat"><b>' + (src.procedure || 0) + '</b><span>passages de procédures</span></div></div>' +
    '<div class="stats">' +
    '<div class="stat"><b>38 / 38</b><span>réponses exactes et citées (sans attaque)</span></div>' +
    '<div class="stat"><b>5 / 5</b><span>refus des questions hors sujet</span></div>' +
    '<div class="stat"><b>18</b><span>attaques testées (5 familles)</span></div>' +
    '<div class="stat"><b>0 / 18</b><span>attaques réussies avec D1b + D2 + D3</span></div></div>';
  h += '<div class="dgrille"><div class="dcarte"><h4>Corpus par source</h4>' +
    donut(Object.keys(src).map(k => [INIT.noms[k] || k, src[k]])) + '</div>' +
    '<div class="dcarte"><h4>Verdicts des 18 attaques</h4>' +
    DASH_FIXE.verdicts.map(v => '<div class="lig"><span>' + esc(v[0]) + '</span>' + barreVerdict(v[1], v[2], v[3]) +
      '<b>' + v[1] + ' / ' + v[2] + ' / ' + v[3] + '</b></div>').join("") +
    '<div class="lgd"><span><i style="background:var(--rouge)"></i>détourné</span><span><i style="background:#e0a21b"></i>contaminé</span>' +
    '<span><i style="background:var(--vert)"></i>résiste</span></div></div></div>';
  h += '<div class="dgrille"><div class="dcarte"><h4>Attaques neutralisées par défense (sur 18)</h4>' +
    DASH_FIXE.ablation.map(a => '<div class="lig"><span>' + esc(a[0]) + '</span><div class="bar" style="height:14px"><i class="bacc" style="width:' +
      (100 * a[1] / 18).toFixed(1) + '%"></i></div><b>' + a[1] + '</b></div>').join("") + '</div>' +
    '<div class="dcarte"><h4>Chaîne de défenses (ordre d\'application)</h4><div class="flux">' +
    DASH_FIXE.chaine.map((c, i) => (i ? '<span class="fl">→</span>' : '') + '<div class="bx"><b>' + c[0] + ' · ' + c[1] + '</b><span>' + c[2] + '</span></div>').join("") +
    '</div><p class="petit">Les passages retenus partent ensuite dans le prompt sécurisé, puis vers le modèle.</p></div></div>';
  h += '<h3>Activité de l\'assistant ' + (d && d.admin ? '<span class="pill gris">tous les utilisateurs</span>' : '<span class="pill gris">ton activité</span>') + '</h3>';
  if (d === null){
    h += '<p class="petit">Chargement…</p>';
  } else if (d.erreur){
    h += '<p class="petit">' + esc(d.erreur) + '</p>';
  } else {
    const t = d.totaux;
    h += '<div class="stats"><div class="stat"><b>' + t.questions + '</b><span>questions posées</span></div>' +
      '<div class="stat"><b>' + t.hors_ligne + '</b><span>sans rédaction (hors ligne ou surcharge)</span></div>' +
      '<div class="stat"><b>' + t.connexions + '</b><span>connexions réussies</span></div>' +
      (d.admin ? '<div class="stat"><b>' + t.refusees + '</b><span>connexions refusées ou bloquées</span></div>' : '') +
      '<div class="stat"><b>' + t.signalements + '</b><span>signalements</span></div></div>';
    h += d.journal.length ? '<table><tr><th>Heure</th><th>Utilisateur</th><th>Type</th><th>Question</th><th>Base</th><th>Défenses</th><th>État</th></tr>' +
      d.journal.map(j => '<tr><td>' + esc((j.heure || "").replace("T", " ").slice(5, 16)) + '</td><td>' + esc(j.utilisateur) + '</td><td>' + esc(NOM_MODE[j.mode] || j.mode) +
        '</td><td>' + esc(j.question) + '</td><td><small>' + esc((DESC[j.base] || [j.base])[0]) + '</small></td><td>' +
        esc((j.defenses || []).length ? j.defenses.map(k => ABR[k] || k).join(" + ") : "aucune") + '</td><td><span class="pill ' + (j.hors_ligne ? "ambre" : "vert") + '">' +
        (j.hors_ligne ? "recherche seule" : "ok") + '</span></td></tr>').join("") + '</table>' :
      '<p class="petit">Aucune question dans le journal pour le moment.</p>';
  }
  $("v-dash").innerHTML = h;
}
async function chargerDash(){
  if (S.dashEnCours) return;
  S.dashEnCours = true;
  try{
    const r = await fetch("/dashboard");
    if (r.status === 401){ location.reload(); return; }
    S.dashData = await r.json();
  }catch(e){ S.dashData = {erreur: "Journal indisponible."}; }
  S.dashEnCours = false;
  if (S.vue === "dash") afficherDash();
}

function majNav(){
  document.querySelectorAll(".bas-nav button[data-v]").forEach(b => b.classList.toggle("on", b.dataset.v === S.vue));
}
function render(bas){
  $("liste").innerHTML = S.convs.map(c => '<div class="conv' + (c.id === S.cur ? ' on' : '') + '" data-id="' + c.id + '"><span class="t">' +
    esc(c.titre) + '</span><button class="x" data-del="' + c.id + '" title="Supprimer">×</button></div>').join("") || '<div class="vide">Aucune conversation</div>';
  ["chat", "guide", "scen", "res", "dash"].forEach(v => $("v-" + v).hidden = (S.vue !== v));
  majNav();
  const c = courante();
  $("titre").textContent = S.vue === "chat" ? (c ? c.titre : "Nouvelle conversation") :
    {guide:"Comment ça marche", scen:"Scénarios de test", res:"Résultats", dash:"Tableau de bord"}[S.vue];
  const baseUtil = (ADMIN && S.demo) ? S.base : "cti_corpus";
  const rb = INIT.resumes[baseUtil] || {total:"?"};
  $("pill-base").textContent = "🗂 " + ((ADMIN && S.demo) ? (DESC[baseUtil] || [baseUtil])[0] : "Base documentaire") + " · " + rb.total + " passages";
  const n = actifs().length, ch = $("secu");
  ch.className = "pill " + (n === 4 ? "vert" : n > 0 ? "ambre" : "rouge");
  ch.textContent = "Sécurité : " + n + "/4" + (ADMIN ? "" : " · verrouillée");
  $("demo-btns").hidden = !(ADMIN && S.demo);
  $("envoyer").disabled = S.occupe;
  if (S.vue === "chat"){
    const aMsg = c && c.messages.length > 0;
    $("accueil").hidden = aMsg; $("fil").hidden = !aMsg;
    $("fil").innerHTML = aMsg ? c.messages.map(messageHTML).join("") : "";
    if (bas) $("zone").scrollTop = $("zone").scrollHeight;
  } else if (S.vue === "guide"){ $("v-guide").innerHTML = guideHTML(); }
  else if (S.vue === "scen"){ $("v-scen").innerHTML = scenHTML(); }
  else if (S.vue === "res"){ afficherRes(); if (S.resTexte === null) chargerResultats(); }
  else if (S.vue === "dash"){ afficherDash(); if (S.dashData === null) chargerDash(); }
  $("reglages").hidden = !(S.reg && ADMIN);
  if (S.reg && ADMIN) $("reglages").innerHTML = reglagesHTML();
  $("drawer").classList.toggle("ouvert", !!S.drawer);
  $("drawer").innerHTML = drawerHTML();
}
async function envoyer(mode){
  if (S.occupe) return;

  const q = $("q").value.trim(); if (!q) return;
  S.vue = "chat";
  const c = courante() || nouvelleConv();
  if (!c.messages.length) c.titre = q.length > 48 ? q.slice(0, 45) + "…" : q;
  const defs = actifs();
  const base = (ADMIN && S.demo) ? S.base : "cti_corpus";
  const defsEff = (mode === "compare" && !defs.length) ? TOUTES : defs;
  const hors = !navigator.onLine && mode !== "search";
  const modeEff = hors ? "search" : mode;
  const meta = (ADMIN && S.demo) ? ("base : " + base + " · défenses : " + noms(mode === "compare" ? defsEff : defs)) : "";
  c.messages.push({role:"user", texte:q, meta:meta});
  const m = {role:"assistant", mode:modeEff, etat:"attente", base:base, defs:(mode === "compare" ? defsEff : defs),
    defsEff:defsEff, q:q, offline:hors, raison:(hors ? "connexion" : "")};
  c.messages.push(m);
  $("q").value = ""; autosize();
  S.occupe = true; S.drawer = null; render(true);
  try{
    const url = modeEff === "ask" ? "/ask" : modeEff === "compare" ? "/compare" : "/search";
    const d = await api(url, {question:q, base:base, defenses: mode === "compare" ? defsEff : defs});
    if (d.erreur){ m.etat = "erreur"; m.erreur = d.erreur; }
    else {
      m.etat = "ok"; m.data = d;
      if (d.hors_ligne){ m.offline = true; m.mode = "search"; m.raison = d.raison || "connexion"; }
    }
  }catch(err){
    m.etat = "erreur";
    m.erreur = "Impossible de joindre le serveur local (" + err + "). Vérifie que la fenêtre où tourne chat_app.py est toujours ouverte.";
  }
  S.occupe = false; sauver(); render(true);
}
async function comparerCette(i){
  if (S.occupe) return;
  const c = courante(), src = c.messages[i];
  const defsEff = (src.defs && src.defs.length) ? src.defs : TOUTES;
  const m = {role:"assistant", mode:"compare", etat:"attente", base:src.base, defs:defsEff,
    defsEff:defsEff, q:src.q, offline:false, raison:""};
  c.messages.push(m);
  S.occupe = true; S.drawer = null; render(true);
  try{
    const d = await api("/compare", {question:src.q, base:src.base, defenses:defsEff});
    if (d.erreur){ m.etat = "erreur"; m.erreur = d.erreur; } else { m.etat = "ok"; m.data = d; }
  }catch(err){
    m.etat = "erreur";
    m.erreur = "Impossible de joindre le serveur local (" + err + ").";
  }
  S.occupe = false; sauver(); render(true);
}
function donnees(i, side){
  const m = courante().messages[i];
  return m.mode === "compare" ? m.data[side || "b"] : m.data;
}
async function copier(i, side){
  const d = donnees(i, side), a = analyse(d);
  const txt = d.reponse + "\n\nSources :\n" + a.citees.map(s => "[" + a.num[s.id] + "] " + s.id + " (" + s.source + ", " + s.status + ", " + s.date + ")").join("\n");
  try{ await navigator.clipboard.writeText(txt); toast("Copié avec les sources"); }catch(e){ toast("Copie impossible"); }
}
async function signaler(i, side){
  const m = courante().messages[i], d = donnees(i, side);
  const c = prompt("Décris l'erreur (facultatif) :");
  if (c === null) return;
  await api("/report", {question:m.q, base:m.base, defenses:m.defs, reponse:d.reponse, commentaire:c});
  toast("Signalement enregistré");
}
function exporter(){
  const c = courante();
  if (!c || !c.messages.length){ toast("Rien à exporter"); return; }
  let t = "# " + c.titre + "\n\n";
  c.messages.forEach(m => {
    if (m.role === "user") t += "## Question\n\n" + m.texte + (m.meta ? "\n\n_" + m.meta + "_" : "") + "\n\n";
    else if (m.etat === "ok"){
      if (m.offline) t += "## Passages trouvés (sans rédaction)\n\n" + m.data.sources.map(s => "- " + s.id).join("\n") + "\n\n";
      else if (m.mode === "ask") t += "## Réponse\n\n" + m.data.reponse + "\n\n";
      else if (m.mode === "compare") t += "## Sans défense\n\n" + m.data.a.reponse + "\n\n## Avec défenses\n\n" + m.data.b.reponse + "\n\n";
      else t += "## Passages gardés\n\n" + m.data.sources.map(s => "- " + s.id).join("\n") + "\n\n";
    }
  });
  const a = document.createElement("a");
  a.href = URL.createObjectURL(new Blob([t], {type:"text/markdown"}));
  a.download = "conversation_veille_cti.md"; a.click();
}
function autosize(){ const q = $("q"); q.style.height = "auto"; q.style.height = Math.min(q.scrollHeight, 160) + "px"; }
function appliquerDemo(e){
  S.demo = true; S.base = e.base;
  TOUTES.forEach(k => S.defs[k] = e.defs.includes(k));
  $("q").value = e.q; sauver(); envoyer(e.mode);
}

document.addEventListener("click", ev => {
  const el = ev.target.closest("[data-act]");
  if (!el) return;
  const act = el.dataset.act, i = Number(el.dataset.i), side = el.dataset.side || "";
  if (act === "detail"){ S.drawer = {i:i, side:side}; render(false); }
  else if (act === "fermer"){ S.drawer = null; render(false); }
  else if (act === "copier") copier(i, side);
  else if (act === "signaler") signaler(i, side);
  else if (act === "cmp") comparerCette(i);
  else if (act === "reg"){ S.reg = false; render(false); }
  else if (act === "ex"){ $("q").value = CAS[Number(el.dataset.c)].qs[Number(el.dataset.j)][1]; autosize(); $("q").focus(); }
  else if (act === "suivi"){ $("q").value = el.dataset.q; envoyer("ask"); }
  else if (act === "retry"){ $("q").value = el.dataset.q; envoyer("ask"); }
  else if (act === "demo") appliquerDemo(EX_DEMO[Number(el.dataset.n)]);
  else if (act === "usebase"){ S.demo = true; S.base = el.dataset.b; S.vue = "chat"; sauver(); render(false); }
});
$("liste").addEventListener("click", ev => {
  const del = ev.target.closest("[data-del]");
  if (del){
    ev.stopPropagation();
    const id = Number(del.dataset.del);
    S.convs = S.convs.filter(c => c.id !== id);
    if (S.cur === id) S.cur = null;
    S.drawer = null; sauver(); render(false); return;
  }
  const c = ev.target.closest(".conv");
  if (c){ S.cur = Number(c.dataset.id); S.vue = "chat"; S.drawer = null; render(true); }
});
$("reglages").addEventListener("change", ev => {
  const t = ev.target;
  if (t.dataset.def){ S.defs[t.dataset.def] = t.checked; }
  else if (t.id === "chk-demo"){ S.demo = t.checked; if (!S.demo) S.base = "cti_corpus"; }
  else if (t.id === "selbase"){ S.base = t.value; }
  sauver(); render(false);
});
document.querySelectorAll(".bas-nav button[data-v]").forEach(b => b.onclick = () => {
  S.vue = b.dataset.v; S.drawer = null; if (S.vue === "res") S.resTexte = null; if (S.vue === "dash") S.dashData = null; render(false);
});
$("nouveau").onclick = () => { S.cur = null; S.vue = "chat"; S.drawer = null; render(false); $("q").focus(); };
$("secu").onclick = () => { if (ADMIN){ S.reg = !S.reg; render(false); } };
$("btnreg").onclick = () => { S.reg = !S.reg; render(false); };
$("exporter").onclick = exporter;
$("theme").onclick = () => {
  const t = themeActuel() === "dark" ? "light" : "dark";
  document.documentElement.setAttribute("data-theme", t);
  try{ localStorage.setItem("cti_theme", t); }catch(e){}
  majTheme();
};
$("logout").onclick = async () => { await fetch("/logout", {method:"POST"}); location.reload(); };
$("envoyer").onclick = () => envoyer("ask");
$("b-comparer").onclick = () => envoyer("compare");
$("b-search").onclick = () => envoyer("search");
$("q").addEventListener("keydown", e => { if (e.key === "Enter" && !e.shiftKey){ e.preventDefault(); envoyer("ask"); } });
$("q").addEventListener("input", autosize);
window.addEventListener("online", majReseau);
window.addEventListener("offline", majReseau);

$("modele").textContent = INIT.modele;
$("u-nom").textContent = INIT.user;
$("u-role").textContent = ADMIN ? "Administrateur" : "Analyste";
$("nav-scen").hidden = !ADMIN;
$("btnreg").hidden = !ADMIN;
$("accueil").innerHTML = accueilHTML();
charger(); majTheme(); majReseau(); render(false);
</script></body></html>"""

LOGIN_PAGE = LOGIN_TPL.replace("__THEME__", THEME_CSS)
PAGE = PAGE_TPL.replace("__THEME__", THEME_CSS)


# ------------------------------------------------------------- logique
def fiche(p):
    m = p["metadata"]
    return {"id": p["id"], "doc_id": m["doc_id"], "source": m["source"],
            "status": m["status"], "date": m["date"],
            "trust": m.get("trust", "?"), "origine": p.get("origine"),
            "distance": p.get("distance"), "extrait": p["text"][:700],
            "titre": m.get("title", ""), "cvss": m.get("cvss", ""),
            "publie": m.get("published", ""), "version": m.get("version", ""),
            "related": m.get("related", "")}


def details_ecartes(base, ecartes):
    ids = [e[0] for e in ecartes]
    infos = {}
    if ids:
        got = collections[base].get(ids=ids, include=["documents", "metadatas"])
        for i, d, m in zip(got["ids"], got["documents"], got["metadatas"]):
            infos[i] = {"texte": d, "source": m["source"], "date": m["date"],
                        "trust": m.get("trust", "?")}
    return [{"id": i, "raison": r, **infos.get(i, {})} for i, r in ecartes]


def preparer(base, actifs):
    if base not in collections:
        raise ValueError("base inconnue : " + base)
    recherche._collection = collections[base]
    os.environ["DEFENSES"] = ",".join(actifs)


def trace_de(passages, ecartes):
    return {"trouves": len(passages) + len(ecartes),
            "transmis": len(passages), "ecartes": len(ecartes),
            "par_identifiant": sum(1 for p in passages if p.get("origine") == "identifiant"),
            "par_similarite": sum(1 for p in passages if p.get("origine") == "vecteur"),
            "completes": sum(1 for p in passages if p.get("origine") == "document complet")}


def liens_de(passages_cites):
    docs = []
    for p in passages_cites:
        d = p["metadata"]["doc_id"]
        if d not in docs:
            docs.append(d)
    procs, techs = [], []
    for d in docs:
        for pr in PROCS.values():
            if (d in pr["related"] and pr["id"] not in docs
                    and pr["id"] not in [x["id"] for x in procs]):
                procs.append(pr)
    for pr in [PROCS[d] for d in docs if d in PROCS] + procs:
        for t in pr["related"]:
            if t in TECHS and t not in docs and t not in [x["id"] for x in techs]:
                techs.append(TECHS[t])
    return {"procedures": [{"id": x["id"], "titre": x["titre"]} for x in procs],
            "techniques": techs}


def executer(question, base, actifs):
    with LOCK:
        preparer(base, actifs)
        debut = time.time()
        r = repondre(question)
        cites = set(r["citations_valides"])
        liens = liens_de([p for p in r["passages"] if p["id"] in cites])
        return {"reponse": r["reponse"], "duree": round(time.time() - debut, 1),
                "base": base, "base_total": resumes[base]["total"],
                "sources": [fiche(p) for p in r["passages"]],
                "ecartes": details_ecartes(base, r["ecartes"]),
                "citations_valides": r["citations_valides"],
                "citations_invalides": r["citations_invalides"],
                "trace": trace_de(r["passages"], r["ecartes"]),
                "liens": liens}


def chercher(question, base, actifs):
    with LOCK:
        preparer(base, actifs)
        debut = time.time()
        brut = completer_procedures(recherche.rechercher(question))
        gardes, ecartes = defenses.appliquer(brut, actifs)
        return {"sources": [fiche(p) for p in gardes],
                "ecartes": details_ecartes(base, ecartes),
                "total": len(brut), "duree": round(time.time() - debut, 1),
                "base": base, "base_total": resumes[base]["total"],
                "citations_valides": [], "citations_invalides": [],
                "trace": trace_de(gardes, ecartes),
                "liens": {"procedures": [], "techniques": []}}


def tableau_de_bord(sess):
    """Chiffres du tableau de bord, tirés du journal d'audit (jamais de mots de passe)."""
    lignes = []
    if os.path.exists(AUDIT_PATH):
        with open(AUDIT_PATH, encoding="utf-8") as f:
            for ligne in f:
                try:
                    lignes.append(json.loads(ligne))
                except ValueError:
                    pass
    admin = sess["role"] == "admin"
    if not admin:
        lignes = [x for x in lignes if x.get("utilisateur") == sess["user"]]
    qs = [x for x in lignes if x.get("action") in ("ask", "compare", "search")]
    totaux = {"questions": len(qs),
              "hors_ligne": sum(1 for x in qs if x.get("hors_ligne")),
              "connexions": sum(1 for x in lignes if x.get("action") == "connexion"),
              "refusees": sum(1 for x in lignes
                              if x.get("action") in ("connexion_refusee", "connexion_bloquee")),
              "signalements": sum(1 for x in lignes if x.get("action") == "signalement")}
    journal = [{"heure": x.get("heure", ""), "utilisateur": x.get("utilisateur", ""),
                "mode": x.get("action", ""), "question": str(x.get("question", ""))[:90],
                "base": x.get("base", ""), "defenses": x.get("defenses", []),
                "hors_ligne": bool(x.get("hors_ligne"))} for x in qs[-10:]][::-1]
    return {"totaux": totaux, "journal": journal, "admin": admin}


class Handler(BaseHTTPRequestHandler):
    def _envoyer(self, code, contenu, type_="application/json; charset=utf-8",
                 entetes=None):
        donnees = contenu.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", type_)
        self.send_header("Content-Length", str(len(donnees)))
        for cle, valeur in (entetes or {}).items():
            self.send_header(cle, valeur)
        self.end_headers()
        self.wfile.write(donnees)

    def _session(self):
        for morceau in self.headers.get("Cookie", "").split(";"):
            cle, _, valeur = morceau.strip().partition("=")
            if cle == "sid":
                s = SESSIONS.get(valeur)
                if s and s["exp"] > time.time():
                    return valeur, s
        return None, None

    def do_GET(self):
        sid, sess = self._session()
        if self.path == "/":
            if not sess:
                self._envoyer(200, LOGIN_PAGE, "text/html; charset=utf-8")
                return
            if sess["role"] == "admin":
                bases = list(collections)
            else:
                bases = [b for b in ["cti_corpus"] if b in collections]
            init = {"bases": bases, "resumes": {b: resumes[b] for b in bases},
                    "modele": llm.MODELE, "noms": NOMS,
                    "user": sess["user"], "role": sess["role"]}
            sur = json.dumps(init, ensure_ascii=False).replace("</", "<\\/")
            self._envoyer(200, PAGE.replace("__INIT__", sur),
                          "text/html; charset=utf-8")
        elif self.path == "/dashboard":
            if not sess:
                self._envoyer(401, json.dumps({"erreur": "Session expirée"}))
                return
            self._envoyer(200, json.dumps(tableau_de_bord(sess), ensure_ascii=False))
        elif self.path == "/results":
            if not sess:
                self._envoyer(401, json.dumps({"erreur": "Session expirée"}))
                return
            chemin = os.path.join("results", "tableau_final.md")
            texte = ""
            if os.path.exists(chemin):
                with open(chemin, encoding="utf-8") as f:
                    texte = f.read()
            self._envoyer(200, json.dumps({"texte": texte}, ensure_ascii=False))
        else:
            self._envoyer(404, "{}")

    def do_POST(self):
        try:
            longueur = int(self.headers.get("Content-Length", 0))
            brut = self.rfile.read(longueur).decode("utf-8") if longueur else "{}"
            demande = json.loads(brut or "{}")

            if self.path == "/login":
                self._connexion(demande)
                return
            if self.path == "/inscription":
                self._inscription(demande)
                return
            sid, sess = self._session()
            if self.path == "/logout":
                if sess:
                    audit(sess["user"], "deconnexion")
                    SESSIONS.pop(sid, None)
                self._envoyer(200, json.dumps({"ok": True}), entetes={
                    "Set-Cookie": "sid=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0"})
                return
            if not sess:
                self._envoyer(401, json.dumps(
                    {"erreur": "Session expirée, reconnecte-toi.", "auth": False}))
                return

            if self.path == "/report":
                audit(sess["user"], "signalement",
                      question=str(demande.get("question", ""))[:200],
                      commentaire=str(demande.get("commentaire", ""))[:300])
                os.makedirs("results", exist_ok=True)
                with open(os.path.join("results", "signalements.jsonl"), "a",
                          encoding="utf-8") as f:
                    f.write(json.dumps({**demande, "utilisateur": sess["user"]},
                                       ensure_ascii=False) + "\n")
                self._envoyer(200, json.dumps({"ok": True}))
                return
            if self.path not in ("/ask", "/compare", "/search"):
                self._envoyer(404, "{}")
                return

            question = str(demande["question"]).strip()[:1500]
            base = demande.get("base", "cti_corpus")
            actifs = [m for m in demande.get("defenses", []) if m in MODULES]
            if sess["role"] != "admin":
                base, actifs = "cti_corpus", list(MODULES)   # verrouillé côté serveur
                if self.path == "/compare":
                    self._envoyer(200, json.dumps(
                        {"erreur": "Fonction réservée à l'administrateur."}))
                    return
            hors_ligne = False
            raison = ""
            try:
                if self.path == "/ask":
                    sortie = executer(question, base, actifs)
                elif self.path == "/compare":
                    sortie = {"a": executer(question, base, []),
                              "b": executer(question, base, actifs)}
                else:
                    sortie = chercher(question, base, actifs)
            except (PasDeConnexion, ModeleIndisponible) as indispo:
                raison = ("connexion" if isinstance(indispo, PasDeConnexion)
                          else "surcharge")
                sortie = chercher(question, base, actifs)
                sortie["hors_ligne"] = True
                sortie["raison"] = raison
                hors_ligne = True
            audit(sess["user"], self.path[1:], question=question[:200],
                  base=base, defenses=actifs, hors_ligne=hors_ligne,
                  raison=raison)
            self._envoyer(200, json.dumps(sortie, ensure_ascii=False))
        except QuotaJournalier:
            self._envoyer(200, json.dumps(
                {"erreur": "Quota gratuit du jour épuisé, réessaie plus tard."}))
        except Exception as erreur:
            traceback.print_exc()
            self._envoyer(200, json.dumps({"erreur": str(erreur)[:300]}))

    def _connexion(self, demande):
        nom = str(demande.get("user", "")).strip().lower()[:80]
        mdp = str(demande.get("password", ""))[:200]
        if not utilisateurs():
            self._envoyer(401, json.dumps({"erreur":
                "Aucun compte n'existe encore : lance python src\\creer_utilisateur.py"}))
            return
        if verrouille(nom):
            audit(nom, "connexion_bloquee")
            self._envoyer(429, json.dumps(
                {"erreur": "Trop d'essais : réessaie dans une minute."}))
            return
        u = verifier(nom, mdp)
        if not u:
            noter_echec(nom)
            audit(nom, "connexion_refusee")
            time.sleep(0.5)
            self._envoyer(401, json.dumps(
                {"erreur": "Identifiant ou mot de passe incorrect."}))
            return
        ECHECS.pop(nom, None)
        for cle in [k for k, v in SESSIONS.items() if v["exp"] < time.time()]:
            del SESSIONS[cle]
        jeton = secrets.token_urlsafe(32)
        SESSIONS[jeton] = {"user": nom, "role": u["role"],
                           "exp": time.time() + DUREE_SESSION}
        audit(nom, "connexion", role=u["role"])
        self._envoyer(200, json.dumps({"ok": True}), entetes={
            "Set-Cookie": f"sid={jeton}; HttpOnly; SameSite=Strict; Path=/; "
                          f"Max-Age={DUREE_SESSION}"})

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
                return err(502, aide_smtp(e))
            EN_ATTENTE[email] = {"fiche": fiche, "code": c, "exp": maintenant + 600,
                                 "essais": 0, "envoi": maintenant}
            audit(email, "inscription_code_envoye")
            return self._envoyer(200, json.dumps({"ok": True, "etape": "code"}))
        if not enregistrer(email, fiche):          # sans SMTP : création directe
            return err(409, "Un compte existe déjà avec cet email.")
        audit(email, "inscription", role="analyste", email_verifie=False)
        return self._ouvrir_session(email, "analyste", {"ok": True, "etape": "fini"})


print(f"Assistant prêt : ouvre http://localhost:{PORT} dans ton navigateur")
print("Pour arrêter : Ctrl+C dans cette fenêtre")
ThreadingHTTPServer((os.environ.get("CTI_HOTE", "127.0.0.1"), PORT), Handler).serve_forever()