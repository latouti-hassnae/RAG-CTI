# Remplace la page de connexion par un design plus soigné (mêmes couleurs violettes).
# La logique de connexion (POST /login, comptes, rôles) ne change pas.
# Usage (depuis le dossier du projet, venv activé) :  python src\nouvelle_connexion.py
import os
import shutil
import sys

CHEMIN = os.path.join("src", "chat_app.py")
SAUVEGARDE = os.path.join("src", "chat_app_avant_connexion.py")
if not os.path.exists(CHEMIN):
    sys.exit("Introuvable : " + CHEMIN + " (lance ce script depuis le dossier du projet)")
with open(CHEMIN, encoding="utf-8") as f:
    code = f.read()
if "<!-- login v2 -->" in code:
    sys.exit("La nouvelle page de connexion est déjà installée.")

NOUVEAU = r'''LOGIN_TPL = r"""<!doctype html><html lang="fr"><head><meta charset="utf-8">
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
<div class="droite"><form class="carte" onsubmit="connexion(event)">
 <div class="cle">🔐</div>
 <h2>Connexion</h2><div class="mut">Accède à l'assistant avec ton compte.</div>
 <label for="u">Identifiant</label>
 <div class="champ"><input id="u" autocomplete="username" autofocus></div>
 <label for="p">Mot de passe</label>
 <div class="champ"><input id="p" type="password" autocomplete="current-password" style="padding-right:74px">
  <button type="button" class="oeil" id="oeil" onclick="montrer()">Afficher</button></div>
 <button type="submit" class="go" id="go">Se connecter</button><div id="err"></div>
 <div class="pied"><span>🔒</span><span>Accès réservé. Mots de passe hachés (PBKDF2), toutes les actions sont journalisées.</span></div>
</form></div>
<script>
function montrer(){
 const p = document.getElementById("p"), b = document.getElementById("oeil");
 const vu = p.type === "text"; p.type = vu ? "password" : "text"; b.textContent = vu ? "Afficher" : "Masquer";
}
async function connexion(e){
 e.preventDefault();
 const go = document.getElementById("go"), err = document.getElementById("err");
 go.disabled = true; go.textContent = "Connexion…"; err.textContent = "";
 try{
  const r = await fetch("/login",{method:"POST",headers:{"Content-Type":"application/json"},
   body:JSON.stringify({user:document.getElementById("u").value,
    password:document.getElementById("p").value})});
  const d = await r.json();
  if (d.ok){ location.reload(); return; }
  err.textContent = d.erreur || "Erreur";
 }catch(x){ err.textContent = "Impossible de joindre le serveur local."; }
 go.disabled = false; go.textContent = "Se connecter";
}
</script></body></html>"""

'''
a = code.find('LOGIN_TPL = r"""')
b = code.find('PAGE_TPL = r"""')
if a < 0 or b < 0 or b < a or code.count('LOGIN_TPL = r"""') != 1 or code.count('PAGE_TPL = r"""') != 1:
    sys.exit("Impossible de repérer la page de connexion. Rien n'a été modifié.")
nouveau = code[:a] + NOUVEAU + code[b:]
shutil.copyfile(CHEMIN, SAUVEGARDE)
with open(CHEMIN, "w", encoding="utf-8") as f:
    f.write(nouveau)
print("Nouvelle page de connexion installée. Sauvegarde :", SAUVEGARDE)
print("Relance le serveur : python src\\chat_app.py  puis Ctrl+F5 dans le navigateur.")