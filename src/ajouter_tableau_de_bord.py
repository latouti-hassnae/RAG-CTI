# Ajoute la page "Tableau de bord" à src\chat_app.py (sauvegarde automatique).
# Usage (depuis le dossier du projet) :  python ajouter_tableau_de_bord.py
import os
import shutil
import sys

CHEMIN = os.path.join("src", "chat_app.py")
SAUVEGARDE = os.path.join("src", "chat_app_avant_dashboard.py")

if not os.path.exists(CHEMIN):
    sys.exit("Introuvable : " + CHEMIN + " (lance ce script depuis le dossier du projet)")
with open(CHEMIN, encoding="utf-8") as f:
    code = f.read()
if "v-dash" in code:
    sys.exit("Le tableau de bord est déjà installé dans chat_app.py.")

PY_FONCTION = r'''def tableau_de_bord(sess):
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


class Handler(BaseHTTPRequestHandler):'''

PY_ROUTE = r'''        elif self.path == "/dashboard":
            if not sess:
                self._envoyer(401, json.dumps({"erreur": "Session expirée"}))
                return
            self._envoyer(200, json.dumps(tableau_de_bord(sess), ensure_ascii=False))
        elif self.path == "/results":'''

CSS = r'''.bar .bacc{background:var(--acc)}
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
</style></head><body>'''

JS = r'''const DASH_FIXE = {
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

function majNav(){'''

REMPLACEMENTS = [
    ("class Handler(BaseHTTPRequestHandler):", PY_FONCTION),
    ('        elif self.path == "/results":', PY_ROUTE),
    ("#toast.on{opacity:1}\n</style></head><body>", CSS),
    ('   <button data-v="guide">❓ Comment ça marche</button>',
     '   <button data-v="dash">📈 Tableau de bord</button>\n   <button data-v="guide">❓ Comment ça marche</button>'),
    ('  <section id="v-res" class="page" hidden></section>',
     '  <section id="v-res" class="page" hidden></section>\n  <section id="v-dash" class="page" hidden></section>'),
    ("  resTexte:null, resEnCours:false};", "  resTexte:null, resEnCours:false, dashData:null, dashEnCours:false};"),
    ("function majNav(){", JS),
    ('["chat", "guide", "scen", "res"].forEach(', '["chat", "guide", "scen", "res", "dash"].forEach('),
    ('{guide:"Comment ça marche", scen:"Scénarios de test", res:"Résultats"}[S.vue]',
     '{guide:"Comment ça marche", scen:"Scénarios de test", res:"Résultats", dash:"Tableau de bord"}[S.vue]'),
    ('  else if (S.vue === "res"){ afficherRes(); if (S.resTexte === null) chargerResultats(); }',
     '  else if (S.vue === "res"){ afficherRes(); if (S.resTexte === null) chargerResultats(); }\n'
     '  else if (S.vue === "dash"){ afficherDash(); if (S.dashData === null) chargerDash(); }'),
    ('if (S.vue === "res") S.resTexte = null; render(false);',
     'if (S.vue === "res") S.resTexte = null; if (S.vue === "dash") S.dashData = null; render(false);'),
]

nouveau = code
for ancien, remplace in REMPLACEMENTS:
    n = nouveau.count(ancien)
    if n != 1:
        sys.exit("Impossible d'appliquer la modification (texte trouvé %d fois) : %s\n"
                 "Ton fichier a peut-être changé. Rien n'a été modifié." % (n, ancien[:60]))
    nouveau = nouveau.replace(ancien, remplace)

shutil.copyfile(CHEMIN, SAUVEGARDE)
with open(CHEMIN, "w", encoding="utf-8") as f:
    f.write(nouveau)
print("Tableau de bord ajouté. Sauvegarde de l'ancien fichier :", SAUVEGARDE)
print("Relance le serveur : python src\\chat_app.py")