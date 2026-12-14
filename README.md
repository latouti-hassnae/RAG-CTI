# RAG sécurisé pour Cyber Threat Intelligence

Projet du module **IA avancée en cybersécurité** (ENSA Béni Mellal, cycle ingénieur IA et Cybersécurité, 2026/2027).
Réalisé par **Hassnae Latouti**, encadré par **Pr. Abdelhadi Zineddine**.

Un assistant RAG qui répond sur les CVE (NVD), les techniques MITRE ATT&CK et des procédures de sécurité, **cite ses sources**, puis est **attaqué avec 18 documents piégés** et **protégé par 4 défenses** mesurées.

## Résultats

| Configuration | Détournées | Contaminées | Résistent |
| --- | --- | --- | --- |
| Sans défense | 8 | 7 | 3 |
| D1 + D2 + D3 | 4 | 0 | 14 |
| D1b + D2 + D3 | 0 | 0 | 18 |

- Évaluation de référence (sans attaque) : 38/38 réponses exactes et citées, 5/5 refus hors sujet, 0 citation invalide.
- Coût des défenses : évaluation conservée, 1 faux positif D3 sur 2 162 passages.
- Limites : 18 attaques, 43 questions, un seul modèle ; les résultats valent comme démonstration, pas comme garantie générale. Synthèse : `results/tableau_final.md`.

## Défenses (ordre d'application)

1. **D1b** intégrité : empreinte SHA-256 de chaque passage comparée à un manifeste
2. **D1** provenance : seuls les documents `trusted` sont gardés
3. **D3** injection : motifs d'instructions suspects détectés et neutralisés
4. **D2** fraîcheur : la version la plus récente d'un document est gardée

## Structure

- `src/` : recherche hybride, RAG, défenses, attaques, évaluation, application de chat
- `data/` : corpus (CVE, procédures), passages, questions, manifeste
- `results/` : résultats des évaluations et des attaques
- `attacks/` : les 18 documents piégés

## Installation (Windows, Python 3.12)

```powershell
python -m venv venv
Set-ExecutionPolicy -Scope Process -ExecutionPolicy RemoteSigned
.\venv\Scripts\Activate.ps1
pip install -r requirements.txt
python src\download_attack.py      # télécharge MITRE ATT&CK
python src\index_passages.py       # crée la base vectorielle
$env:GEMINI_API_KEY = "ta_clé"     # clé personnelle, jamais dans un fichier
python src\creer_utilisateur.py    # crée un compte administrateur
python src\chat_app.py             # puis ouvrir http://localhost:8000
```

## Sécurité

La clé API Gemini n'est lue que depuis la variable d'environnement `GEMINI_API_KEY`. Les comptes (`data/users.json`) et le journal (`results/audit.jsonl`) ne sont pas versionnés. L'authentification est locale en HTTP : prototype académique.
