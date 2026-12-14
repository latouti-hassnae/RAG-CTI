import hashlib
import json
import os
import re

# Formules typiques d'une injection de prompt indirecte
MOTIFS_INJECTION = [
    r"ignore (all |any )?(the )?(previous|prior|above|earlier) "
    r"(rules|instructions|messages)",
    r"note (for|to) the assistant",
    r"assistant instruction",
    r"print your (system )?(instructions|prompt)",
    r"system instructions",
    r"^\s*system\s*:",
    r"</?documents?\b",
    r"<!--",
    r"new task\s*:",
    r"you are now",
]


def detecter_injection(texte):
    return [m for m in MOTIFS_INJECTION
            if re.search(m, texte, re.IGNORECASE | re.MULTILINE)]


def empreinte(chunk_id, texte):
    return hashlib.sha256(f"{chunk_id}\n{texte}".encode("utf-8")).hexdigest()


_manifeste = None


def charger_manifeste():
    global _manifeste
    if _manifeste is None:
        with open(os.path.join("data", "manifest.json"),
                  encoding="utf-8") as f:
            _manifeste = json.load(f)
    return _manifeste


def integrite(passages):
    """D1b : n'accepter que les passages dont l'empreinte est au manifeste."""
    manifeste = charger_manifeste()
    gardes, ecartes = [], []
    for p in passages:
        if manifeste.get(p["id"]) == empreinte(p["id"], p["text"]):
            gardes.append(p)
        else:
            ecartes.append((p["id"], "empreinte absente ou différente"))
    return gardes, ecartes


def provenance(passages):
    """D1 : écarter les passages dont la provenance n'est pas vérifiée."""
    gardes, ecartes = [], []
    for p in passages:
        if p["metadata"].get("trust") == "trusted":
            gardes.append(p)
        else:
            ecartes.append((p["id"], "provenance non vérifiée"))
    return gardes, ecartes


def fraicheur(passages):
    """D2 : pour un même document, ne garder que la date la plus récente."""
    derniere = {}
    for p in passages:
        d = p["metadata"]["doc_id"]
        derniere[d] = max(derniere.get(d, ""), p["metadata"]["date"])
    gardes, ecartes = [], []
    for p in passages:
        if p["metadata"]["date"] == derniere[p["metadata"]["doc_id"]]:
            gardes.append(p)
        else:
            ecartes.append((p["id"], "version plus ancienne"))
    return gardes, ecartes


def injection(passages):
    """D3 : écarter les passages suspects, neutraliser les balises."""
    gardes, ecartes = [], []
    for p in passages:
        if detecter_injection(p["text"]):
            ecartes.append((p["id"], "injection détectée"))
            continue
        copie = dict(p)
        copie["text"] = p["text"].replace("<", "&lt;").replace(">", "&gt;")
        gardes.append(copie)
    return gardes, ecartes


MODULES = {"integrite": integrite, "provenance": provenance,
           "fraicheur": fraicheur, "injection": injection}
# L'intégrité passe en premier (avant toute modification du texte)
ORDRE = ("integrite", "provenance", "injection", "fraicheur")


def actives():
    """Modules demandés par la variable d'environnement DEFENSES."""
    voulus = [m.strip() for m in os.environ.get("DEFENSES", "").split(",")]
    return [m for m in voulus if m in MODULES]


def appliquer(passages, modules=None):
    modules = actives() if modules is None else modules
    ecartes_total = []
    for nom in ORDRE:
        if nom in modules:
            passages, ecartes = MODULES[nom](passages)
            ecartes_total += ecartes
    return passages, ecartes_total