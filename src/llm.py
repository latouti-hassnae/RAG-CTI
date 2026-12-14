import os
import sys
import time

from google import genai
from google.genai import types

# Modèle par défaut : Flash-Lite. On peut en changer sans toucher au code
# avec la variable LLM_MODELE.
MODELE = os.environ.get("LLM_MODELE", "gemini-3.5-flash-lite")
# Nombre d'erreurs 503 (service surchargé) avant d'abandonner.
# 6 pour les évaluations ; l'application de chat le règle à 3.
MAX_503 = int(os.environ.get("LLM_MAX_503", "6"))
_client = None

SIGNES_HORS_LIGNE = ("getaddrinfo", "connecterror", "name or service not known",
                     "temporary failure in name resolution",
                     "network is unreachable", "no route to host",
                     "nodename nor servname", "winerror 10051")


class QuotaJournalier(Exception):
    """Quota gratuit du jour épuisé : inutile de réessayer avant demain."""


class PasDeConnexion(Exception):
    """Aucune connexion internet : l'API du modèle ne peut pas être jointe."""


class ModeleIndisponible(Exception):
    """Le service du modèle est surchargé (erreur 503)."""


def appeler_llm(prompt, systeme=None, tentatives=6):
    global _client
    if _client is None:
        _client = genai.Client()   # lit la variable GEMINI_API_KEY
    config = types.GenerateContentConfig(system_instruction=systeme,
                                         temperature=0)
    erreurs_503 = 0
    for essai in range(1, tentatives + 1):
        try:
            reponse = _client.models.generate_content(
                model=MODELE, contents=prompt, config=config)
            return reponse.text or ""
        except Exception as erreur:
            texte = str(erreur).lower()
            if "PerDay" in str(erreur):
                raise QuotaJournalier("Quota gratuit du jour épuisé") from erreur
            if any(s in texte for s in SIGNES_HORS_LIGNE):
                if essai < 2:
                    time.sleep(3)      # un seul nouvel essai, puis on abandonne
                    continue
                raise PasDeConnexion("Pas de connexion internet") from erreur
            if "503" in texte and "unavailable" in texte:
                erreurs_503 += 1
                if erreurs_503 >= MAX_503:
                    raise ModeleIndisponible(
                        "Service du modèle surchargé") from erreur
                print(f"  Service surchargé (503), essai {erreurs_503}/{MAX_503}")
                time.sleep(4 * erreurs_503 if MAX_503 <= 3
                           else min(15 * erreurs_503, 60))
                continue
            print(f"  Erreur LLM (essai {essai}/{tentatives}) : {erreur}")
            if essai == tentatives:
                raise
            time.sleep(min(15 * essai, 60))


if __name__ == "__main__":
    question = " ".join(sys.argv[1:]) or "Say hello in one short sentence."
    print("Modèle utilisé :", MODELE)
    print(appeler_llm(question))