import os
import sys
from dotenv import load_dotenv
from groq import Groq

load_dotenv()
api_key = os.getenv("GROQ_API_KEY", "").strip()
if not api_key:
    print("[-] Configuration error: set GROQ_API_KEY in .env before running test_llm.py.")
    sys.exit(1)

# Initialisation du client via variable d'environnement
client = Groq(api_key=api_key)

# URL suspecte (simulée comme détectée par notre Random Forest)
url_suspecte = "http://chu-marrakech.mise-a-jour-urgente.com/login"

print(f"Analyse de l'URL : {url_suspecte}\n")
print("Génération de l'explication en cours (via Groq Cloud)...\n")

# Appel au modèle Llama 3
chat_completion = client.chat.completions.create(
    messages=[
        {
            "role": "system",
            "content": "Tu es un expert en cybersécurité au CHU Mohammed VI. Ton rôle est d'expliquer de manière très simple et bienveillante au personnel médical (médecins, infirmiers) pourquoi un lien est dangereux. Sois concis, utilise des mots simples, et propose une recommandation claire. Pas de jargon technique complexe."
        },
        {
            "role": "user",
            "content": f"Le système de détection a bloqué ce lien : {url_suspecte}. Explique-moi pourquoi je ne dois pas cliquer dessus."
        }
    ],
    model="llama-3.1-8b-instant", 
    temperature=0.3, 
)

print("--- EXPLICATION GÉNÉRÉE PAR L'IA ---")
print(chat_completion.choices[0].message.content)
