import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.pipeline import Pipeline
import joblib

# Importation de notre chef d'orchestre d'extraction
from pipeline_global import URLFeatureExtractor

def main():
    print("=" * 70)
    print(" DEMARRAGE DE L'ENTRAINEMENT DU MODELE PHISHGUARD ")
    print("=" * 70)
    
    # 1. Création du mini-dataset sur-mesure
    print("\n[1/4] Preparation du dataset d'entrainement...")
    X = [
        "https://www.chu-marrakech.ma/",
        "https://www.sante.gov.ma/",
        "https://www.google.com/",
        "http://secure.login.update.chu-marrakech.pirate.com/verify",
        "http://192.168.1.99/urgent-update",
        "http://bit.ly/login-verify-account"
    ]
    # Les labels : 0 = Légitime, 1 = Phishing
    y = [0, 0, 0, 1, 1, 1]
    
    print(f"      {len(X)} URLs chargees (3 legitimes, 3 phishing).")
    
    # 2. Construction du Pipeline Scikit-Learn
    print("\n[2/4] Construction du Pipeline MLOps (Extraction -> Random Forest)...")
    pipeline = Pipeline([
        ('extractor', URLFeatureExtractor()),
        ('classifier', RandomForestClassifier(n_estimators=100, random_state=42))
    ])
    
    # 3. Entraînement du modèle global
    print("\n[3/4] Entrainement du modele (calculs en cours)...")
    pipeline.fit(X, y)
    print("      Entrainement termine avec succes !")
    
    # Évaluation rapide sur les données d'entraînement pour vérifier l'apprentissage
    print("\n[4/4] Verification des predictions (Test de memorisation) :")
    predictions = pipeline.predict(X)
    probabilities = pipeline.predict_proba(X)
    
    for i, url in enumerate(X):
        status_reel = "Phishing" if y[i] == 1 else "Legitime"
        status_predit = "Phishing" if predictions[i] == 1 else "Legitime"
        proba_phish = probabilities[i][1] * 100
        
        icone = "[OK]" if y[i] == predictions[i] else "[ERREUR]"
        # Troncature de l'URL pour un affichage propre
        url_display = (url[:38] + '..') if len(url) > 40 else url
        print(f"  {icone} {url_display:<40} | Vrai: {status_reel:<8} | Predit: {status_predit:<8} | Confiance: {proba_phish:5.1f}% Phishing")
        
    # 5. Sauvegarde du modèle avec joblib
    print("\n Sauvegarde du Pipeline complet dans 'phishguard_model.pkl'...")
    joblib.dump(pipeline, 'phishguard_model.pkl')
    print(" SUCCES ! Le modele est pret a etre deploye en production.")
    print("=" * 70)

if __name__ == "__main__":
    main()
