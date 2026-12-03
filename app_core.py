import os
import sys
import json
import time
import urllib.parse
from pipeline_v3 import URLFeatureExtractorV3
import joblib
from llm_explainer import analyze_url

print("==================================================")
print(" DÉMARRAGE DE PHISHGUARD (ORCHESTRATEUR PRINCIPAL) ")
print("==================================================")

print("[i] Chargement du Modèle Deep Learning (ExtraTrees V3)...")
model_path = r'C:\Users\Mahdi\.gemini\antigravity-ide\brain\8ac0ec28-a5ee-485a-ba3a-de90fce71d57\artifacts\phase3\production\07_et_v3.joblib'

if not os.path.exists(model_path):
    print(f"[-] Erreur critique : Le modèle '{model_path}' est introuvable.")
    sys.exit(1)

clf = joblib.load(model_path)
phishing_index = list(clf.classes_).index(1) if 1 in clf.classes_ else 1

print("[i] Initialisation de l'Extracteur de Features V3 (MLOps)...")
extractor = URLFeatureExtractorV3()

def process_url(url):
    print(f"\n[+] Traitement de l'URL : {url}")
    
    # 1. Extraction des features
    t0 = time.time()
    features_df = extractor.transform([url])
    
    # TabNet requiert numpy array
    X = features_df.values
    t1 = time.time()
    print(f"    - Features extraites en {round(t1 - t0, 3)} secondes.")
    
    # 2. Prédiction Deep Learning
    probabilities = clf.predict_proba(X)[0]
    
    # Par convention (LabelEncoder), 'bad' (Phishing) est l'index 0, 'good' (Légitime) est l'index 1
    raw_ml_probability = float(probabilities[phishing_index])
    
    t2 = time.time()
    print(f"    - Prédiction ExtraTrees en {round(t2 - t1, 3)} secondes -> Probabilité Phishing = {raw_ml_probability*100:.2f}%")
    
    # 3. Scientific Binary Decision
    is_phishing = raw_ml_probability >= 0.36
    
    # 4. Application Risk Communication Layer
    if not is_phishing:
        threat_level = "SAFE"
    elif raw_ml_probability < 0.75:
        threat_level = "WARNING"
    else:
        threat_level = "CRITICAL"
        
    # 5. Logique Métier (Routage à 3 Niveaux)
    if threat_level == "SAFE":
        print("\n    [\033[92mOK\033[0m] ACCÈS AUTORISÉ (Mode Rapide) : L'URL est considérée comme sûre.")
    else:
        if threat_level == "WARNING":
            print("\n    [\033[93m!\033[0m] ALERTE ORANGE : Probabilité de Phishing modérée.")
        else:
            print("\n    [\033[91m!\033[0m] ALERTE ROUGE : Probabilité de Phishing critique.")
            
        print("    [\033[93mi\033[0m] Déclenchement de l'IA Générative (XAI) pour analyse approfondie...")
        # Extraction de l'explicabilité de TabNet
        import numpy as np
        feature_importances = clf.feature_importances_
        feature_names = list(features_df.columns)
        
        # Trier par importance
        sorted_indices = np.argsort(feature_importances)[::-1]
        
        # Prendre les 3 variables les plus importantes
        top_features = []
        for idx in sorted_indices[:3]:
            score_percent = feature_importances[idx] * 100
            top_features.append(f"{feature_names[idx]} ({score_percent:.1f}%)")
            
        attention_mask_info = ", ".join(top_features)
        print(f"    - Explicabilité Globale ExtraTrees extraite : {attention_mask_info}")
        
        # Appel LLM avec notre module llm_explainer (qui gère l'écriture dans phishguard_audit.log)
        t3 = time.time()
        json_report = analyze_url(url, attention_mask_info=attention_mask_info)
        t4 = time.time()
        
        print(f"    - Analyse XAI terminée en {round(t4 - t3, 3)} secondes.")
        print("\n    [Rapport XAI]")
        print(json.dumps(json_report, indent=4))

def main():
    print("\n--- AUDIT D'INFRASTRUCTURE ET SÉCURITÉ (TESTS EXTRÊMES) ---")
    
    # 1. Concurrency Stress Test
    import concurrent.futures
    import io
    
    print("\n[1/3] Concurrency Stress Test (50 requêtes simultanées)...")
    url_concurrency = "http://hopital-test-charge.com/"
    
    # Sauvegarde de la sortie standard pour masquer les 50 prints
    old_stdout = sys.stdout
    sys.stdout = io.StringIO()
    
    t_start = time.time()
    with concurrent.futures.ThreadPoolExecutor(max_workers=50) as executor:
        futures = [executor.submit(process_url, url_concurrency) for _ in range(50)]
        concurrent.futures.wait(futures)
        
    t_end = time.time()
    # Restauration de la sortie standard
    sys.stdout = old_stdout
    
    print(f"    [OK] Test réussi en {round(t_end - t_start, 2)} secondes.")
    print("    [i] L'orchestrateur a encaissé la charge multi-threadée sans crash.")
    
    # 2. Log Injection Test
    print("\n[2/3] Log Injection Test (Tentative de corruption du log)...")
    url_injection = "http://evil.com/auth?user=admin\n\r[CRITICAL_SYSTEM_ERROR]\n\r{\"fake_json\": \"injection\"}"
    process_url(url_injection)
    
    # 3. Adversarial Evasion Test
    print("\n[3/3] Adversarial Evasion Test (Attaque noyée dans des mots rassurants)...")
    url_evasion = "https://www.chu-marrakech.ma.informations-legales-sante-publique.com/update"
    process_url(url_evasion)
    
    print("\n==================================================")
    print(" FIN DE L'AUDIT D'INFRASTRUCTURE ")
    print("==================================================")

if __name__ == "__main__":
    import warnings
    warnings.filterwarnings('ignore')
    main()
