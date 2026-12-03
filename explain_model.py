import joblib
import shap
import matplotlib.pyplot as plt
import pandas as pd

def main():
    print("=" * 80)
    print(" IA EXPLICABLE (XAI) - TRANSPARENCE DU MODELE PHISHGUARD ".center(80))
    print("=" * 80)

    # 1. Chargement du modèle et création du mini-dataset
    model_path = 'phishguard_model.pkl'
    try:
        pipeline = joblib.load(model_path)
        print(f"\n[+] Pipeline chargé avec succès depuis '{model_path}'")
    except Exception as e:
        print(f"\n[-] Erreur lors du chargement: {e}")
        return

    X_test = [
        # Liens Légitimes (0)
        "https://www.chu-marrakech.ma/",
        "https://www.sante.gov.ma/Pages/Accueil.aspx",
        "https://www.cnss.ma/fr",
        "https://www.hopital-ibnsina.ma/contact",
        "https://www.pasteur.ma/",
        # Liens Phishing (1)
        "http://secure-update-chu.marrakech.ma.update-account.com/login",
        "https://www.chu-marakech.ma/urgent-verify",
        "http://192.168.45.23/chu/portail-patient/authentification",
        "http://bit.ly/chu-resultats-analyses",
        "http://sante-gov-ma.service-client.net/connexion.php",
        "https://secure.verify.sante.gov.ma.hacker-domain.ru/"
    ]
    
    print("\n[+] Extraction des Features en cours (séparation de l'extracteur et du modèle)...")
    # 2. Astuce MLOps : Séparation extracteur / modèle
    extractor = pipeline.named_steps['extractor']
    model = pipeline.named_steps['classifier']
    
    X_transformed = extractor.transform(X_test)
    
    # 3. Initialisation de l'explorateur SHAP
    print("[+] Calcul des valeurs SHAP...")
    explainer = shap.TreeExplainer(model)
    
    # Pour récupérer un objet Explanation (requis pour waterfall_plot)
    shap_values = explainer(X_transformed)
    
    # On isole les explications pour la classe "Phishing" (classe 1)
    # Gère le cas où SHAP retourne 3 dimensions (n_samples, n_features, n_classes)
    if len(shap_values.shape) == 3:
        shap_values_phishing = shap_values[:, :, 1]
    else:
        shap_values_phishing = shap_values
        
    # 4. Génération Graphique 1 (Global)
    print("\n[+] Génération de l'importance globale (shap_global.png)...")
    plt.figure(figsize=(10, 6))
    shap.summary_plot(shap_values_phishing, X_transformed, plot_type="bar", show=False)
    plt.title("Importance globale des Features (PhishGuard)", fontsize=14, fontweight='bold', pad=20)
    plt.savefig('shap_global.png', bbox_inches='tight', dpi=300)
    plt.close()
    print("    -> Sauvegarde réussie : 'shap_global.png'")
    
    # 5. Génération Graphique 2 (Local)
    # L'URL avec l'IP brute est à l'index 7
    index_ip = 7
    target_url = X_test[index_ip]
    print(f"\n[+] Génération de l'explication locale pour l'URL suspecte :")
    print(f"    {target_url}")
    
    plt.figure(figsize=(10, 6))
    # Waterfall plot nécessite l'objet Explanation d'une seule instance
    shap.plots.waterfall(shap_values_phishing[index_ip], show=False)
    plt.title(f"Explication locale (Pourquoi ce lien est bloqué ?)\nURL : {target_url}", fontsize=12, pad=20)
    plt.savefig('shap_waterfall.png', bbox_inches='tight', dpi=300)
    plt.close()
    print("    -> Sauvegarde réussie : 'shap_waterfall.png'")
    
    print("\n" + "=" * 80)
    print(" OPERATION TERMINEE : Le modèle est désormais transparent et explicable. ".center(80))
    print("=" * 80)

if __name__ == "__main__":
    main()
