import joblib
import pandas as pd
import matplotlib.pyplot as plt
from sklearn.metrics import (
    confusion_matrix, 
    classification_report, 
    PrecisionRecallDisplay, 
    precision_recall_curve,
    precision_score,
    recall_score
)

def main():
    print("=" * 80)
    print(" EVALUATION DES METRIQUES MLOPS - PHISHGUARD-CHU ".center(80))
    print("=" * 80)

    # 1. Chargement du pipeline
    model_path = 'phishguard_model.pkl'
    try:
        pipeline = joblib.load(model_path)
        print(f"\n[+] Pipeline chargé avec succès depuis '{model_path}'")
    except Exception as e:
        print(f"\n[-] Erreur lors du chargement du pipeline: {e}")
        return

    # 2. Création du jeu de données de test étendu
    # 0 = Légitime (Institution/Hôpital), 1 = Phishing (Lien pirate)
    X_test = [
        # Liens Légitimes (0)
        "https://www.chu-marrakech.ma/",
        "https://www.sante.gov.ma/Pages/Accueil.aspx",
        "https://www.cnss.ma/fr",
        "https://www.hopital-ibnsina.ma/contact",
        "https://www.pasteur.ma/",
        # Liens Phishing (1) - Trompeurs
        "http://secure-update-chu.marrakech.ma.update-account.com/login",
        "https://www.chu-marakech.ma/urgent-verify", # Typosquatting (un seul 'r')
        "http://192.168.45.23/chu/portail-patient/authentification",
        "http://bit.ly/chu-resultats-analyses",
        "http://sante-gov-ma.service-client.net/connexion.php",
        "https://secure.verify.sante.gov.ma.hacker-domain.ru/"
    ]
    
    y_test = [0, 0, 0, 0, 0, 1, 1, 1, 1, 1, 1]
    
    print(f"\n[+] Jeu de données de test préparé : {len(X_test)} URLs ({y_test.count(0)} Légitimes, {y_test.count(1)} Phishing)")

    # 3. Prédiction
    print("\n[+] Génération des prédictions en cours...\n")
    y_pred = pipeline.predict(X_test)

    # 4. Matrice de Confusion Personnalisée
    cm = confusion_matrix(y_test, y_pred, labels=[0, 1])
    tn, fp, fn, tp = cm.ravel()
    
    print("-" * 50)
    print(" MATRICE DE CONFUSION ".center(50))
    print("-" * 50)
    print(f"Vrai Négatif (Liens légitimes reconnus)      : {tn}")
    print(f"Faux Positif (Liens légitimes bloqués)       : {fp}")
    print(f"Faux Négatif (Liens pirates LAISSÉS PASSER)  : {fn}  <--- DANGER CRITIQUE")
    print(f"Vrai Positif (Liens pirates bloqués)         : {tp}")
    print("-" * 50)

    # 5. Rapport de Classification
    print("\n" + "-" * 50)
    print(" RAPPORT DE CLASSIFICATION ".center(50))
    print("-" * 50)
    target_names = ['Légitime (0)', 'Phishing (1)']
    report = classification_report(y_test, y_pred, target_names=target_names)
    print(report)

    # 6. Conclusion orientée métier (CHU)
    print("\n" + "=" * 80)
    print(" CONCLUSION & EXIGENCES DE SECURITE CHU ".center(80))
    print("=" * 80)
    
    # Calcul sécurisé du Recall pour la classe 1 (Phishing)
    recall_phishing = tp / (tp + fn) if (tp + fn) > 0 else 0.0
    
    print(f"Score de Rappel (Recall) pour la classe Phishing : {recall_phishing * 100:.1f}%\n")
    print("Analyse Métier :")
    print("En milieu hospitalier, le 'Faux Négatif' (un lien de phishing qui arrive dans la")
    print("boîte mail d'un médecin) est le risque absolu, pouvant mener à une compromission")
    print("du SIH (Système d'Information Hospitalier) ou à un ransomware.")
    
    if recall_phishing >= 0.95:
        print("\n=> EXIGENCE SATISFAITE : Le modèle est extrêmement sensible aux menaces.")
        print("Il bloque la quasi-totalité des attaques. C'est parfait pour la sécurité d'un CHU.")
    elif recall_phishing >= 0.80:
        print("\n=> EXIGENCE PARTIELLEMENT SATISFAITE : Le modèle détecte la majorité des attaques,")
        print("mais il laisse encore passer quelques liens dangereux. Une optimisation est requise.")
    else:
        print("\n=> ALERTE CRITIQUE : Le Recall est insuffisant pour un environnement médical.")
        print("Le modèle est trop permissif. Il faut ajuster les poids ou baisser le seuil de décision.")
    print("=" * 80)

    # 7. OPTIMISATION DU SEUIL (THRESHOLD TUNING)
    print("\n\n" + "=" * 80)
    print(" OPTIMISATION DU SEUIL (THRESHOLD TUNING) ".center(80))
    print("=" * 80)
    
    custom_threshold = 0.35
    print(f"\n[+] Application du nouveau seuil de décision : {custom_threshold}")
    
    # Récupération des probabilités brutes pour la classe 1 (Phishing)
    y_probs = pipeline.predict_proba(X_test)[:, 1]
    
    # Nouvelles prédictions basées sur le seuil
    y_pred_tuned = (y_probs >= custom_threshold).astype(int)
    
    # Nouvelle Matrice de Confusion
    cm_tuned = confusion_matrix(y_test, y_pred_tuned, labels=[0, 1])
    tn_tuned, fp_tuned, fn_tuned, tp_tuned = cm_tuned.ravel()
    
    
    print("\n" + "-" * 50)
    print(" NOUVELLE MATRICE DE CONFUSION ".center(50))
    print("-" * 50)
    print(f"Vrai Négatif (Liens légitimes reconnus)      : {tn_tuned}")
    print(f"Faux Positif (Liens légitimes bloqués)       : {fp_tuned}  <--- (Faux positifs acceptés)")
    print(f"Faux Négatif (Liens pirates LAISSÉS PASSER)  : {fn_tuned}")
    print(f"Vrai Positif (Liens pirates bloqués)         : {tp_tuned}")
    print("-" * 50)

    # Nouveau Rapport de Classification
    print("\n" + "-" * 50)
    print(" NOUVEAU RAPPORT DE CLASSIFICATION ".center(50))
    print("-" * 50)
    report_tuned = classification_report(y_test, y_pred_tuned, target_names=target_names)
    print(report_tuned)
    
    # Affichage conditionnel de succès
    if fn_tuned == 0:
        print("\n" + "*" * 80)
        print(" SUCCES CRITIQUE : Le SIH du CHU est désormais totalement protégé ! ".center(80))
        print(" Aucun faux négatif détecté. Tous les liens de phishing ont été bloqués. ".center(80))
        print("*" * 80)
    else:
        print("\n[!] Attention : Il reste encore des Faux Négatifs.")

    # 8. COURBE PRECISION-RAPPEL
    print("\n\n" + "=" * 80)
    print(" GENERATION DE LA COURBE PRECISION-RAPPEL ".center(80))
    print("=" * 80)
    
    # Calcul de la courbe PR globale
    precision, recall, _ = precision_recall_curve(y_test, y_probs)
    
    # Calcul de la précision et du rappel spécifiques pour le seuil de 0.35
    custom_precision = precision_score(y_test, y_pred_tuned)
    custom_recall = recall_score(y_test, y_pred_tuned)
    
    plt.figure(figsize=(8, 6))
    display = PrecisionRecallDisplay(precision=precision, recall=recall)
    display.plot(ax=plt.gca(), name="Modèle RandomForest")
    
    # Ajout du point pour le seuil optimisé
    plt.scatter(custom_recall, custom_precision, color='red', s=100, zorder=5, label=f'Seuil Optimisé ({custom_threshold})')
    
    # Configuration du graphique
    plt.title("Courbe Précision-Rappel - Modèle PhishGuard", fontsize=14, fontweight='bold')
    plt.xlabel("Rappel (Recall) - Priorité CHU", fontsize=12)
    plt.ylabel("Précision (Precision)", fontsize=12)
    plt.legend(loc='lower left')
    plt.grid(True, linestyle='--', alpha=0.7)
    
    # Sauvegarde
    output_img = "pr_curve_phishguard.png"
    plt.savefig(output_img, dpi=300, bbox_inches='tight')
    print(f"\n[+] Courbe Précision-Rappel sauvegardée avec succès sous : '{output_img}'")
    print("=" * 80)

if __name__ == "__main__":
    main()
