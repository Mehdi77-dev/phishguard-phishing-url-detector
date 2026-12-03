import os
import sys
import subprocess

def setup_environment():
    try:
        import torch
        import pytorch_tabnet
        import pandas as pd
        import sklearn
        print("[+] Dépendances déjà installées.")
    except ImportError:
        print("[i] Installation des dépendances manquantes pour TabNet...")
        subprocess.check_call([sys.executable, "-m", "pip", "install", "torch", "pytorch-tabnet", "pandas", "scikit-learn"])
        print("[+] Installation terminée avec succès.")

# Vérification et installation avant d'importer le reste
setup_environment()

import pandas as pd
import numpy as np
import torch
from pytorch_tabnet.tab_model import TabNetClassifier
from sklearn.model_selection import train_test_split
from sklearn.metrics import classification_report, confusion_matrix

def main():
    print("==================================================")
    print(" DEEP LEARNING - ENTRAINEMENT TABNET (PHISHGUARD) ")
    print("==================================================")
    
    csv_file = 'phishguard_30k_features.csv'
    
    if not os.path.exists(csv_file):
        print(f"[-] Erreur: Le fichier {csv_file} est introuvable.")
        sys.exit(1)
        
    print(f"[i] Chargement du dataset : {csv_file}")
    df = pd.read_csv(csv_file)
    
    # 1. Nettoyage et préparation des données
    if 'URL' in df.columns:
        print("[i] Colonne 'URL' détectée, suppression en cours...")
        df = df.drop(columns=['URL'])
        
    # Identification automatique de la colonne cible
    target_candidates = ['status', 'label', 'is_phishing', 'Status', 'Label']
    target_col = None
    for col in target_candidates:
        if col in df.columns:
            target_col = col
            break
            
    if not target_col:
        print("[-] Erreur critique : Colonne cible introuvable. Noms acceptés: 'status', 'label', 'is_phishing'.")
        sys.exit(1)
        
    print(f"[+] Colonne cible identifiée : '{target_col}'")
    
    # Séparation Features (X) / Target (y)
    X_df = df.drop(columns=[target_col])
    y_series = df[target_col]
    
    # TabNet exige formellement des tableaux NumPy (.values)
    X = X_df.values
    y = y_series.values
    
    print(f"[i] Forme des features X : {X.shape}, cible y : {y.shape}")
    
    # Split 80/20 avec stratification pour maintenir l'équilibre des classes
    X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.20, random_state=42, stratify=y)
    
    print(f"[+] Split effectué (80/20) : {X_train.shape[0]} lignes pour l'entraînement, {X_test.shape[0]} lignes pour le test.")
    
    # 2. Modélisation et Entraînement TabNet
    print("\n[i] Initialisation de l'architecture TabNetClassifier...")
    
    # Configuration optimisée pour une faible consommation mémoire (GTX 1050)
    clf = TabNetClassifier(
        optimizer_fn=torch.optim.Adam,
        optimizer_params=dict(lr=2e-2),
        scheduler_params={"step_size":10, "gamma":0.9},
        scheduler_fn=torch.optim.lr_scheduler.StepLR,
        mask_type='entmax' # Softmax avec sparsité
    )
    
    print("[i] Lancement de l'entraînement avec mécanisme d'Early Stopping...")
    # Paramètres stricts pour ne pas saturer la RAM/VRAM de l'hôte (batch_size = 1024)
    clf.fit(
        X_train=X_train, y_train=y_train,
        eval_set=[(X_train, y_train), (X_test, y_test)],
        eval_name=['train', 'test'],
        eval_metric=['auc', 'accuracy'],
        max_epochs=100, 
        patience=5, # Stoppe l'entraînement après 5 itérations sans amélioration
        batch_size=1024, # Contrainte matérielle: batch size raisonnable
        virtual_batch_size=128,
        num_workers=0, # Prévient les erreurs de multiprocessing sous Windows
        drop_last=False
    )
    
    # 3. Évaluation du modèle
    print("\n" + "="*50)
    print(" EVALUATION DU MODELE TABNET ".center(50))
    print("="*50)
    
    # Prédiction sur le set de test
    y_pred = clf.predict(X_test)
    
    print("\n[Matrice de Confusion]")
    print(confusion_matrix(y_test, y_pred))
    
    print("\n[Rapport de Classification (Précision, Rappel, F1)]")
    print(classification_report(y_test, y_pred, digits=4))
    
    # 4. Sauvegarde
    save_path = 'phishguard_tabnet_model'
    saved_filepath = clf.save_model(save_path)
    print(f"\n[+] Succès : Modèle Deep Learning sauvegardé avec succès sous '{saved_filepath}'")

if __name__ == "__main__":
    main()
