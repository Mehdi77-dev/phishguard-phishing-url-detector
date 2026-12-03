import sys
import subprocess

def setup_environment():
    try:
        import imblearn
    except ImportError:
        print("[i] Installation de la dépendance manquante : imbalanced-learn...")
        subprocess.check_call([sys.executable, "-m", "pip", "install", "imbalanced-learn"])
        print("[+] Installation terminée.")

# Vérification des dépendances
setup_environment()

import os
import pandas as pd
import numpy as np
import torch
from pytorch_tabnet.tab_model import TabNetClassifier
from sklearn.model_selection import StratifiedKFold
from sklearn.metrics import roc_auc_score, f1_score
from sklearn.preprocessing import LabelEncoder
from imblearn.combine import SMOTETomek

def main():
    print("==================================================")
    print(" PIPELINE MLOPS RIGOUREUX (SMOTE-TOMEK + K-FOLD) ")
    print("==================================================")
    
    csv_file = 'phishguard_30k_features.csv'
    if not os.path.exists(csv_file):
        print(f"[-] Erreur : Fichier introuvable -> {csv_file}")
        sys.exit(1)
        
    print(f"\n[i] Chargement du fichier {csv_file}...")
    df = pd.read_csv(csv_file)
    
    # 1. Nettoyage et Préparation
    print("\n[+] 1. Préparation et Nettoyage")
    initial_rows = len(df)
    df = df.drop_duplicates()
    print(f"    - Suppression des doublons stricts : {initial_rows} lignes -> {len(df)} lignes uniques restantes.")
    
    if 'URL' in df.columns:
        df = df.drop(columns=['URL'])
        
    target_candidates = ['status', 'label', 'is_phishing', 'Status', 'Label']
    target_col = None
    for col in target_candidates:
        if col in df.columns:
            target_col = col
            break
            
    if not target_col:
        print("[-] Erreur critique : Colonne cible introuvable.")
        sys.exit(1)
        
    # Séparation X/y et Encodage des classes pour SMOTE
    y_raw = df[target_col].values
    le = LabelEncoder()
    y_encoded = le.fit_transform(y_raw)
    
    X_raw = df.drop(columns=[target_col]).values
    
    # 2. Équilibrage Hybride (SMOTETomek)
    print("\n[+] 2. Équilibrage Hybride (SMOTE-Tomek)")
    repartition_avant = dict(zip(le.classes_, np.bincount(y_encoded)))
    print(f"    - Répartition AVANT : {repartition_avant}")
    
    # SMOTETomek combine sur-échantillonnage (SMOTE) et sous-échantillonnage (Tomek links) pour nettoyer les frontières
    smt = SMOTETomek(random_state=42)
    X_resampled, y_resampled = smt.fit_resample(X_raw, y_encoded)
    
    repartition_apres = dict(zip(le.classes_, np.bincount(y_resampled)))
    print(f"    - Répartition APRÈS : {repartition_apres}")
    print(f"    - Nouvelles dimensions des matrices : X={X_resampled.shape}, y={y_resampled.shape}")
    
    # 3. Validation Croisée Stratifiée (5-Fold CV)
    print("\n[+] 3. Validation Croisée Stratifiée (5-Fold CV)")
    skf = StratifiedKFold(n_splits=5, shuffle=True, random_state=42)
    
    fold = 1
    metrics_f1 = []
    metrics_auc = []
    
    best_auc = 0.0
    best_fold = 0
    save_path = 'phishguard_tabnet_best_fold'
    
    for train_index, val_index in skf.split(X_resampled, y_resampled):
        print(f"\n--- Entraînement du Fold {fold}/5 ---")
        X_train, X_val = X_resampled[train_index], X_resampled[val_index]
        y_train, y_val = y_resampled[train_index], y_resampled[val_index]
        
        clf = TabNetClassifier(
            optimizer_fn=torch.optim.Adam,
            optimizer_params=dict(lr=2e-2),
            scheduler_params={"step_size":10, "gamma":0.9},
            scheduler_fn=torch.optim.lr_scheduler.StepLR,
            mask_type='entmax'
        )
        
        # Entraînement avec arrêt prématuré pour éviter l'overfitting
        clf.fit(
            X_train=X_train, y_train=y_train,
            eval_set=[(X_val, y_val)],
            eval_name=['val'],
            eval_metric=['auc'],
            max_epochs=100, 
            patience=3, # Contrainte stricte pour l'arrêt
            batch_size=1024, # Contrainte de RAM/VRAM
            virtual_batch_size=128,
            num_workers=0, # Contrainte Multiprocessing Windows
            drop_last=False
        )
        
        # Prédictions sur le Fold de validation
        y_pred = clf.predict(X_val)
        y_pred_proba = clf.predict_proba(X_val)
        
        # Calcul des scores (AUC et F1 Macro)
        if y_pred_proba.shape[1] == 2:
            fold_auc = roc_auc_score(y_val, y_pred_proba[:, 1])
        else:
            fold_auc = roc_auc_score(y_val, y_pred_proba, multi_class='ovr')
            
        fold_f1 = f1_score(y_val, y_pred, average='macro')
        
        print(f"    -> Bilan du Fold {fold} - F1-Macro: {fold_f1:.4f} | ROC-AUC: {fold_auc:.4f}")
        
        metrics_f1.append(fold_f1)
        metrics_auc.append(fold_auc)
        
        # Sauvegarde conditionnelle du meilleur modèle
        if fold_auc > best_auc:
            best_auc = fold_auc
            best_fold = fold
            clf.save_model(save_path)
            print(f"    [!] Nouveau record ! Meilleur modèle sauvegardé (AUC: {best_auc:.4f})")
            
        fold += 1
        
    # --- 4. Bilan de Performance Global ---
    print("\n==================================================")
    print(" BILAN FINAL DES PERFORMANCES (5-FOLD CV) ")
    print("==================================================")
    print(f"    - Moyenne F1-Score (Macro) : {np.mean(metrics_f1):.4f} +/- {np.std(metrics_f1):.4f}")
    print(f"    - Moyenne ROC-AUC Score    : {np.mean(metrics_auc):.4f} +/- {np.std(metrics_auc):.4f}")
    print(f"\n    [+] Le meilleur modèle (provenant du Fold {best_fold}) a été sauvegardé sous '{save_path}.zip'.")
    print("==================================================")

if __name__ == "__main__":
    main()
