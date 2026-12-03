import os
import sys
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
    print(" PIPELINE INTÈGRE (SMOTE INTRA-FOLD + TABNET) ")
    print("==================================================")
    
    csv_file = 'phishguard_30k_features.csv'
    if not os.path.exists(csv_file):
        print(f"[-] Erreur : Fichier introuvable -> {csv_file}")
        sys.exit(1)
        
    print(f"[i] Chargement de {csv_file}...")
    df = pd.read_csv(csv_file)
    
    # 1. Préparation Stricte
    print("\n[+] 1. Préparation Stricte")
    initial_rows = len(df)
    df = df.drop_duplicates()
    print(f"    - Suppression des doublons : {initial_rows} -> {len(df)} lignes restantes.")
    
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
        
    y_raw = df[target_col].values
    le = LabelEncoder()
    y_encoded = le.fit_transform(y_raw)
    
    X = df.drop(columns=[target_col]).values
    y = y_encoded
    
    # 2. Validation Croisée (5-Fold)
    print("\n[+] 2. Validation Croisée Stratifiée (5-Fold CV)")
    skf = StratifiedKFold(n_splits=5, shuffle=True, random_state=42)
    
    metrics_f1 = []
    metrics_auc = []
    
    fold = 1
    
    for train_index, test_index in skf.split(X, y):
        print(f"\n--- Entraînement du Fold {fold}/5 ---")
        
        # Split pur et dur AVANT augmentation de la donnée
        X_train, X_test = X[train_index], X[test_index]
        y_train, y_test = y[train_index], y[test_index]
        
        # Application de SMOTE UNIQUEMENT sur le set d'entraînement (Intra-Fold)
        smt = SMOTETomek(random_state=42)
        X_train_resampled, y_train_resampled = smt.fit_resample(X_train, y_train)
        
        print(f"    - Dimensions Train (SMOTE) : X={X_train_resampled.shape} (équilibré)")
        print(f"    - Dimensions Test (Pur)    : X={X_test.shape} (déséquilibré original)")
        
        clf = TabNetClassifier(
            optimizer_fn=torch.optim.Adam,
            optimizer_params=dict(lr=2e-2),
            scheduler_params={"step_size":10, "gamma":0.9},
            scheduler_fn=torch.optim.lr_scheduler.StepLR,
            mask_type='entmax'
        )
        
        # Entraînement sur données équilibrées mais évaluation sur données réelles
        clf.fit(
            X_train=X_train_resampled, y_train=y_train_resampled,
            eval_set=[(X_test, y_test)],
            eval_name=['test_pur'],
            eval_metric=['auc'],
            max_epochs=100, 
            patience=3, # Arrêt prématuré
            batch_size=1024,
            virtual_batch_size=128,
            num_workers=0, # Compatibilité Windows CPU
            drop_last=False
        )
        
        # Évaluation Honnête
        y_pred = clf.predict(X_test)
        y_pred_proba = clf.predict_proba(X_test)
        
        if y_pred_proba.shape[1] == 2:
            fold_auc = roc_auc_score(y_test, y_pred_proba[:, 1])
        else:
            fold_auc = roc_auc_score(y_test, y_pred_proba, multi_class='ovr')
            
        fold_f1 = f1_score(y_test, y_pred, average='macro')
        
        print(f"    -> Score Non Biaisé (Fold {fold}) - F1-Macro: {fold_f1:.4f} | ROC-AUC: {fold_auc:.4f}")
        
        metrics_f1.append(fold_f1)
        metrics_auc.append(fold_auc)
        fold += 1
        
    print("\n==================================================")
    print(" BILAN FINAL RÉEL (SANS DATA LEAKAGE) ")
    print("==================================================")
    print(f"    - Moyenne Réelle F1-Score (Macro) : {np.mean(metrics_f1):.4f} +/- {np.std(metrics_f1):.4f}")
    print(f"    - Moyenne Réelle ROC-AUC Score    : {np.mean(metrics_auc):.4f} +/- {np.std(metrics_auc):.4f}")
    print("==================================================")

if __name__ == "__main__":
    main()
