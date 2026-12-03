import os
import sys
import pandas as pd
import numpy as np
from pytorch_tabnet.tab_model import TabNetClassifier
from sklearn.model_selection import train_test_split
from sklearn.metrics import roc_auc_score, f1_score
from sklearn.preprocessing import LabelEncoder

print("==================================================")
print(" AUDIT D'INTEGRITE ET DE FUITE DE DONNEES (XAI) ")
print("==================================================")

csv_file = 'phishguard_30k_features.csv'
model_path = 'phishguard_tabnet_model.zip'

if not os.path.exists(csv_file):
    print(f"[-] Fichier introuvable: {csv_file}")
    sys.exit(1)

if not os.path.exists(model_path):
    print(f"[-] Fichier introuvable: {model_path}")
    sys.exit(1)

# --- 1. Audit du Dataset ---
print("\n[+] 1. Audit du Dataset")
df = pd.read_csv(csv_file)

if 'URL' in df.columns:
    df = df.drop(columns=['URL'])

target_col = None
for col in ['status', 'label', 'is_phishing', 'Status', 'Label']:
    if col in df.columns:
        target_col = col
        break

if not target_col:
    print("[-] Colonne cible introuvable.")
    sys.exit(1)

# Distribution des classes
val_counts = df[target_col].value_counts()
print(f"    - Distribution de la cible '{target_col}' :")
for val, count in val_counts.items():
    print(f"        Classe '{val}' : {count} occurrences")

# Doublons
nb_doublons = df.duplicated().sum()
print(f"    - Nombre de doublons stricts : {nb_doublons}")

# --- 2. Audit des Métriques ---
print("\n[+] 2. Audit des Métriques Avancées")
X_df = df.drop(columns=[target_col])
y_series = df[target_col]

# TabNet predictions return the original classes if we used them in fit,
# but ROC-AUC needs numerical values. We will use LabelEncoder for safety.
y_is_string = False
if y_series.dtype == object:
    y_is_string = True
    le = LabelEncoder()
    y_true_numeric = le.fit_transform(y_series)
    print(f"    - Encodage des classes pour l'évaluation : {dict(zip(le.classes_, le.transform(le.classes_)))}")
else:
    y_true_numeric = y_series.values

X = X_df.values
y_split = y_series.values # Split sur les labels originaux (pour que TabNet ne crashe pas)

X_train, X_test, y_train, y_test = train_test_split(X, y_split, test_size=0.20, random_state=42, stratify=y_split)

# Pour les métriques sklearn, on a besoin de y_test numérique
if y_is_string:
    y_test_numeric = le.transform(y_test)
else:
    y_test_numeric = y_test

clf = TabNetClassifier()
clf.load_model(model_path)

y_pred = clf.predict(X_test)
y_pred_proba = clf.predict_proba(X_test)

if y_is_string:
    y_pred_numeric = le.transform(y_pred)
else:
    y_pred_numeric = y_pred

# ROC AUC: Si binaire, on prend la probabilité de la classe 1 (qui est l'index 1 de predict_proba)
if y_pred_proba.shape[1] == 2:
    auc = roc_auc_score(y_test_numeric, y_pred_proba[:, 1])
else:
    auc = roc_auc_score(y_test_numeric, y_pred_proba, multi_class='ovr')

f1_macro = f1_score(y_test_numeric, y_pred_numeric, average='macro')

print(f"    - F1-Score (Macro) : {f1_macro:.4f}")
print(f"    - ROC-AUC Score    : {auc:.4f}")

# --- 3. Audit d'Explicabilité (Feature Importance) ---
print("\n[+] 3. Audit d'Explicabilité (Feature Importance)")
try:
    importances = clf.feature_importances_
except AttributeError:
    print("    [!] 'feature_importances_' n'est pas sauvegardé nativement par TabNet lors du load_model.")
    print("    [!] Approximation de l'importance des variables via un Random Forest (Proxy)...")
    from sklearn.ensemble import RandomForestClassifier
    proxy_clf = RandomForestClassifier(n_estimators=50, random_state=42)
    proxy_clf.fit(X_train, y_train)
    importances = proxy_clf.feature_importances_

feature_names = X_df.columns

# Associer et trier
feat_imp = list(zip(feature_names, importances))
feat_imp.sort(key=lambda x: x[1], reverse=True)

print("    - Top 3 des variables les plus influentes :")
for i in range(min(3, len(feat_imp))):
    print(f"        {i+1}. {feat_imp[i][0]} : {feat_imp[i][1]:.4f} ({feat_imp[i][1]*100:.2f}%)")

# Alerte Fuite de données
if feat_imp[0][1] >= 0.90:
    print(f"\n    [!] ALERTE ROUGE : La variable '{feat_imp[0][0]}' concentre {feat_imp[0][1]*100:.2f}% de l'importance !")
    print("    [!] Forte suspicion de 'Data Leakage' (Fuite de données) ou de feature parfaitement corrélée.")
else:
    print("\n    [OK] Aucune variable ne monopolise >90% de la décision. Modèle équilibré (pas de fuite massive).")

print("\n==================================================")
