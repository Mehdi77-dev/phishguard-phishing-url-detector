import pandas as pd
from sklearn.datasets import fetch_openml
from sklearn.model_selection import train_test_split
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import classification_report, confusion_matrix

print("1. Téléchargement automatique du dataset (sans Kaggle)...")
# data_id=4534 correspond exactement au dataset 'Phishing Websites' (11 000 lignes)
X, y = fetch_openml(data_id=4534, as_frame=True, return_X_y=True, parser="auto")

print("2. Préparation des données...")
# Les données sont déjà propres ! On sépare juste l'entraînement (80%) du test (20%)
X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.2, random_state=42)

print("3. Entraînement du modèle Random Forest...")
rf_model = RandomForestClassifier(n_estimators=100, random_state=42)
rf_model.fit(X_train, y_train)

print("4. Évaluation du modèle...")
y_pred = rf_model.predict(X_test)

print("\n--- MATRICE DE CONFUSION ---")
print(confusion_matrix(y_test, y_pred))
print("\n(Note: Le chiffre en bas à gauche représente vos Faux Négatifs)")

print("\n--- RAPPORT DE CLASSIFICATION ---")
print(classification_report(y_test, y_pred))