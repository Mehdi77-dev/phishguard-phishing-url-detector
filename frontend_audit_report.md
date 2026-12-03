# Rapport d'Audit Frontend - PhishGuard Dashboard
**Fichier analysé :** `src/App.jsx`
**Vue ciblée :** `activeView === 'dashboard'`

Ce rapport dresse l'état des lieux exact du composant React pour préparer la liaison de données (Data Binding) finale avec l'API FastAPI / TabNet.

---

### 1. Variables d'état (State React)
Le composant utilise les hooks `useState` suivants pour gérer son cycle de vie et la navigation SPA :
- `url` *(string)* : Stocke la saisie de l'utilisateur dans la barre de recherche.
- `isLoading` *(boolean)* : Gère l'état de chargement pendant l'inférence du modèle (désactive le bouton, affiche "Scanning...").
- `activeView` *(string)* : Gère le routeur SPA interne (valeurs possibles : `'dashboard'`, `'logs'`, `'settings'`, `'batch'`).
- `reportData` *(object | null)* : Contient le payload JSON renvoyé par le backend FastAPI après analyse.
- `error` *(string)* : Stocke et affiche les messages d'erreur réseau ou API.

---

### 2. Fonction d'appel (Inférence API)
La soumission du formulaire déclenche la fonction asynchrone `handleAnalyze` :
- **Endpoint ciblé :** `http://localhost:8000/api/analyze` (POST)
- **Payload envoyé :** `JSON.stringify({ url })`
- **Comportement :** 
  1. Réinitialise les erreurs et les données précédentes.
  2. Active le mode `isLoading`.
  3. Effectue la requête `fetch`.
  4. Parse la réponse JSON et met à jour `reportData`.
  5. Gère les erreurs HTTP (ex: serveur injoignable).
  6. Désactive le mode `isLoading` dans le bloc `finally`.

---

### 3. Mapping des données (Data Binding Actuel)
Actuellement, seules les clés suivantes de l'objet `reportData` sont dynamiquement lues et exploitées dans le JSX du Dashboard :
- `reportData.threat_level` : Détermine l'état global (`isCritical`, `isWarning`, `isSafe`) et contrôle toute la thématique couleur (Rouge/Jaune/Vert) du Dashboard.
- `reportData.probability` : Utilisé pour calculer le `threatScore` (pourcentage de 0 à 100) affiché au centre de la jauge SVG. S'il est absent, un fallback logique est appliqué.
- `reportData.latency_sec` : Affiché dans le bloc "Latency" des métriques MLOps (avec un fallback à '1.2s' si manquant).
- `reportData.executive_summary` : Texte injecté directement dans la section "Executive Summary" du rapport XAI.

---

### 4. Données Statiques à Remplacer (Hardcoded Mockups)
Pour rendre le Dashboard 100% dynamique, les métriques suivantes (actuellement codées en dur ou simulées via la condition `isCritical`) devront être mappées avec de nouvelles clés provenant du Backend :

**Dans "MLOps & Performance Metrics" :**
- **Tokens Processed** : Actuellement codé en dur à `442`.

**Dans "Neuro-Symbolic Analysis" :**
- **Attention Mechanism Entropy** : Actuellement simulé à `95%` ou `12%` selon la criticité.
- **Attention Distribution** : Le rendu de la grille (20 carrés) utilise un algorithme de mock visuel basé sur `isCritical`.
- **Symbolic Reasoning (Règles)** : Les 5 règles (Domain Reputation, IP Geolocation, SSL Certificate, Content Obfuscation, Redirect Chain) renvoient des strings codées en dur ("Europe", "Missing", "Valid HTTPS", etc.) basées sur `isCritical`.

**Dans "Mathematical Justification" :**
- **Attention Entropy (H)** : Codé à `0.95`.
- **Malware Probability (P)** : Codé à `0.87` (ne reflète pas le `threatScore` de la jauge).
- **Information Gain (IG)** : Codé à `1.24`.
- **Symbolic Consistency (SC)** : Codé à `0.91`.

**Dans "Top Contributing Features" :**
- Les tags ("Obfuscated JavaScript", "Suspicious Redirect", etc.) sont statiques et ne s'affichent que si `isCritical === true`.

**Dans "Footer (Analysis ID)" :**
- L'UUID de l'analyse (`7f3e2b1a-9c8d-4f5e-b8a9-1c2d3e4f5a6b`) est statique.

**Dans "Bottom Row (Stats Cards)" :**
- Les statistiques globales du SOC (URLs Analyzed: `1,248`, Threats Blocked: `317`, False Positives: `12`, Model Uptime: `99.98%`) sont statiques. Il faudra définir si elles doivent provenir de l'API TabNet ou d'un autre endpoint de statistiques globales.
