import os
import time
import joblib
import pandas as pd

# ==========================================
# CONFIGURATION MLOPS
# ==========================================
INPUT_FILE = "phishing_site_urls.csv"
URL_COLUMN = "URL"
LABEL_COLUMN = "Label"

OUTPUT_FILE = "phishguard_30k_features.csv"
MODEL_PATH = "phishguard_model.pkl"

MAX_ROWS = 30000
BATCH_SIZE = 500
SLEEP_TIME_BATCH = 5  # Temps d'attente (secondes) entre deux lots pour éviter le blocage IP

def main():
    print("=" * 80)
    print(" BATCH EXTRACTION MLOPS - SCALING PHISHGUARD ".center(80))
    print("=" * 80)

    # 1. Chargement du pipeline et de l'extracteur
    try:
        pipeline = joblib.load(MODEL_PATH)
        extractor = pipeline.named_steps['extractor']
        print(f"\n[+] Extracteur MLOps chargé avec succès depuis '{MODEL_PATH}'")
    except Exception as e:
        print(f"\n[-] Erreur critique lors du chargement du modèle: {e}")
        return

    # 2. Checkpointing (Tolérance aux pannes) : Vérification d'une extraction précédente
    start_index = 0
    if os.path.exists(OUTPUT_FILE):
        try:
            # Lecture rapide du fichier pour compter le nombre de lignes déjà traitées
            df_existing = pd.read_csv(OUTPUT_FILE)
            start_index = len(df_existing)
            print(f"[!] Fichier de sauvegarde détecté : '{OUTPUT_FILE}' avec {start_index} lignes.")
            print(f"[!] Reprise de l'extraction à partir de l'index {start_index}...")
        except Exception as e:
            print(f"[-] Erreur lors de la lecture du checkpoint: {e}")
            return
    else:
        print(f"[i] Aucun fichier d'historique trouvé. Démarrage de zéro.")

    if start_index >= MAX_ROWS:
        print("\n[+] L'extraction des 30 000 lignes est déjà terminée ! Rien à faire.")
        return

    # 3. Chargement des données brutes
    print(f"\n[+] Chargement du dataset Kaggle '{INPUT_FILE}'...")
    try:
        # On ne charge que les colonnes nécessaires pour économiser la RAM, et on limite à MAX_ROWS
        df_raw = pd.read_csv(INPUT_FILE, usecols=[URL_COLUMN, LABEL_COLUMN], nrows=MAX_ROWS)
        total_rows = len(df_raw)
        print(f"    -> {total_rows} lignes chargées en mémoire.")
    except Exception as e:
        print(f"[-] Erreur lors du chargement du dataset Kaggle: {e}")
        print("    Assurez-vous que les variables INPUT_FILE, URL_COLUMN et LABEL_COLUMN sont correctes.")
        return

    # 4. Traitement par lots (Batch Processing)
    print("\n" + "-" * 50)
    print(" DEMARRAGE DE L'EXTRACTION PAR LOTS ".center(50))
    print("-" * 50)

    # Boucle de traitement par lots
    for batch_start in range(start_index, total_rows, BATCH_SIZE):
        batch_end = min(batch_start + BATCH_SIZE, total_rows)
        
        print(f"\n[+] Traitement du lot : Lignes {batch_start} à {batch_end}...")
        
        # Isolation du lot en mémoire
        df_batch = df_raw.iloc[batch_start:batch_end].copy()
        urls_batch = df_batch[URL_COLUMN].tolist()
        
        # 5. Extraction
        start_time = time.time()
        try:
            # transform() renvoie un DataFrame Pandas avec nos 11 features
            features_df = extractor.transform(urls_batch)
        except Exception as e:
            print(f"[-] Erreur fatale pendant l'extraction du lot : {e}")
            break
            
        extraction_time = time.time() - start_time
        
        # Réintégration des colonnes d'origine (URL et Label) au DataFrame final
        features_df.insert(0, URL_COLUMN, urls_batch)
        features_df.insert(1, LABEL_COLUMN, df_batch[LABEL_COLUMN].tolist())
        
        # 6. Sauvegarde du lot (Checkpointing itératif)
        # mode='a' pour ajouter au fichier existant
        # on inclut l'en-tête (header=True) uniquement si c'est le tout premier lot et que le fichier n'existait pas
        mode = 'w' if batch_start == 0 and start_index == 0 else 'a'
        header = True if batch_start == 0 and start_index == 0 else False
        
        features_df.to_csv(OUTPUT_FILE, mode=mode, header=header, index=False)
        print(f"    -> Succès ! Lot sauvegardé. (Temps d'extraction: {extraction_time:.2f}s)")
        
        # 7. Anti-Bannissement (WHOIS API rate limiting)
        if batch_end < total_rows:
            print(f"    [zZz] Pause de {SLEEP_TIME_BATCH}s pour éviter le bannissement IP DNS...")
            time.sleep(SLEEP_TIME_BATCH)

    print("\n" + "=" * 80)
    print(" EXTRACTION TERMINEE ".center(80))
    print(f" Les features sont disponibles et sauvegardées dans '{OUTPUT_FILE}'. ")
    print("=" * 80)

if __name__ == "__main__":
    main()
