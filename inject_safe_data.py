import os
import sys
import pandas as pd
import requests
import zipfile
import io
from pipeline_global import URLFeatureExtractor

def main():
    print("==================================================")
    print(" INJECTION DE DONNÉES SÉCURISÉES (TRANCO TOP 1M) ")
    print("==================================================")
    
    # 1. Téléchargement et Décompression
    url_tranco = "https://tranco-list.eu/top-1m.csv.zip"
    print(f"\n[+] Téléchargement de la liste Tranco : {url_tranco} ...")
    
    try:
        response = requests.get(url_tranco, timeout=15)
        if response.status_code != 200:
            print("[-] Erreur réseau lors du téléchargement.")
            sys.exit(1)
            
        print("[+] Décompression en mémoire...")
        with zipfile.ZipFile(io.BytesIO(response.content)) as z:
            csv_filename = z.namelist()[0]
            with z.open(csv_filename) as f:
                df_tranco = pd.read_csv(f, header=None, names=['rank', 'domain'])
    except Exception as e:
        print(f"[-] Erreur lors du téléchargement ou de l'extraction : {str(e)}")
        sys.exit(1)
        
    print(f"[i] Total des domaines téléchargés : {len(df_tranco)}")
    
    # Isolation des 5000 premiers
    nb_to_extract = 5000
    df_top = df_tranco.head(nb_to_extract).copy()
    
    # Ajout du préfixe http:// pour simuler une URL classique
    df_top['url'] = 'http://' + df_top['domain']
    urls = df_top['url'].tolist()
    
    print(f"[+] Isolation de {nb_to_extract} URLs légitimes.")
    
    # 2. Extraction des Features
    print("\n[+] Extraction des caractéristiques via URLFeatureExtractor (Multithreading)...")
    print("    - Patientez, l'extraction de 5000 URLs avec DNS prend quelques secondes...")
    
    extractor = URLFeatureExtractor(max_workers=50, timeout=1.0)
    features_df = extractor.transform(urls)
    
    print(f"[i] Extraction terminée. Dimensions : {features_df.shape}")
    
    # Ajout de la cible 'Label' (good = légitime)
    target_col = 'Label'
    features_df[target_col] = 'good'
    
    # 3. Fusion avec le dataset existant
    dataset_file = 'phishguard_30k_features.csv'
    print(f"\n[+] Chargement de l'ancien dataset : {dataset_file}...")
    
    if not os.path.exists(dataset_file):
        print(f"[-] Le fichier {dataset_file} est introuvable.")
        sys.exit(1)
        
    df_old = pd.read_csv(dataset_file)
    
    if 'URL' in df_old.columns:
        df_old = df_old.drop(columns=['URL'])
        
    # L'ancien dataset utilisait peut-être 'Label' ou 'status'. Vérifions :
    target_candidates = ['status', 'label', 'is_phishing', 'Status', 'Label']
    old_target = None
    for col in target_candidates:
        if col in df_old.columns:
            old_target = col
            break
            
    if old_target and old_target != 'Label':
        print(f"[i] Alignement de la colonne cible : renommer {target_col} en {old_target}")
        features_df = features_df.rename(columns={target_col: old_target})
        target_col = old_target
        
    print(f"[i] Anciennes dimensions : {df_old.shape}")
    
    # Concaténation (écrasement des index)
    df_new = pd.concat([df_old, features_df], ignore_index=True)
    
    # Sauvegarde
    print(f"\n[+] Sauvegarde du nouveau dataset fusionné (écrasement)...")
    df_new.to_csv(dataset_file, index=False)
    print(f"[+] Sauvegarde réussie. Nouvelles dimensions : {df_new.shape}")
    
    # 4. Audit visuel
    print("\n==================================================")
    print(" NOUVELLE DISTRIBUTION DES CLASSES ")
    print("==================================================")
    
    val_counts = df_new[target_col].value_counts()
    for val, count in val_counts.items():
        print(f"    Classe '{val}' : {count} occurrences")
        
    print("\n[+] L'enrichissement est terminé avec succès.")

if __name__ == "__main__":
    main()
