import os
import pandas as pd
import subprocess
import sys

def main():
    print("=" * 80)
    print(" AUTOMATISATION DE L'INGESTION DES DONNEES (SPRINT 3) ".center(80))
    print("=" * 80)

    # 1. Vérification et installation de la librairie Hugging Face 'datasets'
    try:
        from datasets import load_dataset
    except ImportError:
        print("[i] La librairie 'datasets' n'est pas installée. Installation automatique en cours...")
        subprocess.check_call([sys.executable, "-m", "pip", "install", "datasets"])
        from datasets import load_dataset
        print("[+] Librairie 'datasets' installée avec succès.")

    # 2. Téléchargement du dataset depuis Hugging Face
    dataset_name = "pirocheto/phishing-url"
    print(f"\n[+] Connexion à Hugging Face pour télécharger '{dataset_name}'...")
    print("    (Ce dataset public contient plusieurs centaines de milliers d'URLs brutes)")
    
    try:
        # Téléchargement de la partition d'entraînement
        dataset = load_dataset(dataset_name, split="train")
        df = dataset.to_pandas()
        print("[+] Dataset chargé en mémoire avec succès.")
    except Exception as e:
        print(f"\n[-] Erreur lors du téléchargement: {e}")
        return

    # 3. Normalisation et renommage des colonnes
    print("\n[+] Nettoyage et normalisation des colonnes ('url' et 'label')...")
    
    # Le dataset pirocheto utilise généralement 'url' et 'status' ('legitimate' / 'phishing')
    if 'status' in df.columns:
        df = df.rename(columns={'status': 'label'})
        # Conversion du texte en format binaire compréhensible par le modèle (0: Légitime, 1: Phishing)
        df['label'] = df['label'].apply(lambda x: 1 if str(x).lower() == 'phishing' else 0)
    elif 'is_phishing' in df.columns:
        df = df.rename(columns={'is_phishing': 'label'})
        
    # On force la casse des colonnes en minuscules pour assurer la compatibilité
    df.columns = [col.lower() for col in df.columns]
    
    # On s'assure de ne garder que les deux colonnes essentielles
    if 'url' in df.columns and 'label' in df.columns:
        df = df[['url', 'label']].dropna()
    else:
        print("[-] Erreur : Impossible de trouver les colonnes requises dans le dataset.")
        print(f"Colonnes disponibles : {df.columns.tolist()}")
        return

    # 4. Sauvegarde locale
    output_filename = "dataset_kaggle.csv"
    print(f"\n[+] Sauvegarde locale sous le nom '{output_filename}'...")
    df.to_csv(output_filename, index=False)
    
    # 5. Affichage du succès
    print("\n" + "=" * 80)
    print(" SUCCES DE L'INGESTION ".center(80))
    print("=" * 80)
    print(f"Nombre total de lignes sauvegardées : {len(df):,}".replace(',', ' '))
    print("\nAperçu des 3 premières lignes :")
    print("-" * 50)
    print(df.head(3))
    print("-" * 50)
    
    print("\n[!] Tu peux maintenant mettre à jour le script 'batch_extractor.py' avec :")
    print(f"    INPUT_FILE = \"{output_filename}\"")
    print("    URL_COLUMN = \"url\"")
    print("    LABEL_COLUMN = \"label\"")

if __name__ == "__main__":
    main()
