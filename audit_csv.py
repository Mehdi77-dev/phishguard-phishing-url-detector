import pandas as pd
import os

def main():
    print("=" * 80)
    print(" AUDIT DES DONNEES EXTRAITES (DETECTION D'ERREUR SILENCIEUSE) ".center(80))
    print("=" * 80)
    
    file_path = "phishguard_30k_features.csv"
    
    if not os.path.exists(file_path):
        print(f"\n[-] Erreur : Le fichier '{file_path}' n'existe pas encore.")
        print("    Vérifie que l'extraction par lots a bien produit ce fichier.")
        return

    try:
        df = pd.read_csv(file_path)
        print(f"\n[+] Fichier '{file_path}' chargé avec succès. (Total: {len(df)} lignes)")
    except Exception as e:
        print(f"\n[-] Erreur lors du chargement de '{file_path}' : {e}")
        return
        
    # Les colonnes cibles (heuristiques / réseau) de notre extracteur
    target_columns = ["DNS_Record", "Age_of_Domain"]
    
    # Vérification de l'existence des colonnes (elles devraient être là car pandas conserve les noms depuis l'extracteur)
    missing_cols = [col for col in target_columns if col not in df.columns]
    if missing_cols:
        print(f"\n[-] Attention : Les colonnes suivantes sont absentes du CSV : {missing_cols}")
        print(f"Colonnes disponibles : {df.columns.tolist()}")
        target_columns = [col for col in target_columns if col in df.columns]
        
    if not target_columns:
        print("\n[-] Aucune colonne réseau à analyser.")
        return
        
    print("\n" + "-" * 50)
    print(" ANALYSE DE LA VARIANCE DES DONNEES RESEAU ".center(50))
    print("-" * 50)
    
    for col in target_columns:
        print(f"\n--> Colonne : {col}")
        counts = df[col].value_counts()
        print(counts)
        
        # Si on n'a qu'une seule valeur pour toute la colonne, c'est que la valeur par défaut est toujours assignée
        if len(counts) == 1:
            print(f"    /!\\ ALERTE CRITIQUE : '{col}' ne contient qu'une seule valeur unique ({counts.index[0]}).")
            print("        => Échec silencieux confirmé (Timeout ou IP bannie sur WHOIS).")
        else:
            print(f"    [OK] '{col}' présente une variation de données normale.")
            
    print("\n" + "-" * 50)
    print(" APERCU DES 5 PREMIERES LIGNES ".center(50))
    print("-" * 50)
    # On ajoute l'URL pour plus de contexte si elle existe
    cols_to_show = ["URL"] + target_columns if "URL" in df.columns else target_columns
    print(df[cols_to_show].head(5))
    
    print("\n" + "=" * 80)
    
if __name__ == "__main__":
    main()
