import urllib.parse
import whois
import pandas as pd
import logging
import time
from functools import lru_cache
from sklearn.base import BaseEstimator, TransformerMixin
from datetime import datetime
from dateutil.relativedelta import relativedelta

# Configuration du logging (écriture avec l'encodage par défaut du système)
logging.basicConfig(
    filename='phishguard_audit.log',
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s'
)

@lru_cache(maxsize=128)
def _fetch_whois(domain):
    """
    Exécute simplement whois(domain) et retourne le résultat.
    Mise en cache via lru_cache.
    Astuce : on attrape et retourne les exceptions pour que lru_cache 
    puisse aussi mettre en cache les échecs réseau !
    """
    try:
        return whois.whois(domain)
    except Exception as e:
        return e

class URLHeuristicExtractor(BaseEstimator, TransformerMixin):
    """
    Extracteur heuristique Scikit-Learn.
    Effectue des requêtes WHOIS pour vérifier si le domaine existe
    et s'il a été créé il y a plus de 6 mois.
    """
    def __init__(self):
        pass
        
    def fit(self, X, y=None):
        """Cet extracteur n'a pas besoin d'entraînement."""
        return self
        
    def transform(self, X):
        """
        Applique l'extraction sur une liste d'URLs.
        Retourne un DataFrame Pandas.
        """
        features_list = []
        
        for url in X:
            parsed_url = urllib.parse.urlparse(url)
            # Extraction du domaine
            hostname = parsed_url.hostname if parsed_url.hostname else parsed_url.netloc
            
            # Initialisation par défaut : 1 (suspect)
            dns_record = 1
            age_of_domain = 1
            
            try:
                # Lancement de la requête WHOIS via la fonction en cache
                w = _fetch_whois(hostname)
                
                # Si c'est une exception qui a été mise en cache, on la lève pour déclencher l'except block
                if isinstance(w, Exception):
                    raise w
                
                # Si on a un résultat et un nom de domaine valide
                if w and w.domain_name:
                    dns_record = -1  # Légitime
                    
                    creation_date = w.creation_date
                    
                    if creation_date:
                        # WHOIS peut retourner une liste de dates si plusieurs serveurs répondent
                        if isinstance(creation_date, list):
                            creation_date = creation_date[0]
                            
                        # Si c'est bien une date
                        if isinstance(creation_date, datetime):
                            # Retrait du fuseau horaire pour la comparaison
                            if creation_date.tzinfo is not None:
                                creation_date = creation_date.replace(tzinfo=None)
                                
                            # Calcul de la date d'il y a 6 mois
                            six_months_ago = datetime.now() - relativedelta(months=6)
                            
                            # Si créé il y a plus de 6 mois
                            if creation_date < six_months_ago:
                                age_of_domain = -1  # Légitime
            except Exception as e:
                # En cas de timeout, de blocage, ou si le domaine n'existe pas,
                # les valeurs restent à 1 (suspect).
                logging.warning(f"Échec de l'analyse WHOIS pour le domaine : {hostname}. Assignation des scores suspects par défaut.")
                
            features_list.append({
                'DNS_Record': dns_record,
                'Age_of_Domain': age_of_domain
            })
            
        return pd.DataFrame(features_list)

if __name__ == "__main__":
    X_test = [
        "https://www.google.com",
        "http://site-pirate-test-recent-1234.com"
    ]
    
    extractor = URLHeuristicExtractor()
    
    print("Exécution 1 (sans cache) :")
    start_time_1 = time.time()
    X_transform_1 = extractor.fit_transform(X_test)
    end_time_1 = time.time()
    print(X_transform_1)
    print(f"Temps de l'exécution 1 : {end_time_1 - start_time_1:.4f} secondes\n")
    
    print("Exécution 2 (avec cache) :")
    start_time_2 = time.time()
    X_transform_2 = extractor.fit_transform(X_test)
    end_time_2 = time.time()
    print(X_transform_2)
    print(f"Temps de l'exécution 2 : {end_time_2 - start_time_2:.4f} secondes\n")
    
    print("Contenu du fichier phishguard_audit.log :")
    try:
        # On ouvre sans forcer l'UTF-8 pour respecter l'encodage par défaut de logging sur Windows
        with open('phishguard_audit.log', 'r') as f:
            print(f.read())
    except FileNotFoundError:
        print("Le fichier de log n'a pas été trouvé.")
