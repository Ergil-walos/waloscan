# scanner/file_scanner.py
import requests

def scan_sensitive_files(url):
    # Liste des fichiers critiques souvent oubliés par les développeurs
    target_files = {
        ".env": "Contient les clés d'API, mots de passe de base de données et configurations de production.",
        ".git/HEAD": "Le dépôt Git est accessible. Un attaquant peut reconstruire et télécharger l'intégralité de ton code source.",
        "wp-config.php.bak": "Fichier de sauvegarde WordPress pouvant contenir les identifiants de la base de données.",
        "config.json": "Fichier de configuration potentiellement rempli de données d'authentification.",
        ".vscode/settings.json": "Peut révéler des chemins d'accès internes au système ou des configurations sensibles."
    }
    
    vulnerabilities = []
    score_deduction = 0
    exposed_files = []
    
    # S'assurer que l'URL se termine correctement pour la concaténation
    base_url = url if url.endswith('/') else url + '/'
    
    for file_path, description in target_files.items():
        full_url = f"{base_url}{file_path}"
        try:
            # On envoie une requête GET rapide (timeout de 3s pour ne pas bloquer le thread)
            # allow_redirects=False pour éviter d'être redirigé vers la page d'accueil (faux positif)
            response = requests.get(full_url, timeout=3, allow_redirects=False)
            
            if response.status_code == 200:
                exposed_files.append(file_path)
                vulnerabilities.append({
                    "type": f"🔥 Fuite Critique : Fichier '{file_path}' exposé",
                    "detail": f"Le fichier a été trouvé à l'adresse {full_url}. {description}",
                    "solution": "Modifiez la configuration de votre serveur web (Nginx/Apache) pour interdire explicitement l'accès aux fichiers cachés ou sensibles, ou déplacez ces fichiers en dehors de la racine publique du site (webroot)."
                })
                score_deduction += 30 # Grosse pénalité, ce sont des failles majeures
                
        except requests.RequestException:
            continue
            
    return {
        "vulnerabilities": vulnerabilities,
        "score_deduction": score_deduction,
        "exposed_files": exposed_files
    }