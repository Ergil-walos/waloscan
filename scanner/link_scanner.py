# scanner/link_scanner.py
import urllib.parse

def analyze_suspicious_link(url):
    vulnerabilities = []
    score = 100
    is_phishing = False
    reasons = []

    if not url.startswith(('http://', 'https://')):
        url = 'http://' + url

    try:
        parsed_url = urllib.parse.urlparse(url)
        domain = parsed_url.netloc.lower()
        path = parsed_url.path.lower()
        
        # Liste des marques souvent cibles de phishing
        target_brands = ['paypal', 'google', 'facebook', 'apple', 'amazon', 'microsoft', 'netflix', 'linkedin']

        # 1. PROTECTION AVANCÉE CONTRE LE TYPOSQUATTING (Le "Nettoyeur" visuel)
        # On crée une version "normalisée" du domaine en remplaçant les chiffres trompeurs par des lettres
        visual_substitutions = {'1': 'l', '0': 'o', '3': 'e', '4': 'a', '5': 's', '7': 't', '8': 'b'}
        normalized_domain = domain
        for char, replacement in visual_substitutions.items():
            normalized_domain = normalized_domain.replace(char, replacement)

        # Vérification sur le domaine normalisé (détectera paypa1, g00gle, amaz0n)
        for brand in target_brands:
            # Si le domaine contient la marque imitée (ex: paypa1 -> paypal) MAIS n'est pas le vrai site officiel
            if brand in normalized_domain and brand not in domain:
                vulnerabilities.append({
                    "type": "🔥 ALERTE MAJEURE : Tentative de Typosquatting détectée",
                    "detail": f"Le domaine '{domain}' imite astucieusement la marque légitime '{brand.upper()}' en remplaçant des lettres par des chiffres ou des caractères graphiquement proches.",
                    "solution": "DANGER CRITIQUE. Il s'agit d'un faux site conçu pour usurper l'identité d'une entreprise. Ne saisissez jamais vos identifiants ou informations bancaires."
                })
                score -= 60
                is_phishing = True
                reasons.append("Imitation de marque par substitution visuelle")
                break

        # 2. Détection des raccourcisseurs de liens
        shorteners = ['bit.ly', 'tinyurl.com', 'rb.gy', 'cutt.ly', 't.co', 'is.gd']
        if domain in shorteners:
            vulnerabilities.append({
                "type": "⚠️ Lien masqué détecté (Raccourcisseur)",
                "detail": f"Le domaine '{domain}' cache la destination réelle de l'adresse.",
                "solution": "Utilisez un déplieur d'URL avant de cliquer."
            })
            score -= 25
            reasons.append("Raccourcisseur d'URL suspect")

        # 3. Analyse des mots-clés suspects cumulatifs
        phishing_keywords = [
            'login', 'signin', 'connexion', 'verification', 'compte', 'banque', 'secure',
            'update', 'free', 'gratuit', 'cadeau', 'gagner'
        ]
        
        matched_keywords = [kw for kw in phishing_keywords if kw in domain or kw in path]
        if matched_keywords:
            vulnerabilities.append({
                "type": "🚨 Mots-clés de Phishing détectés",
                "detail": f"L'URL contient des termes incitatifs suspects ({', '.join(matched_keywords)}) liés à la sécurité ou à une connexion requise.",
                "solution": "Les institutions ne déploient pas d'URL complexes combinant ces mots-clés pour des procédures normales."
            })
            # La pénalité augmente s'il y a déjà une suspicion d'imitation
            score -= (30 if is_phishing else 25)
            reasons.append("Présence de mots-clés d'hameçonnage")

        # Sécurité : Si le site n'est pas en HTTPS et qu'il demande une connexion (/login)
        if url.startswith('http://') and 'login' in path:
            vulnerabilities.append({
                "type": "🔒 Absence de chiffrement (HTTP)",
                "detail": "Le lien utilise le protocole HTTP non sécurisé pour une page de connexion. Toutes les données saisies transiteront en clair sur le réseau.",
                "solution": "Ne soumettez aucun formulaire sur un site qui n'utilise pas le HTTPS."
            })
            score -= 15
            reasons.append("Formulaire de connexion non chiffré")

        # Note finale minimale
        score = max(5, score)

        return {
            "is_link_analysis": True,
            "score": score,
            "is_phishing": is_phishing or score < 50,
            "vulnerabilities": vulnerabilities,
            "reasons": reasons
        }

    except Exception as e:
        return {"is_link_analysis": True, "score": 100, "is_phishing": False, "vulnerabilities": [], "reasons": [], "error": str(e)}