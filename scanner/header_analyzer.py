# scanner/header_analyzer.py
import requests

def analyze_headers(url):
    try:
        response = requests.get(url, timeout=5)
        headers = response.headers
        
        # Liste des en-têtes de sécurité indispensables
        security_headers = {
            "Content-Security-Policy": {
                "desc": "Protège contre les attaques XSS en restreignant les sources de contenu réseau.",
                "solution": "Ajoutez l'en-tête : Content-Security-Policy: default-src 'self';",
                "deduction": 15
            },
            "X-Frame-Options": {
                "desc": "Empêche l'intégration du site dans une iframe (protection contre le Clickjacking).",
                "solution": "Ajoutez l'en-tête : X-Frame-Options: DENY ou SAMEORIGIN;",
                "deduction": 10
            },
            "Strict-Transport-Security": {
                "desc": "Force le navigateur à utiliser uniquement des connexions HTTPS sécurisées (HSTS).",
                "solution": "Ajoutez l'en-tête : Strict-Transport-Security: max-age=63072000; includeSubDomains;",
                "deduction": 10
            },
            "X-Content-Type-Options": {
                "desc": "Empêche le navigateur de deviner le type MIME des fichiers (protection contre le sniffing).",
                "solution": "Ajoutez l'en-tête : X-Content-Type-Options: nosniff;",
                "deduction": 5
            }
        }
        
        vulnerabilities = []
        score_deduction = 0
        
        for header, info in security_headers.items():
            if header not in headers:
                vulnerabilities.append({
                    "type": f"En-tête de sécurité manquant : {header}",
                    "detail": info["desc"],
                    "solution": info["solution"]
                })
                score_deduction += info["deduction"]
                
        return {"vulnerabilities": vulnerabilities, "score_deduction": score_deduction}
        
    except Exception as e:
        return {"vulnerabilities": [], "score_deduction": 0, "error": str(e)}