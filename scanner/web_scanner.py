# scanner/web_scanner.py
import requests
from bs4 import BeautifulSoup

def analyze_forms_and_xss(url):
    vulnerabilities = []
    score_deduction = 0
    
    try:
        response = requests.get(url, timeout=5)
        soup = BeautifulSoup(response.text, 'html.parser')
        forms = soup.find_all('form')
        
        for form in forms:
            action = form.get('action') or ''
            method = form.get('method', 'get').lower()
            
            # Construire l'URL cible du formulaire
            if action.startswith('http'):
                target_url = action
            else:
                target_url = url.rstrip('/') + '/' + action.lstrip('/')
                
            # Trouver les champs de saisie (inputs)
            inputs = form.find_all('input')
            form_data = {}
            xss_payload = "<script>alert('XSS')</script>"
            test_field_name = None
            
            for index, inp in enumerate(inputs):
                inp_name = inp.get('name')
                inp_type = inp.get('type', 'text')
                
                if inp_name:
                    if inp_type in ['text', 'search', 'email']:
                        form_data[inp_name] = xss_payload
                        test_field_name = inp_name
                    else:
                        form_data[inp_name] = 'test'

            # Si on a trouvé un champ textuel à tester
            if test_field_name:
                try:
                    if method == 'post':
                        res = requests.post(target_url, data=form_data, timeout=5)
                    else:
                        res = requests.get(target_url, params=form_data, timeout=5)
                        
                    # Si le payload XSS est retourné brut dans la réponse, il y a une faille XSS Reflected
                    if xss_payload in res.text:
                        vulnerabilities.append({
                            "type": "Vulnérabilité critique : Faille XSS Détectée",
                            "detail": f"Le formulaire pointant vers {action} n'échappe pas les caractères HTML. Le champ '{test_field_name}' accepte l'exécution de scripts arbitraires.",
                            "solution": "Utilisez des fonctions d'échappement HTML (ex: htmlspecialchars en PHP, ou le moteur de template natif de votre framework comme Jinja2/Django qui le fait par défaut) et implémentez une politique CSP."
                        })
                        score_deduction += 35
                except:
                    pass # En cas d'erreur réseau lors de la soumission du formulaire
                    
            # Vérification de la méthode GET
            if method == 'get':
                vulnerabilities.append({
                    "type": "Formulaire non sécurisé (Méthode GET)",
                    "detail": f"Le formulaire vers '{action}' transmet des données via l'URL (méthode GET).",
                    "solution": "Passez la méthode en POST pour les soumissions de données sensibles."
                })
                score_deduction += 10
                
        return {"vulnerabilities": vulnerabilities, "score_deduction": score_deduction}
    except Exception as e:
        return {"vulnerabilities": [], "score_deduction": 0, "error": str(e)}