# scanner/osint_scanner.py
import re
import requests

def scan_osint_data(url):
    try:
        response = requests.get(url, timeout=5)
        html_content = response.text
        
        vulnerabilities = []
        score_deduction = 0
        
        # 1. Regex pour détecter les adresses email
        # Trouve les patterns de type contact@domaine.com
        email_regex = r'[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}'
        found_emails = list(set(re.findall(email_regex, html_content)))
        
        # 2. Regex pour détecter les numéros de téléphone (formats internationaux et locaux)
        # Détecte par exemple : +243 812 345 678, 06 12 34 56 78, +33612345678, etc.
        phone_regex = r'(?:\+|\b00)?(?:[0-9]{1,3})?[\s.-]?(?:\(0\))?[\s.-]?(?:[0-9]{1,4}[\s.-]?){2,4}[0-9]{2,4}'
        # Pour éviter les faux positifs (ex: des ID de version ou de longs chiffres), on filtre les résultats
        all_numbers = re.findall(phone_regex, html_content)
        found_phones = list(set([num.strip() for num in all_numbers if len(re.sub(r'\D', '', num)) >= 9 and len(re.sub(r'\D', '', num)) <= 15]))

        # 3. Détection des numéros WhatsApp exposés via des liens
        whatsapp_regex = r'(?:wa\.me|api\.whatsapp\.com/send\?phone=)([0-9]+)'
        found_whatsapp = list(set(re.findall(whatsapp_regex, html_content)))

        # --- Analyse des risques et pénalités sur le score ---
        
        if found_emails:
            vulnerabilities.append({
                "type": "⚠️ Données Exposées : Adresses E-mail en clair",
                "detail": f"Nous avons trouvé {len(found_emails)} adresse(s) e-mail visible(s) dans le code source : {', '.join(found_emails)}.",
                "solution": "Pour éviter le spam et le phishing ciblé, masquez les e-mails en utilisant des formulaires de contact sécurisés ou encodez-les en JavaScript/HTML Entities."
            })
            score_deduction += 10

        if found_phones:
            # On retire du scan de téléphone général ceux qui sont déjà identifiés comme WhatsApp pour éviter les doublons
            clean_phones = [p for p in found_phones if re.sub(r'\D', '', p) not in found_whatsapp]
            if clean_phones:
                vulnerabilities.append({
                    "type": "⚠️ Données Exposées : Numéros de téléphone",
                    "detail": f"Des numéros de téléphone sont affichés en clair : {', '.join(clean_phones)}.",
                    "solution": "Évitez d'afficher des numéros personnels en clair. Utilisez des redirections professionnelles ou des images textuelles si l'affichage est obligatoire."
                })
                score_deduction += 10

        if found_whatsapp:
            vulnerabilities.append({
                "type": "📱 Exposition de point de contact direct : WhatsApp",
                "detail": f"Des liens directs vers des comptes WhatsApp ont été détectés pour les numéros : {', '.join(found_whatsapp)}.",
                "solution": "Bien que pratique pour le service client, assurez-vous que ces numéros disposent d'un compte professionnel (WhatsApp Business) avec des options de confidentialité strictes pour éviter le harcèlement ou le piratage par échange de carte SIM (SIM Swapping)."
            })
            score_deduction += 5 # Légère déduction car c'est souvent un choix commercial, mais ça reste une surface d'attaque.

        return {
            "vulnerabilities": vulnerabilities,
            "score_deduction": score_deduction,
            "data": {
                "emails": found_emails,
                "phones": found_phones,
                "whatsapp": found_whatsapp
            }
        }

    except Exception as e:
        return {"vulnerabilities": [], "score_deduction": 0, "data": {}, "error": str(e)}