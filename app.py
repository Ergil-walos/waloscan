# app.py
import re
from flask import Flask, render_template, request
from scanner.port_scanner import scan_ports
from scanner.web_scanner import analyze_forms_and_xss
from scanner.header_analyzer import analyze_headers
from scanner.osint_scanner import scan_osint_data
from scanner.email_scanner import check_email_breaches
from scanner.file_scanner import scan_sensitive_files
from scanner.link_scanner import analyze_suspicious_link

app = Flask(__name__)

# Historique global simulé en mémoire pour le "Live Feed" (anonymisé)
# On l'initialise avec quelques données fictives réalistes pour que le site ne soit pas vide au premier lancement
RECENT_SCANS = [
    {"type": "website", "target": "bank-******.com", "score": 45, "time": "Il y a 3 min"},
    {"type": "link", "target": "bit.ly/3xX*** (Netflix Scam)", "score": 15, "time": "Il y a 7 min"},
    {"type": "email", "target": "admin@******.tech", "score": 100, "time": "Il y a 12 min"},
]

def anonymize_target(target, input_type):
    """Anonymise la cible pour préserver la vie privée des utilisateurs dans le Live Feed"""
    if input_type == "email":
        parts = target.split('@')
        return f"{parts[0][:2]}***@{parts[1]}" if len(parts) > 1 else target
    elif input_type == "link":
        # Extraire le début du domaine
        clean = target.replace("https://", "").replace("http://", "")
        domain = clean.split('/')[0]
        return f"{domain[:5]}*** (Lien)"
    else:
        # Site web
        clean = target.replace("https://", "").replace("http://", "")
        parts = clean.split('.')
        return f"{parts[0][:4]}******.{parts[-1]}" if len(parts) > 1 else target

def add_to_feed(input_type, target, score):
    """Ajoute un scan anonymisé au début du flux en direct"""
    global RECENT_SCANS
    anon_target = anonymize_target(target, input_type)
    RECENT_SCANS.insert(0, {
        "type": input_type,
        "target": anon_target,
        "score": score,
        "time": "À l'instant"
    })
    # On garde uniquement les 5 derniers scans pour ne pas surcharger la mémoire
    RECENT_SCANS = RECENT_SCANS[:5]

@app.route('/', methods=['GET', 'POST'])
def index():
    if request.method == 'POST':
        # Gérer la capture d'email de veille/alerte si le formulaire vient de là
        if 'alert_email' in request.form:
            alert_target = request.form.get('alert_target')
            # Simulation d'inscription à la newsletter/veille
            return render_template('index.html', score=None, recent_scans=RECENT_SCANS, alert_success=True, alert_target=alert_target)

        user_input = request.form.get('url').strip()
        
        # 1. CAS A : Adresse email
        is_email = bool(re.match(r'[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}', user_input))
        
        if is_email:
            report = check_email_breaches(user_input)
            add_to_feed("email", user_input, report["score"])
            return render_template(
                'index.html', input_type="email", target=user_input,
                score=report["score"], vulnerabilities=report["vulnerabilities"], 
                breaches_count=report["breaches_count"], recent_scans=RECENT_SCANS
            )
            
        # 2. CAS B : Lien suspect (Phishing Scan)
        is_link_deep = "/" in user_input.replace("https://", "").replace("http://", "") or user_input.startswith(('http://', 'https://'))
        
        if is_link_deep:
            report = analyze_suspicious_link(user_input)
            add_to_feed("link", user_input, report["score"])
            return render_template(
                'index.html', input_type="link", target=user_input,
                score=report["score"], vulnerabilities=report["vulnerabilities"], 
                is_phishing=report["is_phishing"], recent_scans=RECENT_SCANS
            )
            
        # 3. CAS C : Audit complet de Site Web / Domaine
        else:
            url = user_input
            if not url.startswith('http'):
                url = 'http://' + url
                
            open_ports = scan_ports(url)
            web_report = analyze_forms_and_xss(url)
            header_report = analyze_headers(url)
            osint_report = scan_osint_data(url)
            file_report = scan_sensitive_files(url)
            
            all_vulnerabilities = (
                web_report["vulnerabilities"] + header_report["vulnerabilities"] + 
                osint_report["vulnerabilities"] + file_report["vulnerabilities"]
            )
            
            if 21 in open_ports or 22 in open_ports:
                all_vulnerabilities.append({
                    "type": "Alerte Réseau : Port d'administration ouvert",
                    "detail": "Les ports FTP (21) ou SSH (22) sont ouverts publiquement.",
                    "solution": "Restreignez l'accès à ces ports via un pare-feu."
                })
                port_deduction = 20
            else:
                port_deduction = 0

            total_deduction = (
                web_report["score_deduction"] + header_report["score_deduction"] + 
                osint_report["score_deduction"] + file_report["score_deduction"] + port_deduction
            )
            score = max(5, 100 - total_deduction)
            
            add_to_feed("website", url, score)
            return render_template(
                'index.html', input_type="website", target=url, score=score, 
                ports=open_ports, vulnerabilities=all_vulnerabilities, 
                osint_data=osint_report["data"], recent_scans=RECENT_SCANS
            )
            
    return render_template('index.html', score=None, recent_scans=RECENT_SCANS)

if __name__ == '__main__':
    app.run(debug=True)