# scanner/port_scanner.py
import socket

def scan_ports(host):
    ports_to_test = [21, 22, 80, 443, 8080]
    open_ports = []
    
    # Extraire le domaine/IP
    clean_host = host.replace("https://", "").replace("http://", "").split('/')[0]
    
    for port in ports_to_test:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(1.0) # Temps d'attente max
        result = s.connect_ex((clean_host, port))
        if result == 0:
            open_ports.append(port)
        s.close()
        
    return open_ports