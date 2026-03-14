# Python-network-scanner
Ein Python Programm scannt dein Netzwerk und zeigt aktiv Geräte 
import scapy.all as scapy

def scan(ip):
    # Erstelle eine ARP-Anfrage an die Ziel-IP
    arp_request = scapy.ARP(pdst=ip)
    # Erstelle ein Ethernet-Broadcast-Frame
    broadcast = scapy.Ether(dst="ff:ff:ff:ff:ff:ff")
    # Kombiniere beide
    arp_request_broadcast = broadcast/arp_request
    
    # Sende das Paket und empfange Antworten
    answered_list = scapy.srp(arp_request_broadcast, timeout=1, verbose=False)[0]

    clients_list = []
    for element in answered_list:
        client_dict = {"ip": element[1].psrc, "mac": element[1].hwsrc}
        clients_list.append(client_dict)
    
    return clients_list
