#!/usr/bin/env python3
from scapy.all import sniff, IP, TCP, UDP, DNS, DNSQR, DNSRR, Raw, ARP
from scapy.layers.http import HTTPRequest, HTTPResponse
import datetime, json, os, re, argparse
from logger import AlertLogger

logger = AlertLogger()

def extract_credentials(payload):
    creds = {}
    u = re.search(r'(?:user(?:name)?|login|email|uname|uid)=([^&\s]+)', payload, re.I)
    p = re.search(r'(?:pass(?:word)?|passwd|pwd|secret)=([^&\s]+)', payload, re.I)
    if u: creds["username"] = u.group(1)
    if p: creds["password"] = p.group(1)
    return creds if creds else None

def handle_http(packet):
    if packet.haslayer(HTTPRequest):
        src_ip = packet[IP].src
        dst_ip = packet[IP].dst
        method = packet[HTTPRequest].Method.decode(errors="ignore")
        host   = packet[HTTPRequest].Host.decode(errors="ignore") if packet[HTTPRequest].Host else "Unknown"
        path   = packet[HTTPRequest].Path.decode(errors="ignore")
        entry  = {"type":"HTTP_REQUEST","src_ip":src_ip,"dst_ip":dst_ip,
                  "method":method,"host":host,"path":path,
                  "timestamp":str(datetime.datetime.now())}
        if method == "POST" and packet.haslayer(Raw):
            payload = packet[Raw].load.decode(errors="ignore")
            creds = extract_credentials(payload)
            if creds:
                entry["ALERT"] = "CREDENTIALS DETECTED"
                entry["credentials"] = creds
                logger.log_alert("CREDENTIAL_LEAK", src_ip, dst_ip,
                                 f"Credentials in POST to {host}{path}", creds)
        logger.log_packet(entry)
        alert = " >> CREDS FOUND!" if "ALERT" in entry else ""
        print(f"  [HTTP] {src_ip} -> {host}{path} [{method}]{alert}")

def handle_dns(packet):
    if packet.haslayer(DNS) and packet.haslayer(DNSQR):
        src_ip = packet[IP].src
        dst_ip = packet[IP].dst
        query  = packet[DNSQR].qname.decode(errors="ignore").rstrip(".")
        entry  = {"type":"DNS_QUERY","src_ip":src_ip,"dst_ip":dst_ip,
                  "query":query,"timestamp":str(datetime.datetime.now())}
        logger.log_packet(entry)
        print(f"  [DNS ] {src_ip} queried -> {query}")

def handle_tcp(packet):
    if packet.haslayer(IP) and packet.haslayer(TCP):
        if packet[TCP].dport in (80,8080) or packet[TCP].sport in (80,8080):
            return
        entry = {"type":"TCP","src_ip":packet[IP].src,"dst_ip":packet[IP].dst,
                 "src_port":packet[TCP].sport,"dst_port":packet[TCP].dport,
                 "flags":str(packet[TCP].flags),"timestamp":str(datetime.datetime.now())}
        logger.log_packet(entry)
        print(f"  [TCP ] {entry['src_ip']}:{entry['src_port']} -> {entry['dst_ip']}:{entry['dst_port']}  flags={entry['flags']}")

def handle_arp(packet):
    if packet.haslayer(ARP) and packet[ARP].op == 2:
        src_ip = packet[ARP].psrc
        src_mac = packet[ARP].hwsrc
        entry = {"type":"ARP","src_ip":src_ip,"src_mac":src_mac,
                 "timestamp":str(datetime.datetime.now())}
        logger.log_packet(entry)
        print(f"  [ARP ] {src_ip} is at {src_mac}")

def process_packet(packet):
    try:
        if packet.haslayer(IP):
            proto = packet[IP].proto
            if proto == 6:
                if packet.haslayer(HTTPRequest) or packet.haslayer(HTTPResponse):
                    handle_http(packet)
                else:
                    handle_tcp(packet)
            elif proto == 17:
                if packet.haslayer(DNS):
                    handle_dns(packet)
        elif packet.haslayer(ARP):
            handle_arp(packet)
    except:
        pass

def main():
    parser = argparse.ArgumentParser(description="Packet Sniffer & Traffic Analyzer")
    parser.add_argument("-i","--interface", default="eth0")
    parser.add_argument("-c","--count", default=0, type=int)
    parser.add_argument("-f","--filter", default="")
    args = parser.parse_args()
    print("\n" + "="*60)
    print("   Packet Sniffer & Traffic Analyzer")
    print(f"   Interface : {args.interface}")
    print(f"   Filter    : {args.filter or 'None (all traffic)'}")
    print("="*60)
    print("  [*] Starting capture... Press Ctrl+C to stop\n")
    try:
        sniff(iface=args.interface, prn=process_packet,
              count=args.count, filter=args.filter, store=False)
    except KeyboardInterrupt:
        print("\n[*] Capture stopped.")
        logger.print_summary()

if __name__ == "__main__":
    main()
