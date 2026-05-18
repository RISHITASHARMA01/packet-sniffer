#!/usr/bin/env python3
from scapy.all import rdpcap, IP, TCP, UDP, DNS, DNSQR, Raw
from scapy.layers.http import HTTPRequest
from collections import Counter
import argparse, json, sys, re

def analyze_pcap(filepath):
    print(f"\n[*] Loading: {filepath}")
    try:
        packets = rdpcap(filepath)
    except Exception as e:
        print(f"[!] Failed: {e}"); sys.exit(1)

    print(f"[*] Total packets: {len(packets)}\n")
    ip_counter, proto_counter, tcp_ports = Counter(), Counter(), Counter()
    dns_queries, http_urls, credentials = [], [], []

    for pkt in packets:
        if not pkt.haslayer(IP): continue
        src = pkt[IP].src
        ip_counter[src] += 1
        proto = pkt[IP].proto
        if proto == 6:
            proto_counter["TCP"] += 1
            tcp_ports[pkt[TCP].dport] += 1
            if pkt.haslayer(HTTPRequest):
                proto_counter["HTTP"] += 1
                method = pkt[HTTPRequest].Method.decode(errors="ignore")
                host   = pkt[HTTPRequest].Host.decode(errors="ignore") if pkt[HTTPRequest].Host else ""
                path   = pkt[HTTPRequest].Path.decode(errors="ignore")
                http_urls.append(f"{method} http://{host}{path}  [{src}]")
                if method == "POST" and pkt.haslayer(Raw):
                    payload = pkt[Raw].load.decode(errors="ignore")
                    u = re.search(r'(?:user(?:name)?|login|email)=([^&\s]+)', payload, re.I)
                    p = re.search(r'(?:pass(?:word)?|passwd|pwd)=([^&\s]+)', payload, re.I)
                    if u or p:
                        credentials.append({"src":src,"host":host,
                            "username":u.group(1) if u else None,
                            "password":p.group(1) if p else None})
        elif proto == 17:
            proto_counter["UDP"] += 1
            if pkt.haslayer(DNS) and pkt.haslayer(DNSQR):
                proto_counter["DNS"] += 1
                dns_queries.append(pkt[DNSQR].qname.decode(errors="ignore").rstrip("."))

    print("="*60)
    print("   PCAP Analysis Report")
    print("="*60)
    print("\nProtocol Distribution:")
    for p,c in proto_counter.most_common(): print(f"   {p:<10} {c:>6}")
    print("\nTop 10 Source IPs:")
    for ip,c in ip_counter.most_common(10): print(f"   {ip:<20} {c:>6}")
    print(f"\nDNS Queries ({len(dns_queries)}):")
    for q in list(set(dns_queries))[:20]: print(f"   -> {q}")
    print(f"\nHTTP URLs ({len(http_urls)}):")
    for url in http_urls[:20]: print(f"   {url}")
    if credentials:
        print(f"\nCREDENTIALS FOUND ({len(credentials)}):")
        for c in credentials: print(f"   {c['src']} -> {c['host']} | user={c['username']} pass={c['password']}")
    else:
        print("\nNo credentials found.")
    print("="*60)

if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("-f","--file", required=True)
    args = parser.parse_args()
    analyze_pcap(args.file)
