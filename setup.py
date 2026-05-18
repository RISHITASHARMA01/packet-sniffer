#!/usr/bin/env python3
"""
Run this once to generate all project files:
    python3 setup.py
"""
import os

BASE = os.path.expanduser("~/packet-sniffer")
os.makedirs(f"{BASE}/logs", exist_ok=True)
os.makedirs(f"{BASE}/captures", exist_ok=True)

# ─── logger.py ───────────────────────────────────────────────────────────────
LOGGER = '''#!/usr/bin/env python3
import sqlite3, json, datetime, os

DB_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "logs", "traffic.db")

class AlertLogger:
    def __init__(self):
        os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
        self.conn = sqlite3.connect(DB_PATH, check_same_thread=False)
        self._create_tables()
        self.packet_count = 0
        self.alert_count  = 0

    def _create_tables(self):
        cur = self.conn.cursor()
        cur.execute("""CREATE TABLE IF NOT EXISTS packets (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            type TEXT, src_ip TEXT, dst_ip TEXT,
            details TEXT, timestamp TEXT)""")
        cur.execute("""CREATE TABLE IF NOT EXISTS alerts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            alert_type TEXT, src_ip TEXT, dst_ip TEXT,
            description TEXT, extra_data TEXT, timestamp TEXT)""")
        self.conn.commit()

    def log_packet(self, entry: dict):
        cur = self.conn.cursor()
        cur.execute("INSERT INTO packets (type,src_ip,dst_ip,details,timestamp) VALUES (?,?,?,?,?)", (
            entry.get("type","UNKNOWN"), entry.get("src_ip",""), entry.get("dst_ip",""),
            json.dumps(entry), entry.get("timestamp", str(datetime.datetime.now()))))
        self.conn.commit()
        self.packet_count += 1

    def log_alert(self, alert_type, src_ip, dst_ip, description, extra_data=None):
        cur = self.conn.cursor()
        cur.execute("INSERT INTO alerts (alert_type,src_ip,dst_ip,description,extra_data,timestamp) VALUES (?,?,?,?,?,?)", (
            alert_type, src_ip, dst_ip, description,
            json.dumps(extra_data) if extra_data else "{}",
            str(datetime.datetime.now())))
        self.conn.commit()
        self.alert_count += 1
        print(f"\\n  ALERT [{alert_type}] {src_ip} -> {dst_ip}: {description}\\n")

    def get_recent_packets(self, limit=100):
        cur = self.conn.cursor()
        cur.execute("SELECT * FROM packets ORDER BY id DESC LIMIT ?", (limit,))
        return [{"id":r[0],"type":r[1],"src_ip":r[2],"dst_ip":r[3],
                 "details":json.loads(r[4]),"timestamp":r[5]} for r in cur.fetchall()]

    def get_alerts(self, limit=50):
        cur = self.conn.cursor()
        cur.execute("SELECT * FROM alerts ORDER BY id DESC LIMIT ?", (limit,))
        return [{"id":r[0],"alert_type":r[1],"src_ip":r[2],"dst_ip":r[3],
                 "description":r[4],"extra_data":json.loads(r[5]),"timestamp":r[6]}
                for r in cur.fetchall()]

    def get_stats(self):
        cur = self.conn.cursor()
        cur.execute("SELECT type, COUNT(*) FROM packets GROUP BY type")
        type_counts = dict(cur.fetchall())
        cur.execute("SELECT COUNT(*) FROM alerts")
        total_alerts = cur.fetchone()[0]
        cur.execute("SELECT COUNT(*) FROM packets")
        total_packets = cur.fetchone()[0]
        return {"total_packets": total_packets, "total_alerts": total_alerts, "by_type": type_counts}

    def print_summary(self):
        stats = self.get_stats()
        print("\\n" + "="*60)
        print("   Session Summary")
        print("="*60)
        print(f"   Total Packets : {stats[\'total_packets\']}")
        print(f"   Alerts        : {stats[\'total_alerts\']}")
        for k,v in stats["by_type"].items():
            print(f"     {k:<20} {v}")
        print(f"\\n   DB saved to: {DB_PATH}")
        print("="*60)
'''

# ─── sniffer.py ──────────────────────────────────────────────────────────────
SNIFFER = '''#!/usr/bin/env python3
from scapy.all import sniff, IP, TCP, UDP, DNS, DNSQR, DNSRR, Raw, ARP
from scapy.layers.http import HTTPRequest, HTTPResponse
import datetime, json, os, re, argparse
from logger import AlertLogger

logger = AlertLogger()

def extract_credentials(payload):
    creds = {}
    u = re.search(r\'(?:user(?:name)?|login|email|uname|uid)=([^&\\s]+)\', payload, re.I)
    p = re.search(r\'(?:pass(?:word)?|passwd|pwd|secret)=([^&\\s]+)\', payload, re.I)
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
        print(f"  [TCP ] {entry[\'src_ip\']}:{entry[\'src_port\']} -> {entry[\'dst_ip\']}:{entry[\'dst_port\']}  flags={entry[\'flags\']}")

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
    print("\\n" + "="*60)
    print("   Packet Sniffer & Traffic Analyzer")
    print(f"   Interface : {args.interface}")
    print(f"   Filter    : {args.filter or \'None (all traffic)\'}")
    print("="*60)
    print("  [*] Starting capture... Press Ctrl+C to stop\\n")
    try:
        sniff(iface=args.interface, prn=process_packet,
              count=args.count, filter=args.filter, store=False)
    except KeyboardInterrupt:
        print("\\n[*] Capture stopped.")
        logger.print_summary()

if __name__ == "__main__":
    main()
'''

# ─── dashboard.py ────────────────────────────────────────────────────────────
DASHBOARD = '''#!/usr/bin/env python3
import streamlit as st
import pandas as pd
import sqlite3, json, os, time
import plotly.express as px

DB_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "logs", "traffic.db")

st.set_page_config(page_title="Packet Analyzer", page_icon="🔍", layout="wide")

st.markdown("""<style>
.alert-box { background:#1f1108; border-left:4px solid #f85149;
             border-radius:6px; padding:12px 16px; margin:8px 0;
             font-family:monospace; font-size:13px; }
</style>""", unsafe_allow_html=True)

with st.sidebar:
    st.markdown("## Packet Analyzer")
    auto_refresh = st.checkbox("Auto Refresh (5s)", value=False)
    filter_type  = st.selectbox("Filter Protocol", ["ALL","HTTP_REQUEST","DNS_QUERY","TCP","ARP"])
    st.code("python3 sniffer.py -i wlp0s20f3", language="bash")

st.title("🔍 Network Traffic Analyzer")
st.caption("Real-time packet capture · Scapy + Streamlit")
st.divider()

if not os.path.exists(DB_PATH):
    st.warning("No database found. Start the sniffer first:")
    st.code("python3 sniffer.py -i wlp0s20f3", language="bash")
    st.stop()

conn = sqlite3.connect(DB_PATH, check_same_thread=False)

def get_stats():
    cur = conn.cursor()
    cur.execute("SELECT COUNT(*) FROM packets"); total = cur.fetchone()[0]
    cur.execute("SELECT COUNT(*) FROM alerts");  alerts = cur.fetchone()[0]
    cur.execute("SELECT type, COUNT(*) FROM packets GROUP BY type")
    return total, alerts, dict(cur.fetchall())

total, alert_count, by_type = get_stats()

c1,c2,c3,c4 = st.columns(4)
c1.metric("Total Packets", f"{total:,}")
c2.metric("Security Alerts", alert_count)
c3.metric("HTTP Requests", by_type.get("HTTP_REQUEST",0))
c4.metric("DNS Queries",   by_type.get("DNS_QUERY",0))
st.divider()

col1, col2 = st.columns(2)
with col1:
    st.subheader("Traffic by Protocol")
    if by_type:
        fig = px.pie(names=list(by_type.keys()), values=list(by_type.values()), hole=0.4,
                     color_discrete_sequence=px.colors.sequential.Plasma_r)
        fig.update_layout(paper_bgcolor="rgba(0,0,0,0)", font_color="#c9d1d9", margin=dict(t=20,b=20,l=20,r=20))
        st.plotly_chart(fig, use_container_width=True)

with col2:
    st.subheader("Top Source IPs")
    df_ip = pd.read_sql_query("SELECT src_ip, COUNT(*) as count FROM packets GROUP BY src_ip ORDER BY count DESC LIMIT 10", conn)
    if not df_ip.empty:
        fig2 = px.bar(df_ip, x="count", y="src_ip", orientation="h", color="count", color_continuous_scale="Reds")
        fig2.update_layout(paper_bgcolor="rgba(0,0,0,0)", font_color="#c9d1d9",
                           showlegend=False, margin=dict(t=20,b=20,l=20,r=20), yaxis=dict(autorange="reversed"))
        st.plotly_chart(fig2, use_container_width=True)

st.divider()
st.subheader("Security Alerts")
alerts_df = pd.read_sql_query("SELECT * FROM alerts ORDER BY id DESC", conn)
if alerts_df.empty:
    st.success("No alerts detected yet.")
else:
    for _, row in alerts_df.iterrows():
        extra = json.loads(row["extra_data"]) if row["extra_data"] else {}
        st.markdown(f\'\'\'<div class="alert-box">
            <b>{row["alert_type"]}</b> | {row["src_ip"]} -> {row["dst_ip"]} | {row["description"]}
            {"| Creds: " + str(extra) if extra else ""}<br>
            <span style="color:#6e7681;">{row["timestamp"]}</span></div>\'\'\', unsafe_allow_html=True)

st.divider()
st.subheader("Recent Packets")
df = pd.read_sql_query("SELECT timestamp, type, src_ip, dst_ip FROM packets ORDER BY id DESC LIMIT 200", conn)
if not df.empty:
    if filter_type != "ALL":
        df = df[df["type"] == filter_type]
    df.columns = ["Timestamp","Protocol","Source IP","Destination IP"]
    st.dataframe(df, use_container_width=True, height=400)
else:
    st.info("No packets yet.")

if auto_refresh:
    time.sleep(5)
    st.rerun()
'''

# ─── analyzer.py ─────────────────────────────────────────────────────────────
ANALYZER = '''#!/usr/bin/env python3
from scapy.all import rdpcap, IP, TCP, UDP, DNS, DNSQR, Raw
from scapy.layers.http import HTTPRequest
from collections import Counter
import argparse, json, sys, re

def analyze_pcap(filepath):
    print(f"\\n[*] Loading: {filepath}")
    try:
        packets = rdpcap(filepath)
    except Exception as e:
        print(f"[!] Failed: {e}"); sys.exit(1)

    print(f"[*] Total packets: {len(packets)}\\n")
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
                    u = re.search(r\'(?:user(?:name)?|login|email)=([^&\\s]+)\', payload, re.I)
                    p = re.search(r\'(?:pass(?:word)?|passwd|pwd)=([^&\\s]+)\', payload, re.I)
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
    print("\\nProtocol Distribution:")
    for p,c in proto_counter.most_common(): print(f"   {p:<10} {c:>6}")
    print("\\nTop 10 Source IPs:")
    for ip,c in ip_counter.most_common(10): print(f"   {ip:<20} {c:>6}")
    print(f"\\nDNS Queries ({len(dns_queries)}):")
    for q in list(set(dns_queries))[:20]: print(f"   -> {q}")
    print(f"\\nHTTP URLs ({len(http_urls)}):")
    for url in http_urls[:20]: print(f"   {url}")
    if credentials:
        print(f"\\nCREDENTIALS FOUND ({len(credentials)}):")
        for c in credentials: print(f"   {c[\'src\']} -> {c[\'host\']} | user={c[\'username\']} pass={c[\'password\']}")
    else:
        print("\\nNo credentials found.")
    print("="*60)

if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("-f","--file", required=True)
    args = parser.parse_args()
    analyze_pcap(args.file)
'''

# ─── Write all files ─────────────────────────────────────────────────────────
files = {
    "logger.py":    LOGGER,
    "sniffer.py":   SNIFFER,
    "dashboard.py": DASHBOARD,
    "analyzer.py":  ANALYZER,
}

for filename, content in files.items():
    path = os.path.join(BASE, filename)
    with open(path, "w") as f:
        f.write(content)
    print(f"  ✅  Created: {path}")

print(f"\n🎉 All files created in {BASE}")
print("\nNext steps:")
print("  1. python3 sniffer.py -i wlp0s20f3")
print("  2. streamlit run dashboard.py")
