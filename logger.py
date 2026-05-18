#!/usr/bin/env python3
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
        print(f"\n  ALERT [{alert_type}] {src_ip} -> {dst_ip}: {description}\n")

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
        print("\n" + "="*60)
        print("   Session Summary")
        print("="*60)
        print(f"   Total Packets : {stats['total_packets']}")
        print(f"   Alerts        : {stats['total_alerts']}")
        for k,v in stats["by_type"].items():
            print(f"     {k:<20} {v}")
        print(f"\n   DB saved to: {DB_PATH}")
        print("="*60)
