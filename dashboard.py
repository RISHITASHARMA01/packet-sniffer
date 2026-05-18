#!/usr/bin/env python3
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
        st.markdown(f'''<div class="alert-box">
            <b>{row["alert_type"]}</b> | {row["src_ip"]} -> {row["dst_ip"]} | {row["description"]}
            {"| Creds: " + str(extra) if extra else ""}<br>
            <span style="color:#6e7681;">{row["timestamp"]}</span></div>''', unsafe_allow_html=True)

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
