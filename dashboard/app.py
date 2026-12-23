import sys
import os
sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

import streamlit as st
import pandas as pd
from src.detector import IntrusionDetector
from src.blocker import load_alerts, block_ip

st.set_page_config(page_title="Smart Firewall AI", page_icon="🛡️", layout="wide")

st.title("🛡️ Smart Firewall — Détection d'intrusion par IA")
st.caption("Surveillance temps réel, classification Random Forest et blocage dynamique nftables")

detector = IntrusionDetector()
alerts = load_alerts()

# --- KPIs ---
col1, col2, col3 = st.columns(3)
total_alerts = len(alerts)
blocked_ips = len({a["src_ip"] for a in alerts if "BLOCKED" in a["action"]})
avg_conf = (sum(a["confidence"] for a in alerts) / total_alerts * 100) if total_alerts else 0.0

col1.metric("Alertes détectées", total_alerts)
col2.metric("IP bloquées uniques", blocked_ips)
col3.metric("Confiance moyenne", f"{avg_conf:.1f}%")

st.divider()

# --- Simulateur rapide (pratique pour tester sous Windows / démo) ---
st.subheader("Simuler un flux réseau")
c1, c2, c3 = st.columns(3)
if c1.button("🚨 Simuler un Port Scan"):
    flux = {"dst_port": 445, "flow_duration": 0.02, "packet_count": 3, "bytes_count": 150, "avg_packet_size": 50, "syn_count": 3, "ack_count": 0, "rst_count": 2}
    is_attack, proba = detector.predict(flux)
    if is_attack:
        block_ip("192.168.100.10", 445, proba, attack_type="Port Scan")
    st.rerun()

if c2.button("🔥 Simuler un DoS (SYN Flood)"):
    flux = {"dst_port": 80, "flow_duration": 0.3, "packet_count": 850, "bytes_count": 51000, "avg_packet_size": 60, "syn_count": 820, "ack_count": 2, "rst_count": 5}
    is_attack, proba = detector.predict(flux)
    if is_attack:
        block_ip("192.168.100.25", 80, proba, attack_type="DoS / SYN Flood")
    st.rerun()

if c3.button("✅ Simuler un trafic normal"):
    flux = {"dst_port": 443, "flow_duration": 3.5, "packet_count": 18, "bytes_count": 14400, "avg_packet_size": 800, "syn_count": 1, "ack_count": 16, "rst_count": 0}
    is_attack, proba = detector.predict(flux)
    if not is_attack:
        st.success(f"Trafic légitime autorisé (probabilité d'attaque : {proba:.2%})")

st.divider()

# --- Journal des alertes ---
st.subheader("Journal des alertes et IP bloquées")
if alerts:
    df = pd.DataFrame(alerts)
    st.dataframe(df, use_container_width=True)
else:
    st.info("Aucune alerte pour le moment. Utilise les boutons ci-dessus pour tester la détection.")
