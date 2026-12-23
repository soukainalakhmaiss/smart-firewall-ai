import sys
import os
sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

import streamlit as st
import pandas as pd
import matplotlib.pyplot as plt
from src.detector import IntrusionDetector
from src.blocker import load_alerts, block_ip, unblock_ip, clear_alerts, WHITELIST

st.set_page_config(page_title="Smart Firewall AI", page_icon="🛡️", layout="wide")

# --- Sidebar ---
with st.sidebar:
    st.header("⚙️ Configuration")
    threshold = st.slider("Seuil de confiance IA", 0.50, 0.99, 0.80, 0.01)
    st.caption("Les flux avec une probabilité d'attaque supérieure à ce seuil sont bloqués.")
    st.divider()
    st.subheader("Liste blanche (Whitelist)")
    for ip in sorted(WHITELIST):
        st.code(ip)
    st.divider()
    if st.button("🗑️ Effacer le journal", use_container_width=True):
        clear_alerts()
        st.rerun()

st.title("🛡️ Smart Firewall — Détection d'intrusion par IA")
st.caption("Surveillance temps réel · Random Forest · Blocage dynamique nftables · Contrôle humain")

detector = IntrusionDetector(threshold=threshold)
alerts = load_alerts()

# --- KPIs ---
col1, col2, col3, col4 = st.columns(4)
total_alerts = len(alerts)
active_blocked = sorted({a["src_ip"] for a in alerts if "BLOCKED" in a["action"]})
unblocked_count = sum(1 for a in alerts if "UNBLOCKED" in a["action"])
avg_conf = (sum(a["confidence"] for a in alerts) / total_alerts * 100) if total_alerts else 0.0

col1.metric("Alertes détectées", total_alerts)
col2.metric("IP actuellement bloquées", len(active_blocked))
col3.metric("Déblocages manuels", unblocked_count)
col4.metric("Confiance moyenne", f"{avg_conf:.1f}%")

st.divider()

# --- Simulateur de flux ---
st.subheader("Simuler un flux réseau")
c1, c2, c3, c4 = st.columns(4)
if c1.button("🚨 Port Scan", use_container_width=True):
    flux = {"dst_port": 445, "flow_duration": 0.02, "packet_count": 3, "bytes_count": 150, "avg_packet_size": 50, "syn_count": 3, "ack_count": 0, "rst_count": 2}
    is_attack, proba = detector.predict(flux)
    if is_attack:
        block_ip("192.168.100.10", 445, proba, attack_type="Port Scan")
    st.rerun()

if c2.button("🔥 DoS (SYN Flood)", use_container_width=True):
    flux = {"dst_port": 80, "flow_duration": 0.3, "packet_count": 850, "bytes_count": 51000, "avg_packet_size": 60, "syn_count": 820, "ack_count": 2, "rst_count": 5}
    is_attack, proba = detector.predict(flux)
    if is_attack:
        block_ip("192.168.100.25", 80, proba, attack_type="DoS / SYN Flood")
    st.rerun()

if c3.button("🔑 Force Brute SSH", use_container_width=True):
    flux = {"dst_port": 22, "flow_duration": 2.1, "packet_count": 70, "bytes_count": 9800, "avg_packet_size": 140, "syn_count": 18, "ack_count": 35, "rst_count": 8}
    is_attack, proba = detector.predict(flux)
    if is_attack:
        block_ip("192.168.100.42", 22, proba, attack_type="Force Brute")
    st.rerun()

if c4.button("✅ Trafic normal", use_container_width=True):
    flux = {"dst_port": 443, "flow_duration": 3.5, "packet_count": 18, "bytes_count": 14400, "avg_packet_size": 800, "syn_count": 1, "ack_count": 16, "rst_count": 0}
    is_attack, proba = detector.predict(flux)
    if not is_attack:
        st.success(f"Trafic légitime autorisé (probabilité d'attaque : {proba:.2%})")

st.divider()

# --- Graphiques + Gestion des IP ---
if alerts:
    df = pd.DataFrame(alerts)
    g1, g2 = st.columns([1.2, 1])

    with g1:
        st.subheader("Répartition par type d'attaque")
        counts = df["attack_type"].value_counts()
        st.bar_chart(counts)

    with g2:
        st.subheader("IP actuellement bloquées")
        if active_blocked:
            for ip in active_blocked:
                ip_col, btn_col = st.columns([2, 1])
                ip_col.write(f"🔴 {ip}")
                if btn_col.button("Débloquer", key=f"unblock_{ip}"):
                    unblock_ip(ip)
                    st.rerun()
        else:
            st.info("Aucune IP bloquée actuellement.")

    st.divider()
    st.subheader("Journal complet des alertes")
    st.dataframe(df, use_container_width=True)
else:
    st.info("Aucune alerte pour le moment. Utilise les boutons ci-dessus pour simuler des attaques.")
