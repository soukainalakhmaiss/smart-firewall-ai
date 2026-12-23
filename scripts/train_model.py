import os
import joblib
import numpy as np
import pandas as pd
import matplotlib.pyplot as plt
import seaborn as sns
from sklearn.model_selection import train_test_split
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (
    accuracy_score,
    recall_score,
    confusion_matrix,
    classification_report,
)

FEATURES = [
    "dst_port",
    "flow_duration",
    "packet_count",
    "bytes_count",
    "avg_packet_size",
    "syn_count",
    "ack_count",
    "rst_count",
]


def generate_synthetic_data(n_samples: int = 8000, random_state: int = 42) -> pd.DataFrame:
    """Génère un dataset réaliste (normal vs scan de ports / DoS / force brute)."""
    rng = np.random.default_rng(random_state)
    n_normal = int(n_samples * 0.6)
    n_attack = n_samples - n_normal

    # Trafic normal (HTTP/HTTPS/DNS/SSH légitime)
    normal_ports = rng.choice([80, 443, 53, 22, 8080], size=n_normal, p=[0.35, 0.4, 0.15, 0.05, 0.05])
    normal_pkts = rng.integers(3, 40, size=n_normal)
    normal_avg_size = rng.uniform(80, 1200, size=n_normal)
    normal = pd.DataFrame({
        "dst_port": normal_ports,
        "flow_duration": rng.uniform(0.05, 10.0, size=n_normal),
        "packet_count": normal_pkts,
        "bytes_count": normal_pkts * normal_avg_size,
        "avg_packet_size": normal_avg_size,
        "syn_count": rng.integers(0, 3, size=n_normal),
        "ack_count": rng.integers(1, 35, size=n_normal),
        "rst_count": rng.integers(0, 2, size=n_normal),
        "label": 0,
    })

    # Trafic d'attaque (3 profils mélangés : PortScan, DoS, Brute Force)
    n_scan = n_attack // 3
    n_dos = n_attack // 3
    n_brute = n_attack - n_scan - n_dos

    # 1. Scan de ports : beaucoup de SYN/RST, petits paquets, durée très courte
    scan_pkts = rng.integers(1, 5, size=n_scan)
    scan_size = rng.uniform(40, 64, size=n_scan)
    portscan = pd.DataFrame({
        "dst_port": rng.integers(1, 10000, size=n_scan),
        "flow_duration": rng.uniform(0.001, 0.2, size=n_scan),
        "packet_count": scan_pkts,
        "bytes_count": scan_pkts * scan_size,
        "avg_packet_size": scan_size,
        "syn_count": rng.integers(1, 5, size=n_scan),
        "ack_count": np.zeros(n_scan, dtype=int),
        "rst_count": rng.integers(1, 4, size=n_scan),
        "label": 1,
    })

    # 2. DoS : énorme volume de paquets SYN en un temps très court
    dos_pkts = rng.integers(150, 1500, size=n_dos)
    dos_size = rng.uniform(40, 120, size=n_dos)
    dos = pd.DataFrame({
        "dst_port": rng.choice([80, 443, 22], size=n_dos),
        "flow_duration": rng.uniform(0.05, 1.5, size=n_dos),
        "packet_count": dos_pkts,
        "bytes_count": dos_pkts * dos_size,
        "avg_packet_size": dos_size,
        "syn_count": rng.integers(100, 1400, size=n_dos),
        "ack_count": rng.integers(0, 10, size=n_dos),
        "rst_count": rng.integers(0, 20, size=n_dos),
        "label": 1,
    })

    # 3. Force brute : tentatives répétées vers SSH/FTP/RDP
    brute_pkts = rng.integers(25, 120, size=n_brute)
    brute_size = rng.uniform(60, 250, size=n_brute)
    bruteforce = pd.DataFrame({
        "dst_port": rng.choice([21, 22, 3389], size=n_brute),
        "flow_duration": rng.uniform(0.5, 5.0, size=n_brute),
        "packet_count": brute_pkts,
        "bytes_count": brute_pkts * brute_size,
        "avg_packet_size": brute_size,
        "syn_count": rng.integers(5, 30, size=n_brute),
        "ack_count": rng.integers(10, 60, size=n_brute),
        "rst_count": rng.integers(2, 15, size=n_brute),
        "label": 1,
    })

    df = pd.concat([normal, portscan, dos, bruteforce], ignore_index=True)
    return df.sample(frac=1.0, random_state=random_state).reset_index(drop=True)


def main():
    os.makedirs("models", exist_ok=True)
    os.makedirs("logs", exist_ok=True)

    print("1/4 Génération / chargement des données...")
    df = generate_synthetic_data()
    print(f"    Dataset prêt : {len(df)} flux ({df['label'].sum()} attaques, {(df['label'] == 0).sum()} normaux)")

    X = df[FEATURES]
    y = df["label"]

    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, random_state=42, stratify=y
    )

    print("2/4 Entraînement du modèle Random Forest...")
    model = RandomForestClassifier(
        n_estimators=100,
        max_depth=12,
        random_state=42,
        n_jobs=-1,
    )
    model.fit(X_train, y_train)

    print("3/4 Évaluation sur les données de test...")
    y_pred = model.predict(X_test)
    acc = accuracy_score(y_test, y_pred)
    rec = recall_score(y_test, y_pred)
    cm = confusion_matrix(y_test, y_pred)
    tn, fp, fn, tp = cm.ravel()
    fpr = fp / (fp + tn)

    print(f"\n--- Résultats ---")
    print(f"Précision (Accuracy)   : {acc:.4f}")
    print(f"Rappel (Recall)        : {rec:.4f}")
    print(f"Taux de faux positifs  : {fpr:.4f}")
    print("\nRapport détaillé :")
    print(classification_report(y_test, y_pred, target_names=["Normal", "Attaque"]))

    # Sauvegarde de la matrice de confusion
    plt.figure(figsize=(5, 4))
    sns.heatmap(cm, annot=True, fmt="d", cmap="Blues", xticklabels=["Normal", "Attaque"], yticklabels=["Normal", "Attaque"])
    plt.xlabel("Prédit")
    plt.ylabel("Réel")
    plt.title("Matrice de confusion - Smart Firewall AI")
    plt.tight_layout()
    plt.savefig("models/confusion_matrix.png")

    print("4/4 Sauvegarde du modèle...")
    joblib.dump({"model": model, "features": FEATURES}, "models/random_forest.pkl")
    print("Modèle sauvegardé dans models/random_forest.pkl")


if __name__ == "__main__":
    main()
