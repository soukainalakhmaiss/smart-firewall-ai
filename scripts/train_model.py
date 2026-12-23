import os
import joblib
import numpy as np
import pandas as pd
import matplotlib.pyplot as plt
import seaborn as sns
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import StandardScaler
from sklearn.pipeline import Pipeline
from sklearn.ensemble import RandomForestClassifier
from sklearn.tree import DecisionTreeClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    accuracy_score,
    recall_score,
    f1_score,
    confusion_matrix,
    classification_report,
    roc_curve,
    auc,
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
    """Génère un dataset réaliste avec léger bruit pour des métriques réalistes."""
    rng = np.random.default_rng(random_state)
    n_normal = int(n_samples * 0.6)
    n_attack = n_samples - n_normal

    normal_ports = rng.choice([80, 443, 53, 22, 8080], size=n_normal, p=[0.35, 0.4, 0.15, 0.05, 0.05])
    normal_pkts = rng.integers(3, 45, size=n_normal)
    normal_avg_size = rng.uniform(70, 1200, size=n_normal)
    normal = pd.DataFrame({
        "dst_port": normal_ports,
        "flow_duration": rng.uniform(0.04, 10.0, size=n_normal),
        "packet_count": normal_pkts,
        "bytes_count": normal_pkts * normal_avg_size,
        "avg_packet_size": normal_avg_size,
        "syn_count": rng.integers(0, 4, size=n_normal),
        "ack_count": rng.integers(1, 40, size=n_normal),
        "rst_count": rng.integers(0, 3, size=n_normal),
        "label": 0,
    })

    n_scan = n_attack // 3
    n_dos = n_attack // 3
    n_brute = n_attack - n_scan - n_dos

    scan_pkts = rng.integers(1, 6, size=n_scan)
    scan_size = rng.uniform(40, 70, size=n_scan)
    portscan = pd.DataFrame({
        "dst_port": rng.integers(1, 10000, size=n_scan),
        "flow_duration": rng.uniform(0.001, 0.25, size=n_scan),
        "packet_count": scan_pkts,
        "bytes_count": scan_pkts * scan_size,
        "avg_packet_size": scan_size,
        "syn_count": rng.integers(1, 5, size=n_scan),
        "ack_count": rng.integers(0, 2, size=n_scan),
        "rst_count": rng.integers(1, 4, size=n_scan),
        "label": 1,
    })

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
    X = df[FEATURES]
    y = df["label"]
    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, random_state=42, stratify=y
    )

    print("2/4 Entraînement et comparaison des modèles...")
    models = {
        "Logistic Regression": Pipeline([
            ("scaler", StandardScaler()),
            ("clf", LogisticRegression(max_iter=1000, random_state=42)),
        ]),
        "Decision Tree": DecisionTreeClassifier(max_depth=10, random_state=42),
        "Random Forest": RandomForestClassifier(n_estimators=100, max_depth=12, random_state=42, n_jobs=-1),
    }

    results = []
    plt.figure(figsize=(6, 5))
    for name, mdl in models.items():
        mdl.fit(X_train, y_train)
        y_pred = mdl.predict(X_test)
        y_proba = mdl.predict_proba(X_test)[:, 1]
        cm = confusion_matrix(y_test, y_pred)
        tn, fp, fn, tp = cm.ravel()

        acc = accuracy_score(y_test, y_pred)
        rec = recall_score(y_test, y_pred)
        f1 = f1_score(y_test, y_pred)
        fpr_val = fp / (fp + tn)
        fpr_curve, tpr_curve, _ = roc_curve(y_test, y_proba)
        roc_auc = auc(fpr_curve, tpr_curve)

        results.append({
            "Modèle": name,
            "Accuracy": round(acc, 4),
            "Recall": round(rec, 4),
            "F1-Score": round(f1, 4),
            "Faux Positifs": round(fpr_val, 4),
            "AUC": round(roc_auc, 4),
        })
        plt.plot(fpr_curve, tpr_curve, label=f"{name} (AUC = {roc_auc:.3f})")

    plt.plot([0, 1], [0, 1], "k--", alpha=0.5)
    plt.xlabel("Taux de faux positifs")
    plt.ylabel("Taux de vrais positifs (Recall)")
    plt.title("Courbes ROC - Comparaison des modèles")
    plt.legend(loc="lower right")
    plt.tight_layout()
    plt.savefig("models/roc_comparison.png")

    results_df = pd.DataFrame(results)
    print("\n--- Comparaison des modèles ---")
    print(results_df.to_string(index=False))

    # Sauvegarde du meilleur modèle (Random Forest)
    best_model = models["Random Forest"]
    y_pred_best = best_model.predict(X_test)
    cm_best = confusion_matrix(y_test, y_pred_best)

    plt.figure(figsize=(5, 4))
    sns.heatmap(cm_best, annot=True, fmt="d", cmap="Blues", xticklabels=["Normal", "Attaque"], yticklabels=["Normal", "Attaque"])
    plt.xlabel("Prédit")
    plt.ylabel("Réel")
    plt.title("Matrice de confusion - Random Forest")
    plt.tight_layout()
    plt.savefig("models/confusion_matrix.png")

    print("\n4/4 Sauvegarde de Random Forest dans models/random_forest.pkl...")
    joblib.dump({"model": best_model, "features": FEATURES}, "models/random_forest.pkl")
    print("Terminé ! Graphiques sauvegardés dans models/.")


if __name__ == "__main__":
    main()
