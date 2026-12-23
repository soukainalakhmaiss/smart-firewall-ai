import json
import os
import platform
import subprocess
from datetime import datetime

ALERTS_FILE = "logs/alerts.json"
WHITELIST = {"127.0.0.1", "10.0.0.1", "192.168.100.1"}


def load_alerts() -> list[dict]:
    if not os.path.exists(ALERTS_FILE) or os.path.getsize(ALERTS_FILE) == 0:
        return []
    with open(ALERTS_FILE, "r", encoding="utf-8") as f:
        try:
            return json.load(f)
        except json.JSONDecodeError:
            return []


def save_alerts(alerts: list[dict]):
    os.makedirs("logs", exist_ok=True)
    with open(ALERTS_FILE, "w", encoding="utf-8") as f:
        json.dump(alerts[:500], f, indent=2, ensure_ascii=False)


def save_alert(src_ip: str, dst_port: int, confidence: float, action: str, attack_type: str = "Anomalie"):
    alerts = load_alerts()
    alerts.insert(0, {
        "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "src_ip": src_ip,
        "dst_port": dst_port,
        "confidence": round(confidence, 4),
        "attack_type": attack_type,
        "action": action,
    })
    save_alerts(alerts)


def block_ip(src_ip: str, dst_port: int, confidence: float, timeout: str = "10m", attack_type: str = "Anomalie") -> str:
    if src_ip in WHITELIST:
        save_alert(src_ip, dst_port, confidence, "WHITELISTED", attack_type)
        return "WHITELISTED"

    if platform.system() == "Linux":
        try:
            subprocess.run(
                ["sudo", "nft", "add", "element", "inet", "smartfw", "blacklist", f"{{ {src_ip} timeout {timeout} }}"],
                check=True,
                capture_output=True,
                text=True,
            )
            action = "BLOCKED (nftables)"
        except subprocess.CalledProcessError:
            action = "ERROR (nftables)"
    else:
        action = "BLOCKED (simulation)"

    save_alert(src_ip, dst_port, confidence, action, attack_type)
    return action


def unblock_ip(src_ip: str) -> bool:
    if platform.system() == "Linux":
        subprocess.run(
            ["sudo", "nft", "delete", "element", "inet", "smartfw", "blacklist", f"{{ {src_ip} }}"],
            capture_output=True,
            text=True,
        )
    alerts = load_alerts()
    for a in alerts:
        if a["src_ip"] == src_ip and "BLOCKED" in a["action"]:
            a["action"] = "UNBLOCKED (manuel)"
    save_alerts(alerts)
    return True


def clear_alerts():
    save_alerts([])
