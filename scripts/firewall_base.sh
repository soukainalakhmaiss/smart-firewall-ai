#!/usr/bin/env bash
set -e

echo "[*] Initialisation du pare-feu nftables (table smartfw)..."
sudo nft add table inet smartfw 2>/dev/null || true
sudo nft add set inet smartfw blacklist '{ type ipv4_addr; flags timeout; }' 2>/dev/null || true
sudo nft add chain inet smartfw forward '{ type filter hook forward priority 0; policy accept; }' 2>/dev/null || true
sudo nft flush chain inet smartfw forward
sudo nft add rule inet smartfw forward ip saddr @blacklist drop

echo "[+] Pare-feu smartfw prêt. Les IP détectées seront bloquées automatiquement."
