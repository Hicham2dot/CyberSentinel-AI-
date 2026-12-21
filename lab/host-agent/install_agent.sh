#!/bin/bash
# Installe le host agent sur la VM victim-linux (à lancer sur la VM : sudo bash install_agent.sh).
# Prérequis : les dossiers host-agent/ et lab/host-agent/ copiés dans le dossier courant (voir docs/lab.md).
set -e

AGENT_DIR=/opt/cybersentinel-agent
ENV_FILE=/etc/cybersentinel/agent.env

echo "1) Paquets système"
apt-get install -y python3-venv iptables

echo "2) Code du host agent dans $AGENT_DIR"
mkdir -p "$AGENT_DIR"
cp host-agent/host_agent.py host-agent/order_checks.py "$AGENT_DIR/"
python3 -m venv "$AGENT_DIR/venv"
"$AGENT_DIR/venv/bin/pip" install --quiet fastapi uvicorn python-dotenv pydantic

echo "3) Configuration dans $ENV_FILE"
# Le secret est demandé au clavier (copié depuis le .env du portable) : il n'est jamais écrit dans un script
read -r -s -p "Colle HOST_AGENT_SECRET (rien ne s'affiche) : " secret
echo
if [ ${#secret} -ne 64 ]; then
    echo "Le secret doit faire 64 caractères." >&2
    exit 1
fi
mkdir -p /etc/cybersentinel
cat > "$ENV_FILE" <<CONF
HOST_AGENT_SECRET=$secret
# Ne jamais bloquer le SOC (le portable) ni la VM elle-même
HOST_AGENT_PROTECTED_IPS=192.168.56.1,192.168.56.104
HOST_AGENT_MODE=real
CONF
chmod 600 "$ENV_FILE"

echo "4) Service systemd"
cp lab/host-agent/cybersentinel-agent.service /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now cybersentinel-agent
systemctl --no-pager status cybersentinel-agent | head -5
