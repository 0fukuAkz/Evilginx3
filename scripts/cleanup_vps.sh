#!/bin/bash
# Evilginx3 - Infrastructure Cleanup & Decommission Script
# Engagement: SOW-2026-001
# AUTHORIZED USE ONLY - Run at engagement close

set -e

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m'

EVILGINX_DIR="/opt/evilginx"
CONFIG_DIR="$HOME/.evilginx"

echo -e "${RED}╔════════════════════════════════════════════════════════╗${NC}"
echo -e "${RED}║  WARNING: Infrastructure Cleanup & Decommission        ║${NC}"
echo -e "${RED}║  This will PERMANENTLY DELETE all Evilginx data        ║${NC}"
echo -e "${RED}╚════════════════════════════════════════════════════════╝${NC}"
echo ""
echo -e "${YELLOW}This script will:${NC}"
echo -e "  1. Stop Evilginx service"
echo -e "  2. Securely wipe all session data"
echo -e "  3. Delete logs and configuration"
echo -e "  4. Remove Evilginx binaries"
echo -e "  5. Clean firewall rules"
echo ""
echo -e "${RED}Have you exported all evidence? (see export_evidence.sh)${NC}"
read -p "Type 'DELETE EVERYTHING' to confirm: " CONFIRM

if [ "$CONFIRM" != "DELETE EVERYTHING" ]; then
    echo -e "${YELLOW}[*] Cleanup cancelled${NC}"
    exit 0
fi

echo ""
echo -e "${GREEN}[1/7] Stopping Evilginx service...${NC}"
if systemctl is-active --quiet evilginx; then
    systemctl stop evilginx
    systemctl disable evilginx
    echo -e "${GREEN}[✓] Evilginx service stopped and disabled${NC}"
else
    echo -e "${YELLOW}[*] Evilginx service not running${NC}"
fi

# Kill any running evilginx processes
pkill -9 evilginx 2>/dev/null || echo -e "${YELLOW}[*] No running evilginx processes${NC}"

echo -e "${GREEN}[2/7] Securely wiping session data...${NC}"
if [ -d "$CONFIG_DIR/sessions" ]; then
    for file in "$CONFIG_DIR/sessions"/*; do
        if [ -f "$file" ]; then
            shred -vfz -n 10 "$file"
        fi
    done
    rm -rf "$CONFIG_DIR/sessions"
    echo -e "${GREEN}[✓] Sessions securely deleted${NC}"
else
    echo -e "${YELLOW}[*] No sessions directory found${NC}"
fi

echo -e "${GREEN}[3/7] Securely wiping logs...${NC}"
if [ -d "$CONFIG_DIR/logs" ]; then
    for file in "$CONFIG_DIR/logs"/*; do
        if [ -f "$file" ]; then
            shred -vfz -n 10 "$file"
        fi
    done
    rm -rf "$CONFIG_DIR/logs"
fi

if [ -f "$CONFIG_DIR/evilginx.log" ]; then
    shred -vfz -n 10 "$CONFIG_DIR/evilginx.log"
fi
echo -e "${GREEN}[✓] Logs securely deleted${NC}"

echo -e "${GREEN}[4/7] Deleting configuration and certificates...${NC}"
if [ -d "$CONFIG_DIR" ]; then
    # Wipe license key
    if [ -f "$CONFIG_DIR/license.key" ]; then
        shred -vfz -n 10 "$CONFIG_DIR/license.key"
    fi
    
    # Wipe database
    if [ -f "$CONFIG_DIR/data.db" ]; then
        shred -vfz -n 10 "$CONFIG_DIR/data.db"
    fi
    
    # Remove entire config directory
    rm -rf "$CONFIG_DIR"
    echo -e "${GREEN}[✓] Configuration deleted${NC}"
fi

echo -e "${GREEN}[5/7] Removing Evilginx binaries and phishlets...${NC}"
if [ -d "$EVILGINX_DIR" ]; then
    # Wipe binary
    if [ -f "$EVILGINX_DIR/evilginx" ]; then
        shred -vfz -n 10 "$EVILGINX_DIR/evilginx"
    fi
    
    # Remove entire directory
    rm -rf "$EVILGINX_DIR"
    echo -e "${GREEN}[✓] Evilginx binaries deleted${NC}"
fi

# Remove systemd service
if [ -f "/etc/systemd/system/evilginx.service" ]; then
    rm /etc/systemd/system/evilginx.service
    systemctl daemon-reload
    echo -e "${GREEN}[✓] Systemd service removed${NC}"
fi

echo -e "${GREEN}[6/7] Cleaning firewall rules...${NC}"
# Reset UFW to remove Evilginx-specific rules
echo -e "${YELLOW}[*] Current UFW status:${NC}"
ufw status numbered

echo ""
read -p "Remove Evilginx firewall rules (ports 80, 443, 53)? (yes/no): " CLEAN_FW
if [ "$CLEAN_FW" == "yes" ]; then
    ufw delete allow 80/tcp 2>/dev/null || true
    ufw delete allow 443/tcp 2>/dev/null || true
    ufw delete allow 53/udp 2>/dev/null || true
    echo -e "${GREEN}[✓] Firewall rules removed${NC}"
else
    echo -e "${YELLOW}[*] Firewall rules preserved${NC}"
fi

echo -e "${GREEN}[7/7] Final verification...${NC}"
echo ""
echo -e "${YELLOW}Remaining Evilginx artifacts:${NC}"
find / -name "*evilginx*" 2>/dev/null || echo -e "${GREEN}[✓] No artifacts found${NC}"

echo ""
echo -e "${GREEN}╔════════════════════════════════════════════════════════╗${NC}"
echo -e "${GREEN}║  Cleanup Complete                                      ║${NC}"
echo -e "${GREEN}╚════════════════════════════════════════════════════════╝${NC}"
echo ""
echo -e "${YELLOW}Infrastructure Status:${NC}"
echo -e "  • Evilginx service: ${GREEN}STOPPED${NC}"
echo -e "  • Session data: ${GREEN}WIPED${NC}"
echo -e "  • Logs: ${GREEN}WIPED${NC}"
echo -e "  • Configuration: ${GREEN}DELETED${NC}"
echo -e "  • Binaries: ${GREEN}REMOVED${NC}"
echo ""
echo -e "${YELLOW}Remaining cleanup tasks:${NC}"
echo ""
echo -e "1. ${RED}Delete DNS records at domain registrar:${NC}"
echo -e "   • Remove A record for phishing domain"
echo -e "   • Remove wildcard (*.) A record"
echo -e "   • Remove NS delegation"
echo ""
echo -e "2. ${RED}Destroy VPS instance:${NC}"
echo -e "   • DigitalOcean: Delete droplet"
echo -e "   • AWS EC2: Terminate instance + delete EBS volumes"
echo -e "   • Linode/Vultr: Delete instance"
echo ""
echo -e "3. ${RED}Domain disposal:${NC}"
echo -e "   • Let domain expire (no renewal), OR"
echo -e "   • Transfer to security research sinkhole, OR"
echo -e "   • Request immediate deletion at registrar"
echo ""
echo -e "4. ${RED}Final evidence handling:${NC}"
echo -e "   • Confirm encrypted evidence is in secure storage"
echo -e "   • Schedule destruction 7 days after report delivery"
echo -e "   • Update engagement log with decommission date"
echo ""
echo -e "${GREEN}Per SOW-2026-001: Infrastructure decommission within 7 days of engagement close (2026-12-31)${NC}"
echo ""
