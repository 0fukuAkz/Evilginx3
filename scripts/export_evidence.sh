#!/bin/bash
# Evilginx3 - Evidence Collection & Secure Export Script
# Engagement: SOW-2026-001
# AUTHORIZED USE ONLY

set -e

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m'

EVILGINX_CONFIG_DIR="$HOME/.evilginx"
EXPORT_DIR="$HOME/evilginx_evidence_$(date +%Y%m%d_%H%M%S)"
GPG_PASSPHRASE=""

echo -e "${GREEN}╔════════════════════════════════════════════════════════╗${NC}"
echo -e "${GREEN}║  Evilginx3 - Evidence Collection & Export             ║${NC}"
echo -e "${GREEN}║  Engagement: SOW-2026-001                             ║${NC}"
echo -e "${GREEN}╚════════════════════════════════════════════════════════╝${NC}"
echo ""

if [ ! -d "$EVILGINX_CONFIG_DIR" ]; then
    echo -e "${RED}[!] Evilginx config directory not found: $EVILGINX_CONFIG_DIR${NC}"
    exit 1
fi

echo -e "${GREEN}[*] Creating export directory: $EXPORT_DIR${NC}"
mkdir -p "$EXPORT_DIR"/{sessions,logs,reports}

echo -e "${GREEN}[*] Exporting captured sessions...${NC}"
if [ -d "$EVILGINX_CONFIG_DIR/sessions" ]; then
    cp -r "$EVILGINX_CONFIG_DIR/sessions/"* "$EXPORT_DIR/sessions/" 2>/dev/null || echo -e "${YELLOW}[*] No sessions found${NC}"
    SESSION_COUNT=$(ls -1 "$EXPORT_DIR/sessions/" 2>/dev/null | wc -l)
    echo -e "${GREEN}[✓] Exported $SESSION_COUNT session files${NC}"
else
    echo -e "${YELLOW}[*] No sessions directory found${NC}"
fi

echo -e "${GREEN}[*] Exporting logs...${NC}"
if [ -f "$EVILGINX_CONFIG_DIR/evilginx.log" ]; then
    cp "$EVILGINX_CONFIG_DIR/evilginx.log" "$EXPORT_DIR/logs/"
    echo -e "${GREEN}[✓] Exported evilginx.log${NC}"
fi

if [ -d "$EVILGINX_CONFIG_DIR/logs" ]; then
    cp -r "$EVILGINX_CONFIG_DIR/logs/"* "$EXPORT_DIR/logs/" 2>/dev/null || true
fi

echo -e "${GREEN}[*] Generating evidence report...${NC}"
cat > "$EXPORT_DIR/reports/evidence_summary.txt" <<EOF
Evilginx3 Evidence Export
Engagement: SOW-2026-001 (0fuku.org Red Team Assessment)
Export Date: $(date -u +"%Y-%m-%d %H:%M:%S UTC")
Operator: Akaza ZeroFUKU (onlyh3x@protonmail.com)

═══════════════════════════════════════════════════════════

CAPTURED SESSIONS:
------------------
$(ls -lh "$EXPORT_DIR/sessions/" 2>/dev/null || echo "None")

SESSION DETAILS:
----------------
$(for session in "$EXPORT_DIR/sessions/"*.json 2>/dev/null; do
    if [ -f "$session" ]; then
        echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
        echo "File: $(basename "$session")"
        echo "Size: $(du -h "$session" | cut -f1)"
        echo "Modified: $(stat -c %y "$session" 2>/dev/null || stat -f "%Sm" "$session")"
        echo ""
        echo "Preview (first 20 lines, credentials REDACTED):"
        head -20 "$session" | sed 's/"password":\s*"[^"]*"/"password": "[REDACTED]"/g' | sed 's/"username":\s*"[^"]*"/"username": "[REDACTED]"/g'
        echo ""
    fi
done)

LOG FILES:
----------
$(ls -lh "$EXPORT_DIR/logs/" 2>/dev/null || echo "None")

═══════════════════════════════════════════════════════════

EVIDENCE HANDLING REQUIREMENTS (SOW-2026-001):
-----------------------------------------------
• Encryption: All evidence encrypted at rest (AES-256)
• Storage: Secure offline storage only
• Retention: Max 7 days after final report delivery
• Access: Operator-only (Akaza ZeroFUKU)
• Destruction: Secure wipe (shred -n 10) after retention period

NEXT STEPS:
-----------
1. Review this summary for completeness
2. Encrypt the evidence archive with GPG
3. Transfer to secure offline storage
4. Delete plaintext evidence from VPS
5. Include findings in final report
6. Schedule evidence destruction after 7-day retention

═══════════════════════════════════════════════════════════

Contact: onlyh3x@protonmail.com
Classification: CONFIDENTIAL - Authorized Testing Only
EOF

echo -e "${GREEN}[✓] Evidence summary generated: $EXPORT_DIR/reports/evidence_summary.txt${NC}"

echo -e "${GREEN}[*] Creating archive...${NC}"
ARCHIVE_NAME="evilginx_evidence_$(date +%Y%m%d_%H%M%S).tar.gz"
cd "$HOME"
tar -czf "$ARCHIVE_NAME" "$(basename "$EXPORT_DIR")"
ARCHIVE_SIZE=$(du -h "$ARCHIVE_NAME" | cut -f1)
echo -e "${GREEN}[✓] Archive created: $HOME/$ARCHIVE_NAME ($ARCHIVE_SIZE)${NC}"

echo ""
echo -e "${YELLOW}[*] Encrypting evidence archive...${NC}"
read -s -p "Enter GPG passphrase for encryption: " GPG_PASSPHRASE
echo ""
read -s -p "Confirm passphrase: " GPG_PASSPHRASE_CONFIRM
echo ""

if [ "$GPG_PASSPHRASE" != "$GPG_PASSPHRASE_CONFIRM" ]; then
    echo -e "${RED}[!] Passphrases do not match${NC}"
    exit 1
fi

echo "$GPG_PASSPHRASE" | gpg --batch --yes --passphrase-fd 0 --symmetric --cipher-algo AES256 -o "$ARCHIVE_NAME.gpg" "$ARCHIVE_NAME"

if [ -f "$ARCHIVE_NAME.gpg" ]; then
    ENCRYPTED_SIZE=$(du -h "$ARCHIVE_NAME.gpg" | cut -f1)
    echo -e "${GREEN}[✓] Encrypted archive: $HOME/$ARCHIVE_NAME.gpg ($ENCRYPTED_SIZE)${NC}"
    
    # Delete plaintext archive
    shred -vfz -n 3 "$ARCHIVE_NAME"
    echo -e "${GREEN}[✓] Plaintext archive securely deleted${NC}"
else
    echo -e "${RED}[!] Encryption failed${NC}"
    exit 1
fi

echo ""
echo -e "${GREEN}╔════════════════════════════════════════════════════════╗${NC}"
echo -e "${GREEN}║  Evidence Export Complete                              ║${NC}"
echo -e "${GREEN}╚════════════════════════════════════════════════════════╝${NC}"
echo ""
echo -e "${YELLOW}Exported Evidence:${NC}"
echo -e "  Encrypted Archive: ${GREEN}$HOME/$ARCHIVE_NAME.gpg${NC}"
echo -e "  Size: ${GREEN}$ENCRYPTED_SIZE${NC}"
echo -e "  Plaintext Directory: ${GREEN}$EXPORT_DIR${NC}"
echo ""
echo -e "${YELLOW}Next Steps:${NC}"
echo ""
echo -e "1. Transfer encrypted archive to secure storage:"
echo -e "   ${GREEN}scp root@VPS_IP:~/$ARCHIVE_NAME.gpg /secure/local/path/${NC}"
echo ""
echo -e "2. Verify transfer integrity:"
echo -e "   ${GREEN}sha256sum $ARCHIVE_NAME.gpg${NC}"
echo ""
echo -e "3. Delete evidence from VPS (after successful transfer):"
echo -e "   ${GREEN}./cleanup_vps.sh${NC}"
echo ""
echo -e "4. Decrypt on secure machine when needed:"
echo -e "   ${GREEN}gpg -d $ARCHIVE_NAME.gpg | tar -xz${NC}"
echo ""
echo -e "${RED}CRITICAL SECURITY REMINDERS:${NC}"
echo -e "  • Store passphrase in password manager (1Password, Bitwarden)"
echo -e "  • Transfer ONLY to encrypted offline storage"
echo -e "  • Never commit encrypted evidence to Git/cloud"
echo -e "  • Schedule destruction 7 days after report delivery"
echo ""
