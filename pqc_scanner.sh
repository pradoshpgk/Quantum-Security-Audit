cat > pqc_scanner.sh << 'BASHEOF'
set -e
REPORT_DIR="./reports"
REPORT="$REPORT_DIR/pqc_findings_$(date +%Y%m%d_%H%M%S).txt"

# Create reports directory
mkdir -p "$REPORT_DIR"

# Color codes
RED='\033[0;31m'
YELLOW='\033[1;33m'
GREEN='\033[0;32m'
BLUE='\033[0;34m'
NC='\033[0m'

# Header
echo -e "${BLUE}========================================${NC}" | tee $REPORT
echo -e "${BLUE}PQC VULNERABILITY SCANNER${NC}" | tee -a $REPORT
echo -e "${BLUE}Post-Quantum Cryptography Assessment${NC}" | tee -a $REPORT
echo -e "${BLUE}========================================${NC}" | tee -a $REPORT
echo "Scan Date: $(date)" | tee -a $REPORT
echo "" | tee -a $REPORT

# PART 1: SSL/TLS CERTIFICATE SCANNING
echo -e "${BLUE}[PHASE 1] SSL/TLS CERTIFICATE SCANNING${NC}" | tee -a $REPORT
echo "---" | tee -a $REPORT

# Read domains from file or use defaults
if [ -f "domains.txt" ]; then
    DOMAINS=$(cat domains.txt)
else
    DOMAINS="google.com github.com example.com"
fi

CERT_VULNERABLE=0
CERT_TOTAL=0

for domain in $DOMAINS; do
    echo -e "\nChecking: $domain" | tee -a $REPORT
    
    # Test port connectivity
    if timeout 5 bash -c "cat < /dev/null > /dev/tcp/$domain/443" 2>/dev/null; then
        CERT_TOTAL=$((CERT_TOTAL + 1))
        
        # Extract certificate
        CERT_OUTPUT=$(echo | openssl s_client -connect $domain:443 -servername $domain 2>/dev/null | \
                     openssl x509 -noout -text 2>/dev/null)
        
        if [ $? -eq 0 ]; then
            # Extract key algorithm
            KEY_ALGO=$(echo "$CERT_OUTPUT" | grep "Public Key Algorithm" | head -1)
            KEY_SIZE=$(echo "$CERT_OUTPUT" | grep "Public-Key:" | head -1)
            SIG_ALGO=$(echo "$CERT_OUTPUT" | grep "Signature Algorithm" | head -1)
            
            echo "  Algorithm: $KEY_ALGO" | tee -a $REPORT
            echo "  Key Size: $KEY_SIZE" | tee -a $REPORT
            echo "  Signature: $SIG_ALGO" | tee -a $REPORT
            
            # Risk Assessment
            if echo "$KEY_ALGO" | grep -qi "rsaEncryption"; then
                echo -e "  ${RED}[!] VULNERABLE: RSA Encryption${NC}" | tee -a $REPORT
                echo "      Status: QUANTUM-VULNERABLE" | tee -a $REPORT
                echo "      Migration Path: CRYSTALS-Kyber (FIPS 203)" | tee -a $REPORT
                CERT_VULNERABLE=$((CERT_VULNERABLE + 1))
                
            elif echo "$KEY_ALGO" | grep -qi "id-ecPublicKey"; then
                echo -e "  ${RED}[!] VULNERABLE: Elliptic Curve (ECDSA)${NC}" | tee -a $REPORT
                echo "      Status: QUANTUM-VULNERABLE" | tee -a $REPORT
                echo "      Migration Path: CRYSTALS-Dilithium (FIPS 204)" | tee -a $REPORT
                CERT_VULNERABLE=$((CERT_VULNERABLE + 1))
                
            else
                echo -e "  ${YELLOW}[?] UNKNOWN ALGORITHM${NC}" | tee -a $REPORT
            fi
            
            # Check expiration
            EXPIRY_DATE=$(echo | openssl s_client -connect $domain:443 -servername $domain 2>/dev/null | \
                         openssl x509 -noout -enddate 2>/dev/null | cut -d'=' -f2)
            
            if [ ! -z "$EXPIRY_DATE" ]; then
                DAYS_LEFT=$(( ($(date -d "$EXPIRY_DATE" +%s) - $(date +%s)) / 86400 ))
                if [ $DAYS_LEFT -lt 90 ]; then
                    echo -e "  ${RED}[!] URGENT: Certificate expires in $DAYS_LEFT days${NC}" | tee -a $REPORT
                elif [ $DAYS_LEFT -lt 180 ]; then
                    echo -e "  ${YELLOW}[!] Certificate expires in $DAYS_LEFT days${NC}" | tee -a $REPORT
                else
                    echo -e "  ${GREEN}[✓] Certificate valid for $DAYS_LEFT days${NC}" | tee -a $REPORT
                fi
            fi
        else
            echo -e "  ${RED}[!] Failed to retrieve certificate${NC}" | tee -a $REPORT
        fi
    else
        echo -e "  ${RED}[!] Port 443 not accessible${NC}" | tee -a $REPORT
    fi
done
echo "" | tee -a $REPORT
echo "SSL Certificate Summary:" | tee -a $REPORT
echo "  Total scanned: $CERT_TOTAL" | tee -a $REPORT
echo "  Quantum-vulnerable: $CERT_VULNERABLE" | tee -a $REPORT


# PART 2: SSH KEY SCANNING
echo -e "\n${BLUE}[PHASE 2] SSH KEY SCANNING${NC}" | tee -a $REPORT
echo "---" | tee -a $REPORT

SSH_VULNERABLE=0
SSH_TOTAL=0

# Scan user directories
for USER_HOME in /root /home/*; do
    if [ -d "$USER_HOME/.ssh" ]; then
        USERNAME=$(basename "$USER_HOME")
        echo -e "\nUser: $USERNAME" | tee -a $REPORT
        
        # Find all public keys
        for KEYFILE in "$USER_HOME"/.ssh/*.pub 2>/dev/null; do
            if [ -f "$KEYFILE" ]; then
                SSH_TOTAL=$((SSH_TOTAL + 1))
                
                KEY_INFO=$(ssh-keygen -l -f "$KEYFILE" 2>/dev/null)
                KEY_TYPE=$(echo "$KEY_INFO" | awk '{print $NF}' | tr -d '()')
                KEY_BITS=$(echo "$KEY_INFO" | awk '{print $1}')
                
                echo "  Key: $(basename $KEYFILE)" | tee -a $REPORT
                echo "    Type: $KEY_TYPE" | tee -a $REPORT
                echo "    Bits: $KEY_BITS" | tee -a $REPORT
                
                case $KEY_TYPE in
                    RSA)
                        echo -e "    ${RED}[!] VULNERABLE: RSA${NC}" | tee -a $REPORT
                        echo "        Status: QUANTUM-VULNERABLE" | tee -a $REPORT
                        echo "        Action: Generate new PQC-compatible key" | tee -a $REPORT
                        SSH_VULNERABLE=$((SSH_VULNERABLE + 1))
                        ;;
                    ECDSA)
                        echo -e "    ${RED}[!] VULNERABLE: ECDSA${NC}" | tee -a $REPORT
                        echo "        Status: QUANTUM-VULNERABLE" | tee -a $REPORT
                        echo "        Action: Transition to post-quantum when available" | tee -a $REPORT
                        SSH_VULNERABLE=$((SSH_VULNERABLE + 1))
                        ;;
                    ED25519)
                        echo -e "    ${RED}[!] VULNERABLE: Ed25519${NC}" | tee -a $REPORT
                        echo "        Status: QUANTUM-VULNERABLE" | tee -a $REPORT
                        SSH_VULNERABLE=$((SSH_VULNERABLE + 1))
                        ;;
                    *)
                        echo -e "    ${YELLOW}[?] UNKNOWN: $KEY_TYPE${NC}" | tee -a $REPORT
                        ;;
                esac
            fi
        done
    fi
done
echo "" | tee -a $REPORT
echo "SSH Key Summary:" | tee -a $REPORT
echo "  Total scanned: $SSH_TOTAL" | tee -a $REPORT
echo "  Quantum-vulnerable: $SSH_VULNERABLE" | tee -a $REPORT


# PART 3: RISK ASSESSMENT & RECOMMENDATIONS
echo -e "\n${BLUE}[PHASE 3] RISK ASSESSMENT & RECOMMENDATIONS${NC}" | tee -a $REPORT
echo "---" | tee -a $REPORT

TOTAL_VULNERABLE=$((CERT_VULNERABLE + SSH_VULNERABLE))

cat >> $REPORT << 'EOF'

IMMEDIATE ACTIONS (0-3 months):
==============================
1. Complete cryptographic inventory (COMPLETED)
2. Prioritize high-value data systems
3. Begin testing NIST PQC algorithms
4. Establish PQC governance committee

SHORT-TERM (3-12 months):
========================
1. Test CRYSTALS-Kyber implementation
2. Deploy hybrid classical+PQC certificates
3. Update SSH infrastructure
4. Document PQC roadmap

MEDIUM-TERM (12-36 months):
==========================
1. Full migration to PQC-only systems
2. Retire all RSA/ECDSA keys
3. Re-encrypt historical data
4. Achieve PQC compliance certification

RECOMMENDED NIST ALGORITHMS:
===========================
Key Exchange: CRYSTALS-Kyber (FIPS 203)
Digital Signatures: CRYSTALS-Dilithium (FIPS 204)
Alternative: SPHINCS+ (FIPS 205)
EOF
echo "" | tee -a $REPORT

# PART 4: FINAL SUMMARY
echo -e "\n${BLUE}[SUMMARY]${NC}" | tee -a $REPORT
echo "---" | tee -a $REPORT
echo "" | tee -a $REPORT
echo "SCAN RESULTS:" | tee -a $REPORT
echo "  SSL Certificates: $CERT_TOTAL scanned, $CERT_VULNERABLE vulnerable" | tee -a $REPORT
echo "  SSH Keys: $SSH_TOTAL scanned, $SSH_VULNERABLE vulnerable" | tee -a $REPORT
echo "  TOTAL VULNERABLE ASSETS: $TOTAL_VULNERABLE" | tee -a $REPORT

echo "" | tee -a $REPORT
echo "RISK LEVEL: $(if [ $TOTAL_VULNERABLE -gt 5 ]; then echo 'HIGH'; elif [ $TOTAL_VULNERABLE -gt 0 ]; then echo 'MEDIUM'; else echo 'LOW'; fi)" | tee -a $REPORT

echo "" | tee -a $REPORT
echo "NEXT STEPS:" | tee -a $REPORT
echo "1. Review this report with security team" | tee -a $REPORT
echo "2. Prioritize quantum-vulnerable assets" | tee -a $REPORT
echo "3. Begin PQC transition planning" | tee -a $REPORT
echo "4. Schedule follow-up scan in 30 days" | tee -a $REPORT

echo "" | tee -a $REPORT
echo -e "${BLUE}========================================${NC}" | tee -a $REPORT
echo "Report generated: $(date)" | tee -a $REPORT
echo "Report location: $REPORT" | tee -a $REPORT
echo -e "${BLUE}========================================${NC}" | tee -a $REPORT

# Display summary to console
echo ""
echo -e "${GREEN}✓ Scan complete!${NC}"
echo "Report saved to: $REPORT"
echo ""
BASHEOF
