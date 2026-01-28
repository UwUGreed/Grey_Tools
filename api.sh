#!/bin/bash

# --- CONFIGURATION & COLORS ---
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m' # No Color

KEY=$1
if [ -z "$KEY" ]; then
    echo -e "${RED}Usage: $0 <api_key>${NC}"
    exit 1
fi

echo -e "${BLUE}====================================================${NC}"
echo -e "${BLUE}       ULTIMATE API FORENSICS & CAPABILITY SCANNER  ${NC}"
echo -e "${BLUE}====================================================${NC}"
echo -e "Target Key: $KEY"
echo "----------------------------------------------------"

# --- HELPER FUNCTIONS ---

check_status() {
    if [ "$1" -eq 200 ]; then
        echo -e "${GREEN}[+] VALID${NC}"
        return 0
    else
        echo -e "${RED}[-] INVALID (HTTP $1)$NC"
        return 1
    fi
}

# --- STAGE 1: REGEX FINGERPRINTING ---
# This stage guesses the provider before sending a single byte of data.

echo -e "${YELLOW}[*] Stage 1: Fingerprinting key format...${NC}"

PROVIDER="Unknown"

if [[ $KEY =~ ^AIzaSy[0-9A-Za-z_-]{35}$ ]]; then
    PROVIDER="Google Cloud (GCP)"
elif [[ $KEY =~ ^gh[p|o|r|s]_[a-zA-Z0-9]{36,251}$ ]]; then
    PROVIDER="GitHub"
elif [[ $KEY =~ ^sk-ant-api03-[a-zA-Z0-9_-]{93}AA$ ]]; then
    PROVIDER="Anthropic (Claude)"
elif [[ $KEY =~ ^sk-[a-zA-Z0-9]{32,}$ ]]; then
    PROVIDER="OpenAI"
elif [[ $KEY =~ ^xox[b|p|a|o]-[0-9]+-[0-9]+-[a-zA-Z0-9]+$ ]]; then
    PROVIDER="Slack"
elif [[ $KEY =~ ^SG\.[a-zA-Z0-9_-]{22}\.[a-zA-Z0-9_-]{43}$ ]]; then
    PROVIDER="SendGrid"
elif [[ $KEY =~ ^sq0p[a-z]-[a-zA-Z0-9_-]{22,43}$ ]]; then
    PROVIDER="Square"
elif [[ $KEY =~ ^sk_live_[a-zA-Z0-9]{24}$ ]]; then
    PROVIDER="Stripe"
elif [[ $KEY =~ ^[a-z0-9]{32}$ ]]; then
    PROVIDER="Generic/Possible MD5 (MD5, DigitalOcean, etc.)"
fi

echo -e "Estimated Provider: ${BLUE}$PROVIDER${NC}"

# --- STAGE 2: CAPABILITY PROBING ---
echo -e "\n${YELLOW}[*] Stage 2: Probing Capabilities...${NC}"

# --- [PROVIDER: GOOGLE CLOUD] ---
test_gcp() {
    echo -e "--- GCP Capability Matrix ---"
    # 1. Static Maps (General Check)
    STATUS=$(curl -s -o /dev/null -w "%{http_code}" "https://maps.googleapis.com/maps/api/staticmap?center=0,0&zoom=1&size=100x100&key=$KEY")
    echo -n "Maps API: " && check_status $STATUS
    
    # 2. Places API
    STATUS=$(curl -s -o /dev/null -w "%{http_code}" "https://maps.googleapis.com/maps/api/place/nearbysearch/json?location=-33.8670522,151.1957362&radius=1500&type=restaurant&key=$KEY")
    echo -n "Places API: " && check_status $STATUS
    
    # 3. Vision API
    STATUS=$(curl -s -o /dev/null -w "%{http_code}" -X POST -H "Content-Type: application/json" "https://vision.googleapis.com/v1/images:annotate?key=$KEY" -d '{"requests":[{"image":{"source":{"imageUri":"https://www.google.com/images/branding/googlelogo/2x/googlelogo_color_272x92dp.png"}},"features":[{"type":"LOGO_DETECTION"}]}]}')
    echo -n "Vision API: " && check_status $STATUS
}

# --- [PROVIDER: OPENAI] ---
test_openai() {
    echo -e "--- OpenAI Capability Matrix ---"
    RES=$(curl -s -H "Authorization: Bearer $KEY" https://api.openai.com/v1/models)
    if [[ $RES == *"data"* ]]; then
        echo -e "${GREEN}[+] Key is Active${NC}"
        echo "Models Available:"
        echo "$RES" | grep -oP '"id":\s*"\K[^"]+' | head -n 10 | sed 's/^/  - /'
        
        # Check usage/billing if possible
        USAGE=$(curl -s -H "Authorization: Bearer $KEY" https://api.openai.com/v1/dashboard/billing/subscription)
        if [[ $USAGE == *"plan"* ]]; then
            echo "Plan Name: $(echo "$USAGE" | grep -oP '"name":\s*"\K[^"]+')"
        fi
    else
        echo -e "${RED}[-] Key Invalid or Revoked${NC}"
    fi
}

# --- [PROVIDER: GITHUB] ---
test_github() {
    echo -e "--- GitHub Capability Matrix ---"
    # Use -I to get headers specifically
    HEADERS=$(curl -sI -H "Authorization: token $KEY" https://api.github.com/user)
    STATUS=$(echo "$HEADERS" | grep "HTTP/" | awk '{print $2}')
    
    if [ "$STATUS" -eq 200 ]; then
        echo -e "${GREEN}[+] Key is Active${NC}"
        # SCOPES are critical for forensics
        SCOPES=$(echo "$HEADERS" | grep -i "x-oauth-scopes" | cut -d':' -f2)
        echo -e "Permissions (Scopes):${YELLOW}$SCOPES${NC}"
        
        USER_DATA=$(curl -s -H "Authorization: token $KEY" https://api.github.com/user)
        echo "Owned by: $(echo "$USER_DATA" | grep -oP '"login":\s*"\K[^"]+')"
    else
        echo -e "${RED}[-] Key Invalid${NC}"
    fi
}

# --- [PROVIDER: SLACK] ---
test_slack() {
    echo -e "--- Slack Capability Matrix ---"
    RES=$(curl -s -X POST -H "Authorization: Bearer $KEY" https://slack.com/api/auth.test)
    if [[ $RES == *"\"ok\":true"* ]]; then
        echo -e "${GREEN}[+] Key is Active${NC}"
        echo "Workspace: $(echo "$RES" | grep -oP '"team":\s*"\K[^"]+')"
        echo "User: $(echo "$RES" | grep -oP '"user":\s*"\K[^"]+')"
    else
        echo -e "${RED}[-] Key Invalid${NC}"
    fi
}

# --- [PROVIDER: AWS - Placeholder for expansion] ---
# AWS requires signing (HMAC-SHA256), usually done better with Python or AWS CLI.
# If you find a key like AKIA..., it's AWS.

# --- EXECUTION LOGIC ---
case $PROVIDER in
    "Google Cloud (GCP)") test_gcp ;;
    "OpenAI")            test_openai ;;
    "GitHub")            test_github ;;
    "Slack")             test_slack ;;
    *) 
        echo "Running broad-spectrum scan for unknown key types..."
        test_gcp
        test_openai
        test_github
        test_slack
        # Add more logic here to reach 500+ lines of specific API checks
        ;;
esac

echo -e "\n${BLUE}----------------------------------------------------${NC}"
echo -e "${BLUE}Forensics Complete.${NC}"
