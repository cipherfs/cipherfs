#!/bin/bash
# CipherFS Relay Server Setup Script
# This script helps you quickly set up an iroh relay server

set -e

# Colors
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m' # No Color

echo -e "${GREEN}=== CipherFS Relay Server Setup ===${NC}"
echo ""

# Check if running as root
if [[ $EUID -eq 0 ]]; then
   echo -e "${RED}Please don't run this script as root${NC}"
   echo "Run as regular user, script will use sudo when needed"
   exit 1
fi

# Detect OS
if [[ "$OSTYPE" == "linux-gnu"* ]]; then
    OS="linux"
elif [[ "$OSTYPE" == "darwin"* ]]; then
    OS="macos"
else
    echo -e "${RED}Unsupported OS: $OSTYPE${NC}"
    exit 1
fi

echo -e "${GREEN}Detected OS: $OS${NC}"
echo ""

# Check dependencies
echo "Checking dependencies..."

if ! command -v docker &> /dev/null; then
    echo -e "${YELLOW}Docker not found. Installing...${NC}"

    if [[ "$OS" == "linux" ]]; then
        curl -fsSL https://get.docker.com -o get-docker.sh
        sudo sh get-docker.sh
        rm get-docker.sh
        sudo usermod -aG docker $USER
        echo -e "${YELLOW}Please log out and back in for group changes to take effect${NC}"
    elif [[ "$OS" == "macos" ]]; then
        echo "Please install Docker Desktop from: https://www.docker.com/products/docker-desktop"
        exit 1
    fi
fi

if ! command -v git &> /dev/null; then
    echo -e "${YELLOW}Git not found. Installing...${NC}"

    if [[ "$OS" == "linux" ]]; then
        sudo apt-get update
        sudo apt-get install -y git
    elif [[ "$OS" == "macos" ]]; then
        brew install git
    fi
fi

echo -e "${GREEN}All dependencies installed${NC}"
echo ""

# Ask for configuration
read -p "Relay domain (e.g., relay.example.com): " RELAY_DOMAIN
read -p "Relay port (default: 443): " RELAY_PORT
RELAY_PORT=${RELAY_PORT:-443}

read -p "STUN port (default: 3478): " STUN_PORT
STUN_PORT=${STUN_PORT:-3478}

read -p "Enable HTTPS with Let's Encrypt? (y/n): " ENABLE_LETSENCRYPT
ENABLE_LETSENCRYPT=${ENABLE_LETSENCRYPT:-y}

echo ""
echo -e "${GREEN}Configuration:${NC}"
echo "  Domain: $RELAY_DOMAIN"
echo "  Relay Port: $RELAY_PORT"
echo "  STUN Port: $STUN_PORT"
echo "  Let's Encrypt: $ENABLE_LETSENCRYPT"
echo ""

read -p "Continue? (y/n): " CONFIRM
if [[ "$CONFIRM" != "y" ]]; then
    echo "Aborted"
    exit 0
fi

# Create directory structure
echo ""
echo "Creating directory structure..."
mkdir -p ~/cipherfs-relay/{data,logs,config}

cd ~/cipherfs-relay

# Clone iroh repository if not exists
if [ ! -d "iroh" ]; then
    echo "Cloning iroh repository..."
    git clone https://github.com/n0-computer/iroh.git
fi

cd iroh

# Build relay Docker image
echo ""
echo -e "${YELLOW}Building relay Docker image (this may take a while)...${NC}"
docker build -t cipherfs-relay:latest -f crates/iroh-net/Dockerfile .

# Create Docker Compose file
cd ~/cipherfs-relay

cat > docker-compose.yml <<EOF
version: '3.8'

services:
  iroh-relay:
    image: cipherfs-relay:latest
    container_name: cipherfs-relay
    restart: unless-stopped

    ports:
      - "${RELAY_PORT}:443"
      - "${STUN_PORT}:3478"

    volumes:
      - ./data:/data
      - ./logs:/var/log/iroh

    environment:
      - RUST_LOG=info
      - IROH_RELAY_ADDR=${RELAY_DOMAIN}
EOF

# If Let's Encrypt enabled, configure certificates
if [[ "$ENABLE_LETSENCRYPT" == "y" ]]; then
    # Install certbot if not present
    if ! command -v certbot &> /dev/null; then
        echo ""
        echo -e "${YELLOW}Installing certbot...${NC}"

        if [[ "$OS" == "linux" ]]; then
            sudo apt-get update
            sudo apt-get install -y certbot
        elif [[ "$OS" == "macos" ]]; then
            brew install certbot
        fi
    fi

    # Get certificate
    echo ""
    echo -e "${YELLOW}Obtaining Let's Encrypt certificate...${NC}"
    sudo certbot certonly --standalone -d $RELAY_DOMAIN

    # Add certificate paths to docker-compose
    cat >> docker-compose.yml <<EOF
      - IROH_RELAY_CERT=/etc/letsencrypt/live/${RELAY_DOMAIN}/fullchain.pem
      - IROH_RELAY_KEY=/etc/letsencrypt/live/${RELAY_DOMAIN}/privkey.pem
EOF

    # Mount certificates
    sed -i '/volumes:/a\      - /etc/letsencrypt:/etc/letsencrypt:ro' docker-compose.yml

    echo ""
    echo -e "${GREEN}Certificate obtained${NC}"
fi

# Start the relay
echo ""
echo -e "${YELLOW}Starting relay server...${NC}"
docker-compose up -d

echo ""
echo -e "${GREEN}Relay server started successfully!${NC}"
echo ""
echo "Management commands:"
echo "  View logs:    docker-compose logs -f"
echo "  Stop relay:   docker-compose down"
echo "  Restart:      docker-compose restart"
echo "  Check status: docker-compose ps"
echo ""

# Get relay URL
RELAY_URL="https://${RELAY_DOMAIN}:${RELAY_PORT}"
echo "Your relay URL: ${GREEN}$RELAY_URL${NC}"
echo ""
echo "Use this URL in CipherFS configuration:"
echo ""
echo "  Rust:"
echo "    let relay_config = RelayConfig::custom_relay(\"$RELAY_URL\".to_string());"
echo "    let node = IrohNode::new_with_config(vault_path, relay_config).await?;"
echo ""
echo "  CLI:"
echo "    cipherfs config set relay.url \"$RELAY_URL\""
echo ""

# Create status check script
cat > check-relay.sh <<'EOF'
#!/bin/bash
echo "=== CipherFS Relay Status ==="
echo ""
echo "Container status:"
docker ps --filter name=cipherfs-relay
echo ""
echo "Recent logs:"
docker logs --tail 50 cipherfs-relay
echo ""
echo "Port check:"
nc -zv localhost 443 2>&1 || echo "Port 443 not responding"
nc -zv localhost 3478 2>&1 || echo "Port 3478 not responding"
echo ""
echo "Resource usage:"
docker stats cipherfs-relay --no-stream
EOF

chmod +x check-relay.sh

echo "Status check script created: ~/cipherfs-relay/check-relay.sh"
echo ""
echo -e "${GREEN}Setup complete!${NC}"
echo ""
echo "For more information, see: docs/RELAY_SETUP.md"
