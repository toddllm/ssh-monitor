#!/bin/bash

# SSH Monitor Installation Script
# Installs SSH monitoring system as production service

set -e

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m' # No Color

# Configuration
INSTALL_DIR="/opt/ssh-monitor"
SERVICE_USER="ssh-monitor"
BINARY_DIR="/usr/local/bin"
CONFIG_DIR="/etc/ssh-monitor"
DATA_DIR="/var/lib/ssh-monitor"
LOG_DIR="/var/log/ssh-monitor"

echo -e "${BLUE}🔍 SSH Monitor Installation Script${NC}"
echo "=================================="

# Check if running as root
if [[ $EUID -ne 0 ]]; then
   echo -e "${RED}❌ This script must be run as root${NC}"
   exit 1
fi

# Check prerequisites
echo -e "${BLUE}📋 Checking prerequisites...${NC}"

# Check if auditd is installed
if ! command -v auditctl &> /dev/null; then
    echo -e "${RED}❌ auditd is not installed. Installing...${NC}"
    if command -v apt-get &> /dev/null; then
        apt-get update && apt-get install -y auditd audispd-plugins
    elif command -v yum &> /dev/null; then
        yum install -y audit
    elif command -v pacman &> /dev/null; then
        pacman -S --noconfirm audit
    else
        echo -e "${RED}❌ Unable to install auditd. Please install manually.${NC}"
        exit 1
    fi
fi

# Check if Rust is available for building
if ! command -v cargo &> /dev/null; then
    echo -e "${RED}❌ Rust/Cargo not found. Installing...${NC}"
    curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y
    source ~/.cargo/env
fi

echo -e "${GREEN}✅ Prerequisites checked${NC}"

# Create directories
echo -e "${BLUE}📁 Creating directories...${NC}"
mkdir -p "$INSTALL_DIR"
mkdir -p "$CONFIG_DIR"
mkdir -p "$DATA_DIR"
mkdir -p "$LOG_DIR"

# Create service user
echo -e "${BLUE}👤 Creating service user...${NC}"
if ! id "$SERVICE_USER" &>/dev/null; then
    useradd --system --shell /bin/false --home-dir "$DATA_DIR" --create-home "$SERVICE_USER"
    echo -e "${GREEN}✅ Created user: $SERVICE_USER${NC}"
else
    echo -e "${YELLOW}⚠️  User $SERVICE_USER already exists${NC}"
fi

# Build the project
echo -e "${BLUE}🔧 Building SSH Monitor...${NC}"
cargo build --release

# Install binaries
echo -e "${BLUE}📦 Installing binaries...${NC}"
cp target/release/ssh-tracker "$BINARY_DIR/"
cp target/release/ssh-query "$BINARY_DIR/"
chmod +x "$BINARY_DIR/ssh-tracker" "$BINARY_DIR/ssh-query"
echo -e "${GREEN}✅ Binaries installed to $BINARY_DIR${NC}"

# Install audit rules
echo -e "${BLUE}🔒 Installing audit rules...${NC}"
cat > "$CONFIG_DIR/ssh-monitor.rules" << 'EOF'
# SSH Monitor Audit Rules
# Monitor SSH daemon execution
-w /usr/sbin/sshd -p x -k ssh_daemon

# Monitor bash and shell execution
-w /bin/bash -p x -k bash_execution  
-w /bin/sh -p x -k shell_execution
-w /usr/bin/bash -p x -k bash_execution
-w /usr/bin/sh -p x -k shell_execution

# Monitor sudo execution
-w /usr/bin/sudo -p x -k sudo_execution

# Monitor common command execution paths
-w /usr/bin/ -p x -k command_execution
-w /usr/sbin/ -p x -k command_execution
-w /bin/ -p x -k command_execution
-w /sbin/ -p x -k command_execution
EOF

# Load audit rules
cp "$CONFIG_DIR/ssh-monitor.rules" /etc/audit/rules.d/ssh-monitor.rules
augenrules --load
systemctl restart auditd
echo -e "${GREEN}✅ Audit rules installed and loaded${NC}"

# Create systemd service for automatic updates
echo -e "${BLUE}⚙️  Creating systemd service...${NC}"
cat > /etc/systemd/system/ssh-monitor.service << EOF
[Unit]
Description=SSH Monitor - Database Update Service
After=network.target auditd.service

[Service]
Type=oneshot
User=$SERVICE_USER
Group=$SERVICE_USER
WorkingDirectory=$DATA_DIR
ExecStart=$BINARY_DIR/ssh-tracker
StandardOutput=journal
StandardError=journal
SyslogIdentifier=ssh-monitor

# Security settings
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ProtectHome=true
ReadWritePaths=$DATA_DIR $LOG_DIR
ReadOnlyPaths=/var/log/auth.log

[Install]
WantedBy=multi-user.target
EOF

# Create systemd timer for regular updates
cat > /etc/systemd/system/ssh-monitor.timer << EOF
[Unit]
Description=SSH Monitor - Regular Database Updates
Requires=ssh-monitor.service

[Timer]
OnBootSec=5min
OnUnitActiveSec=5min
Persistent=true

[Install]
WantedBy=timers.target
EOF

# Create sudoers rule for service user
echo -e "${BLUE}🔐 Configuring sudo permissions...${NC}"
cat > /etc/sudoers.d/ssh-monitor << EOF
# Allow ssh-monitor user to read audit logs and auth.log
$SERVICE_USER ALL=(root) NOPASSWD: /usr/bin/ausearch, /bin/grep /var/log/auth.log, /usr/bin/getent passwd *
EOF

# Set permissions
echo -e "${BLUE}🔒 Setting permissions...${NC}"
chown -R "$SERVICE_USER:$SERVICE_USER" "$DATA_DIR" "$LOG_DIR"
chmod 755 "$DATA_DIR" "$LOG_DIR"
chmod 644 "$CONFIG_DIR/ssh-monitor.rules"

# Create wrapper script that uses sudo appropriately  
cat > "$BINARY_DIR/ssh-tracker-service" << EOF
#!/bin/bash
# Wrapper script for ssh-tracker service
cd "$DATA_DIR"
exec sudo -u $SERVICE_USER $BINARY_DIR/ssh-tracker
EOF
chmod +x "$BINARY_DIR/ssh-tracker-service"

# Update the service to use the wrapper
sed -i "s|ExecStart=$BINARY_DIR/ssh-tracker|ExecStart=$BINARY_DIR/ssh-tracker-service|" /etc/systemd/system/ssh-monitor.service

# Enable and start services
echo -e "${BLUE}🚀 Enabling services...${NC}"
systemctl daemon-reload
systemctl enable ssh-monitor.timer
systemctl start ssh-monitor.timer
systemctl enable ssh-monitor.service

# Run initial database population
echo -e "${BLUE}📊 Running initial database population...${NC}"
cd "$DATA_DIR"
sudo -u "$SERVICE_USER" "$BINARY_DIR/ssh-tracker" || echo -e "${YELLOW}⚠️  Initial run had warnings (this is normal)${NC}"

# Create convenience aliases
echo -e "${BLUE}🔗 Creating convenience commands...${NC}"
cat > "$BINARY_DIR/sshmon" << EOF
#!/bin/bash
# SSH Monitor convenience wrapper
cd "$DATA_DIR"
exec sudo -u $SERVICE_USER $BINARY_DIR/ssh-query "\$@"
EOF
chmod +x "$BINARY_DIR/sshmon"

echo ""
echo -e "${GREEN}🎉 SSH Monitor installation completed successfully!${NC}"
echo ""
echo -e "${BLUE}📋 Quick Start:${NC}"
echo "  sshmon --stats          # Show statistics"
echo "  sshmon --watch          # Watch live activity"
echo "  ssh-query --help        # Full help"
echo ""
echo -e "${BLUE}📊 Service Status:${NC}"
systemctl status ssh-monitor.timer --no-pager
echo ""
echo -e "${BLUE}📁 Data Location:${NC} $DATA_DIR"
echo -e "${BLUE}📋 Logs Location:${NC} $LOG_DIR"
echo ""
echo -e "${GREEN}✅ Installation complete! SSH monitoring is now active.${NC}"