# SSH Monitor

🔍 A powerful SSH activity monitoring and command tracking system that provides real-time insights into SSH connections and command executions.

## Features

- 🔗 **SSH Connection Tracking**: Monitor who connects from where and when
- 💻 **Command Monitoring**: Track all bash commands and sudo operations  
- 🎮 **Activity Detection**: Special detection for Luanti/Minetest server activities
- 👀 **Real-time Watching**: Live monitoring of new commands and connections
- 📊 **Rich Statistics**: Comprehensive analytics with beautiful emoji-rich output
- 🔄 **Auto-updating**: Database automatically syncs with latest audit logs
- 🔐 **Security-focused**: Leverages Linux audit system for reliable tracking

## Quick Start

### Prerequisites

- Linux system with `auditd` enabled
- Rust toolchain (for building from source)
- `sudo` access for reading audit logs

### Installation

```bash
# Clone the repository
git clone https://github.com/toddllm/ssh-monitor.git
cd ssh-monitor

# Run the installation script
sudo ./install.sh
```

### Basic Usage

```bash
# Show overall statistics
ssh-query --stats

# View recent SSH connections
ssh-query --connections 12

# Monitor user commands
ssh-query --commands username 6

# Watch for new activity in real-time
ssh-query --watch

# Track Luanti/Minetest activity
ssh-query --luanti 48
```

## Commands

### ssh-tracker
Updates the database with latest audit log data. Runs automatically before queries.

### ssh-query
Main interface for querying SSH activity data.

**Options:**
- `--stats` - Show overall statistics
- `--connections [hours]` - SSH connections (default: 24h)
- `--commands <user> [hours]` - Commands by user (default: 24h)  
- `--luanti [hours]` - Luanti/Minetest activity (default: 24h)
- `--watch [user]` - Real-time command monitoring
- `--help` - Show help message

## Architecture

The system consists of two main components:

1. **ssh-tracker**: Parses audit logs and maintains SQLite database
2. **ssh-query**: Provides friendly interface for querying tracked data

## Data Sources

- **SSH Connections**: `/var/log/auth.log` (sshd publickey accepts)
- **User Logins**: Linux audit `USER_LOGIN` events  
- **Command Execution**: Audit `bash_execution` key + sudo commands
- **Username Mapping**: System `getent passwd` lookups

## Requirements

- `auditd` service running
- Audit rules for bash execution tracking
- Read access to `/var/log/auth.log` and audit logs

## License

MIT License - see LICENSE file for details.

## Contributing

1. Fork the repository
2. Create feature branch (`git checkout -b feature/amazing-feature`)
3. Commit changes (`git commit -m 'Add amazing feature'`)
4. Push to branch (`git push origin feature/amazing-feature`)
5. Open a Pull Request

## Security Note

This tool is designed for **defensive security** purposes only. It helps system administrators monitor SSH activity on their own systems. Use responsibly and in compliance with your organization's policies.