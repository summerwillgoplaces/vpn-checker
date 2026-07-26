# VPN Connection Checker 🔐

A comprehensive cross-platform VPN connection detection tool that scans your system to identify if you're connected to a VPN and suggests secure connection options.

## Features

✅ **Multi-Platform Support**
- Linux (NetworkManager, /proc/net, routing tables)
- macOS (networksetup, scutil)
- Windows (PowerShell, ipconfig)

✅ **VPN Detection**
- Identifies active VPN connections
- Detects VPN type (OpenVPN, WireGuard, PPP, etc.)
- Shows VPN connection name

✅ **Security Information**
- Displays current public IP address
- Lists active DNS servers
- Checks for DNS leaks (Linux)

✅ **Secure VPN Recommendations**
- Curated list of privacy-respecting VPN services
- Details on protocols, features, and websites
- Information about self-hosted options (WireGuard)

✅ **Security Tips**
- Best practices for secure browsing
- Kill switch recommendations
- Update reminders

## Installation

### Prerequisites
- Python 3.6+
- For full functionality: `curl` or `dig` (for IP detection), `nmcli` (Linux), or `networksetup` (macOS)

### Quick Start

```bash
# Clone the repository
git clone https://github.com/yourusername/vpn-checker.git
cd vpn-checker

# Make executable
chmod +x vpn_checker.py

# Run directly
python3 vpn_checker.py
```

### System-Specific Setup

#### Linux
```bash
# Install system dependencies
sudo apt-get install curl dnsutils  # Debian/Ubuntu
sudo dnf install curl bind-utils    # Fedora/RHEL

# For NetworkManager detection (if using it)
sudo apt-get install network-manager
```

#### macOS
```bash
# Install curl if not present
brew install curl
```

#### Windows
PowerShell and ipconfig are built-in. For best results, run with administrator privileges.

## Usage

### Basic Usage
```bash
python3 vpn_checker.py
```

### Output Example
```
🔐 VPN Connection Checker Started...
System: Linux

============================================================
         🔒 VPN CONNECTION STATUS
============================================================

❌ VPN Status: NOT CONNECTED

⚠ Your connection is NOT protected by a VPN
Consider using one of the options below for secure browsing.

============================================================
              🔍 SECURITY INFORMATION
============================================================

Your Public IP: 192.0.2.1
DNS Servers: 8.8.8.8, 8.8.4.4
DNS Leak: ⚠ Potential leak detected

============================================================
            🛡️  SECURE VPN OPTIONS
============================================================

1. ProtonVPN
   Description: Swiss-based, zero-logs, open-source
   Website: https://protonvpn.com
   Protocols: OpenVPN, WireGuard
   Features: No-logs policy, Kill switch, DNS leak protection

...more options...
```

## How It Works

### Linux Detection Methods
1. **NetworkManager** - Checks `nmcli connection show --active` for VPN connections
2. **/proc/net** - Examines `/proc/net/route` for VPN interfaces (tun, tap, wg)
3. **Netstat/ss** - Looks for common VPN port activity (1194, 443, 500, 1701)
4. **IP Routes** - Checks `ip route` for VPN gateways

### macOS Detection Methods
1. **networksetup** - Checks PPPoE VPN services
2. **scutil** - Examines system configuration for VPN routes

### Windows Detection Methods
1. **PowerShell** - Queries VPN connections and their status
2. **ipconfig** - Looks for VPN network adapters

### Security Checks
- **Public IP Detection**: Uses `api.ipify.org` or `dig` to determine current IP
- **DNS Leak Check**: Verifies if DNS queries are routed through VPN (Linux)
- **DNS Server Detection**: Identifies active DNS servers

## VPN Recommendations

The tool recommends privacy-respecting VPNs based on:
- No-logs policies
- Open-source options
- Strong encryption protocols
- Privacy-focused jurisdictions
- Transparent security practices

### Recommended Services
1. **ProtonVPN** - Open-source, Swiss privacy laws, free tier available
2. **Mullvad** - Swedish privacy protection, accepts cash payments
3. **IVPN** - Minimal data retention, powerful privacy features
4. **Self-hosted WireGuard** - Complete control, modern protocol
5. **OpenVPN** - Established standard, highly configurable

## Security Best Practices

### Using a VPN Effectively
1. **Enable Kill Switch** - Disconnects internet if VPN drops
2. **Check DNS Leaks** - Verify DNS queries go through VPN
3. **Use Strong Protocols** - Prefer WireGuard over older protocols
4. **Keep Updated** - Regularly update VPN client and OS
5. **Monitor Connection** - Run this tool periodically
6. **Multi-hop/Chaining** - Use for extra privacy if available
7. **HTTPS Only** - Always use encrypted websites
8. **Disable IPv6** - If your VPN doesn't support it

### DNS Leak Prevention
- Configure VPN's DNS servers
- Use reputable DNS services (quad9, mullvad, etc.)
- Test regularly with: https://dnsleaktest.com

### Connection Monitoring
- Run this tool weekly to verify connection status
- Check for unexpected DNS changes
- Monitor IP address changes

## Supported VPN Protocols

- **WireGuard** - Modern, minimal codebase, high performance
- **OpenVPN** - Well-established, widely supported
- **IKEv2/IPSec** - Good for mobile reconnections
- **L2TP/IPSec** - Older but widely supported
- **PPTP** - Legacy, not recommended for security

## Troubleshooting

### VPN Not Detected Despite Being Connected

**Linux:**
```bash
# Check NetworkManager status
nmcli connection show --active

# Check network interfaces
ip addr show

# Check routing tables
ip route
```

**macOS:**
```bash
# Check VPN services
networksetup -listallnetworkservices

# Check PPPoE status
networksetup -getpppoestatus <service-name>
```

**Windows:**
```powershell
# Check VPN connections
Get-VpnConnection -ErrorAction SilentlyContinue

# Check network adapters
ipconfig /all
```

### Public IP Not Displaying

Ensure you have internet connectivity and `curl` or `dig` installed:
```bash
# Test curl
curl -s https://api.ipify.org?format=json

# Test dig
dig +short myip.opendns.com @resolver1.opendns.com
```

### DNS Leak Detected

1. Configure your VPN to use its DNS servers
2. Disable IPv6 if unsupported: `sudo sysctl -w net.ipv6.conf.all.disable_ipv6=1`
3. Test at: https://dnsleaktest.com

## Contributing

Contributions are welcome! Areas for improvement:
- Additional VPN detection methods
- Geolocation information
- Enhanced DNS leak detection
- More VPN recommendations
- Localization support

## License

MIT License - See LICENSE file for details

## Disclaimer

This tool provides information about VPN connection status. The security of your connection depends on:
- The VPN provider's implementation
- Your VPN client's configuration
- Your operating system's security posture
- Network and endpoint threats

Always use reputable VPN services and combine VPN usage with other security practices.

## Resources

- [Privacy Guides - VPN](https://www.privacyguides.org/en/vpn/)
- [WireGuard Documentation](https://www.wireguard.com/)
- [OpenVPN Documentation](https://openvpn.net/community/)
- [Mullvad Privacy Guide](https://mullvad.net/en/help/)
- [ProtonVPN Security Documentation](https://protonvpn.com/support/)

## Support

For issues, questions, or suggestions:
1. Check existing GitHub issues
2. Create a new issue with detailed information about your system
3. Include output from the VPN Checker tool
4. Specify your OS and VPN provider

---

**Stay secure! 🔒**
