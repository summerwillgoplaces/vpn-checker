#!/usr/bin/env python3
"""VPN Connection Checker - Scans system for VPN connectivity and suggests secure options."""

import os
import sys
import platform
import subprocess
import json
from typing import Dict, List, Tuple, Optional
from dataclasses import dataclass


@dataclass
class VPNStatus:
    """Represents VPN connection status."""
    is_connected: bool
    vpn_type: Optional[str] = None
    vpn_name: Optional[str] = None
    ip_address: Optional[str] = None
    country: Optional[str] = None


class VPNChecker:
    """Detects VPN connections and provides secure connection recommendations."""

    SECURE_VPN_OPTIONS = [
        {
            "name": "ProtonVPN",
            "description": "Swiss-based, zero-logs, open-source",
            "website": "https://protonvpn.com",
            "protocols": ["OpenVPN", "WireGuard"],
            "features": ["No-logs policy", "Kill switch", "DNS leak protection"]
        },
        {
            "name": "Mullvad",
            "description": "Swedish, privacy-focused, accepts cash",
            "website": "https://mullvad.net",
            "protocols": ["WireGuard", "OpenVPN"],
            "features": ["No-logs", "Port forwarding", "Obfuscation"]
        },
        {
            "name": "IVPN",
            "description": "Gibraltar-based, minimal data retention",
            "website": "https://www.ivpn.net",
            "protocols": ["OpenVPN", "WireGuard"],
            "features": ["Anti-tracker", "Multi-hop", "Anonymous signup"]
        },
        {
            "name": "Wireguard (Self-hosted)",
            "description": "Modern protocol, minimal codebase",
            "website": "https://www.wireguard.com",
            "protocols": ["WireGuard"],
            "features": ["Open-source", "Fast", "Audited codebase"]
        },
        {
            "name": "OpenVPN",
            "description": "Open-source VPN protocol standard",
            "website": "https://openvpn.net",
            "protocols": ["OpenVPN"],
            "features": ["Well-established", "Cross-platform", "Highly configurable"]
        },
    ]

    def __init__(self):
        self.system = platform.system()
        self.is_root = os.geteuid() == 0 if hasattr(os, 'geteuid') else False

    def check_vpn_status(self) -> VPNStatus:
        """Detect VPN connection status based on the operating system."""
        if self.system == "Linux":
            return self._check_linux_vpn()
        elif self.system == "Darwin":
            return self._check_macos_vpn()
        elif self.system == "Windows":
            return self._check_windows_vpn()
        else:
            return VPNStatus(is_connected=False)

    def _check_linux_vpn(self) -> VPNStatus:
        """Check VPN status on Linux systems."""
        # Check NetworkManager
        nm_result = self._check_networkmanager()
        if nm_result:
            return nm_result

        # Check /proc for VPN interfaces
        proc_result = self._check_proc_net()
        if proc_result:
            return proc_result

        # Check netstat for VPN connections
        netstat_result = self._check_vpn_netstat()
        if netstat_result:
            return netstat_result

        # Check routing tables for VPN gateways
        route_result = self._check_vpn_routes()
        if route_result:
            return route_result

        return VPNStatus(is_connected=False)

    def _check_networkmanager(self) -> Optional[VPNStatus]:
        """Check NetworkManager for active VPN connections."""
        try:
            result = subprocess.run(
                ["nmcli", "connection", "show", "--active"],
                capture_output=True, text=True, timeout=5
            )
            if result.returncode == 0:
                for line in result.stdout.split('\n'):
                    if 'vpn' in line.lower() or 'wireguard' in line.lower():
                        parts = line.split()
                        if parts:
                            vpn_name = parts[0]
                            vpn_type = "WireGuard" if "wireguard" in line.lower() else "VPN"
                            return VPNStatus(
                                is_connected=True,
                                vpn_type=vpn_type,
                                vpn_name=vpn_name
                            )
        except (FileNotFoundError, subprocess.TimeoutExpired):
            pass
        return None

    def _check_proc_net(self) -> Optional[VPNStatus]:
        """Check /proc/net for VPN interfaces."""
        try:
            if os.path.exists('/proc/net/route'):
                with open('/proc/net/route', 'r') as f:
                    routes = f.read()
                    vpn_keywords = ['tun', 'tap', 'wg', 'vpn']
                    for keyword in vpn_keywords:
                        if keyword in routes:
                            return VPNStatus(
                                is_connected=True,
                                vpn_type=keyword.upper(),
                                vpn_name=keyword
                            )
        except (IOError, PermissionError):
            pass
        return None

    def _check_vpn_netstat(self) -> Optional[VPNStatus]:
        """Check active VPN connections using netstat or ss."""
        try:
            cmd = ["ss", "-tun"] if self._cmd_exists("ss") else ["netstat", "-tun"]
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=5)
            if result.returncode == 0:
                output = result.stdout.lower()
                if any(x in output for x in ['wireguard', '1194', '443', '500', '1701']):
                    for line in result.stdout.split('\n'):
                        if any(p in line for p in ['1194', '443', '500', '1701']):
                            return VPNStatus(is_connected=True, vpn_type="VPN")
        except (FileNotFoundError, subprocess.TimeoutExpired):
            pass
        return None

    def _check_vpn_routes(self) -> Optional[VPNStatus]:
        """Check routing tables for VPN gateways."""
        try:
            result = subprocess.run(
                ["ip", "route"], capture_output=True, text=True, timeout=5
            )
            if result.returncode == 0:
                output = result.stdout.lower()
                vpn_patterns = ['via', 'dev tun', 'dev tap', 'dev wg']
                if any(p in output for p in vpn_patterns):
                    return VPNStatus(is_connected=True, vpn_type="Network VPN")
        except (FileNotFoundError, subprocess.TimeoutExpired):
            pass
        return None

    def _check_macos_vpn(self) -> VPNStatus:
        """Check VPN status on macOS."""
        try:
            result = subprocess.run(
                ["networksetup", "-listallnetworkservices"],
                capture_output=True, text=True, timeout=5
            )
            if result.returncode == 0:
                for line in result.stdout.split('\n'):
                    if 'vpn' in line.lower() or 'wireguard' in line.lower():
                        service_name = line.strip()
                        if service_name and not service_name.startswith('*'):
                            check = subprocess.run(
                                ["networksetup", "-getpppoestatus", service_name],
                                capture_output=True, text=True, timeout=5
                            )
                            if "connected" in check.stdout.lower():
                                return VPNStatus(
                                    is_connected=True,
                                    vpn_type="PPP VPN" if "ppp" in service_name.lower() else "VPN",
                                    vpn_name=service_name
                                )
        except (FileNotFoundError, subprocess.TimeoutExpired):
            pass

        # Check System Preferences for VPN
        try:
            result = subprocess.run(
                ["scutil", "-d", "-r", "0.0.0.0"],
                capture_output=True, text=True, timeout=5
            )
            if "VPN" in result.stdout:
                return VPNStatus(is_connected=True, vpn_type="System VPN")
        except (FileNotFoundError, subprocess.TimeoutExpired):
            pass

        return VPNStatus(is_connected=False)

    def _check_windows_vpn(self) -> VPNStatus:
        """Check VPN status on Windows."""
        try:
            result = subprocess.run(
                ["powershell", "-NoProfile", "-Command",
                 "Get-VpnConnection -ErrorAction SilentlyContinue | Where-Object {$_.ConnectionStatus -eq 'Connected'}"],
                capture_output=True, text=True, timeout=5
            )
            if result.returncode == 0 and result.stdout.strip():
                return VPNStatus(
                    is_connected=True,
                    vpn_type="RAS VPN",
                    vpn_name="Windows VPN"
                )
        except (FileNotFoundError, subprocess.TimeoutExpired):
            pass

        # Check network adapters
        try:
            result = subprocess.run(
                ["ipconfig", "/all"],
                capture_output=True, text=True, timeout=5
            )
            if result.returncode == 0:
                output = result.stdout.lower()
                if any(x in output for x in ['wireguard', 'vpn adapter', 'tap-windows']):
                    return VPNStatus(is_connected=True, vpn_type="Network Adapter VPN")
        except (FileNotFoundError, subprocess.TimeoutExpired):
            pass

        return VPNStatus(is_connected=False)

    def get_public_ip(self) -> Optional[str]:
        """Get current public IP address."""
        try:
            result = subprocess.run(
                ["curl", "-s", "https://api.ipify.org?format=json"],
                capture_output=True, text=True, timeout=5
            )
            if result.returncode == 0:
                try:
                    data = json.loads(result.stdout)
                    return data.get('ip')
                except json.JSONDecodeError:
                    pass
        except (FileNotFoundError, subprocess.TimeoutExpired):
            pass

        # Fallback method
        try:
            result = subprocess.run(
                ["dig", "+short", "myip.opendns.com", "@resolver1.opendns.com"],
                capture_output=True, text=True, timeout=5
            )
            if result.returncode == 0:
                return result.stdout.strip()
        except (FileNotFoundError, subprocess.TimeoutExpired):
            pass

        return None

    def get_dns_servers(self) -> List[str]:
        """Get current DNS servers."""
        dns_servers = []

        if self.system == "Linux":
            try:
                result = subprocess.run(
                    ["cat", "/etc/resolv.conf"],
                    capture_output=True, text=True, timeout=5
                )
                for line in result.stdout.split('\n'):
                    if line.startswith('nameserver'):
                        dns_servers.append(line.split()[1])
            except (FileNotFoundError, subprocess.TimeoutExpired):
                pass
        elif self.system == "Darwin":
            try:
                result = subprocess.run(
                    ["networksetup", "-getdnsservers", "Wi-Fi"],
                    capture_output=True, text=True, timeout=5
                )
                dns_servers = result.stdout.strip().split('\n')
            except (FileNotFoundError, subprocess.TimeoutExpired):
                pass
        elif self.system == "Windows":
            try:
                result = subprocess.run(
                    ["ipconfig", "/all"],
                    capture_output=True, text=True, timeout=5
                )
                for line in result.stdout.split('\n'):
                    if 'DNS Servers' in line:
                        dns_servers.append(line.split(':')[1].strip())
            except (FileNotFoundError, subprocess.TimeoutExpired):
                pass

        return dns_servers

    def check_dns_leak(self) -> bool:
        """Check if DNS requests are being leaked outside VPN."""
        if not self.system == "Linux":
            return False

        try:
            result = subprocess.run(
                ["resolvectl", "status"],
                capture_output=True, text=True, timeout=5
            )
            if result.returncode == 0:
                output = result.stdout.lower()
                return 'vpn' in output or 'tun' in output
        except (FileNotFoundError, subprocess.TimeoutExpired):
            pass

        return False

    @staticmethod
    def _cmd_exists(cmd: str) -> bool:
        """Check if a command exists on the system."""
        return subprocess.run(
            ["which", cmd], capture_output=True
        ).returncode == 0

    def print_status(self, status: VPNStatus) -> None:
        """Print formatted VPN status."""
        print("\n" + "=" * 60)
        print("🔒 VPN CONNECTION STATUS".center(60))
        print("=" * 60 + "\n")

        if status.is_connected:
            print("✅ VPN Status: CONNECTED")
            if status.vpn_type:
                print(f"   Type: {status.vpn_type}")
            if status.vpn_name:
                print(f"   Name: {status.vpn_name}")
            if status.ip_address:
                print(f"   IP Address: {status.ip_address}")
            if status.country:
                print(f"   Country: {status.country}")
            print("\n✓ Your connection is secure!")
        else:
            print("❌ VPN Status: NOT CONNECTED")
            print("\n⚠ Your connection is NOT protected by a VPN")
            print("Consider using one of the options below for secure browsing.\n")

    def print_recommendations(self) -> None:
        """Print secure VPN recommendations."""
        print("\n" + "=" * 60)
        print("🛡️  SECURE VPN OPTIONS".center(60))
        print("=" * 60 + "\n")

        for i, vpn in enumerate(self.SECURE_VPN_OPTIONS, 1):
            print(f"{i}. {vpn['name']}")
            print(f"   Description: {vpn['description']}")
            print(f"   Website: {vpn['website']}")
            print(f"   Protocols: {', '.join(vpn['protocols'])}")
            print(f"   Features: {', '.join(vpn['features'])}")
            print()

    def print_security_info(self) -> None:
        """Print security-related information."""
        print("\n" + "=" * 60)
        print("🔍 SECURITY INFORMATION".center(60))
        print("=" * 60 + "\n")

        # Get public IP
        ip = self.get_public_ip()
        if ip:
            print(f"Your Public IP: {ip}")
        else:
            print("Your Public IP: Could not determine (no internet)")

        # Get DNS servers
        dns = self.get_dns_servers()
        if dns:
            print(f"DNS Servers: {', '.join(dns[:3])}")
        else:
            print("DNS Servers: Could not determine")

        # Check DNS leak
        if self.system == "Linux":
            if self.check_dns_leak():
                print("DNS Leak: ✓ Protected (DNS through VPN)")
            else:
                print("DNS Leak: ⚠ Potential leak detected")

        print("\n" + "=" * 60)

    def run(self) -> None:
        """Run the VPN checker and display results."""
        print("\n🔐 VPN Connection Checker Started...")
        print(f"System: {self.system}\n")

        # Check VPN status
        status = self.check_vpn_status()

        # Print status
        self.print_status(status)

        # Print security info
        self.print_security_info()

        # Print recommendations if not connected
        if not status.is_connected:
            self.print_recommendations()

        # Print summary
        print("\n" + "=" * 60)
        print("💡 TIPS FOR SECURE BROWSING".center(60))
        print("=" * 60 + "\n")
        print("• Always use a reputable VPN service")
        print("• Check for DNS leaks regularly")
        print("• Use strong encryption protocols (WireGuard, OpenVPN)")
        print("• Enable kill switch to prevent IP leaks on disconnect")
        print("• Consider multi-hop/chained VPN connections for extra privacy")
        print("• Keep your VPN client and OS updated")
        print("• Use HTTPS websites for additional encryption")
        print("\n")


def main():
    """Main entry point."""
    try:
        checker = VPNChecker()
        checker.run()
    except KeyboardInterrupt:
        print("\n\n⚠ VPN Checker interrupted by user")
        sys.exit(0)
    except Exception as e:
        print(f"\n❌ Error: {e}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
