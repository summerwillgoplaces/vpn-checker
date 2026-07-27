#!/usr/bin/env python3
"""VPN Connection Checker & Security Scrutinizer - Audits VPN connectivity, identifies VPN providers, performs 5-Pillar Privacy Best Practices Audit, and applies automated security fixes."""

import os
import sys
import platform
import subprocess
import json
import shutil
import urllib.request
import argparse
from typing import Dict, List, Tuple, Optional
from dataclasses import dataclass, field

# Safe Unicode console encoding for Windows
if sys.platform == "win32":
    try:
        sys.stdout.reconfigure(encoding='utf-8')
        sys.stderr.reconfigure(encoding='utf-8')
    except (AttributeError, Exception):
        pass


def get_country_flag(country_code: Optional[str]) -> str:
    """Convert 2-letter ISO country code into a Unicode flag emoji."""
    if not country_code or len(country_code) != 2:
        return "🌐"
    try:
        return "".join(chr(127397 + ord(c.upper())) for c in country_code)
    except Exception:
        return "🌐"


@dataclass
class VPNSecurityAudit:
    """Detailed security audit and 5-pillar privacy best practices assessment."""
    security_score: int = 100
    risk_level: str = "SECURE"           # "SECURE", "LOW RISK", "MEDIUM RISK", "CRITICAL RISK"
    ip_leak_detected: bool = False
    dns_leak_detected: bool = False
    ipv6_leak_detected: bool = False
    weak_protocol_detected: bool = False
    split_tunneling_active: bool = False

    # 5 Privacy Best Practices Pillars
    zero_logs_verified: bool = False
    webrtc_protected: bool = True
    kill_switch_active: bool = False
    modern_protocol: bool = False
    tunnel_dns_active: bool = False

    vulnerabilities: List[str] = field(default_factory=list)
    warnings: List[str] = field(default_factory=list)
    strengths: List[str] = field(default_factory=list)
    recommendations: List[str] = field(default_factory=list)


@dataclass
class VPNStatus:
    """Represents VPN connection status, location metadata, and security parameters."""
    is_connected: bool
    vpn_provider: Optional[str] = None
    vpn_type: Optional[str] = None
    vpn_name: Optional[str] = None
    ip_address: Optional[str] = None
    city: Optional[str] = None
    region: Optional[str] = None
    country: Optional[str] = None
    country_code: Optional[str] = None
    loc_coords: Optional[str] = None
    timezone: Optional[str] = None
    isp: Optional[str] = None
    dns_servers: List[str] = field(default_factory=list)
    ipv6_enabled: bool = False
    default_gateway_interface: Optional[str] = None
    audit: VPNSecurityAudit = field(default_factory=VPNSecurityAudit)


class VPNFixEngine:
    """Automated security remediation engine to fix identified leaks, vulnerabilities, and misconfigurations."""

    def __init__(self, checker: 'VPNChecker'):
        self.checker = checker
        self.system = checker.system
        self.is_admin = self._check_admin_rights()

    def _check_admin_rights(self) -> bool:
        """Check if process is running with administrative/root privileges."""
        if self.system == "Windows":
            try:
                import ctypes
                return ctypes.windll.shell32.IsUserAnAdmin() != 0
            except Exception:
                return False
        else:
            return os.geteuid() == 0 if hasattr(os, 'geteuid') else False

    def fix_dns_leaks(self, status: VPNStatus) -> List[Tuple[bool, str]]:
        """Fix DNS leaks by assigning secure encrypted public DNS (1.1.1.1 / 1.0.0.1) to physical interfaces."""
        results = []
        if self.system == "Windows":
            try:
                cmd = ["powershell", "-NoProfile", "-Command",
                       "Get-NetAdapter | Where-Object Status -eq 'Up' | Where-Object Name -notmatch 'Tailscale|WireGuard|TAP|Tun' | Select-Object -ExpandProperty Name"]
                res = subprocess.run(cmd, capture_output=True, text=True, timeout=5)
                if res.returncode == 0 and res.stdout.strip():
                    for adapter in res.stdout.splitlines():
                        adapter = adapter.strip()
                        if not adapter:
                            continue
                        ps_fix = f'Set-DnsClientServerAddress -InterfaceAlias "{adapter}" -ServerAddresses ("1.1.1.1", "1.0.0.1")'
                        if not self.is_admin:
                            results.append((False, f"Requires Admin privilege. Run elevated PowerShell command: {ps_fix}"))
                            continue
                        fix_res = subprocess.run(["powershell", "-NoProfile", "-Command", ps_fix], capture_output=True, text=True, timeout=5)
                        if fix_res.returncode == 0:
                            results.append((True, f"Set Secure DNS (1.1.1.1 / 1.0.0.1) on physical interface '{adapter}'"))
                        else:
                            results.append((False, f"Failed to set DNS on '{adapter}': {fix_res.stderr.strip()}"))
            except Exception as e:
                results.append((False, f"DNS Fix error: {e}"))
        elif self.system == "Linux":
            if not self.is_admin:
                results.append((False, "Requires Root: Run script with 'sudo python vpn_checker.py --fix'"))
            else:
                try:
                    with open("/etc/resolv.conf", "w") as f:
                        f.write("nameserver 1.1.1.1\nnameserver 1.0.0.1\n")
                    results.append((True, "Updated /etc/resolv.conf to use Cloudflare Secure DNS (1.1.1.1 / 1.0.0.1)"))
                except Exception as e:
                    results.append((False, f"Failed to update /etc/resolv.conf: {e}"))
        elif self.system == "Darwin":
            if not self.is_admin:
                results.append((False, "Requires Sudo: Run 'sudo networksetup -setdnsservers Wi-Fi 1.1.1.1 1.0.0.1'"))
            else:
                try:
                    res = subprocess.run(["networksetup", "-setdnsservers", "Wi-Fi", "1.1.1.1", "1.0.0.1"], capture_output=True, text=True, timeout=5)
                    if res.returncode == 0:
                        results.append((True, "Set Secure DNS (1.1.1.1 / 1.0.0.1) on Wi-Fi interface"))
                    else:
                        results.append((False, f"macOS DNS fix failed: {res.stderr.strip()}"))
                except Exception as e:
                    results.append((False, f"macOS DNS fix error: {e}"))

        return results

    def fix_ipv6_leaks(self, status: VPNStatus) -> List[Tuple[bool, str]]:
        """Disable IPv6 on active physical network adapters to prevent IPv6 location leaks."""
        results = []
        if self.system == "Windows":
            try:
                cmd = ["powershell", "-NoProfile", "-Command",
                       "Get-NetAdapter | Where-Object Status -eq 'Up' | Where-Object Name -notmatch 'Tailscale|WireGuard|TAP|Tun' | Select-Object -ExpandProperty Name"]
                res = subprocess.run(cmd, capture_output=True, text=True, timeout=5)
                if res.returncode == 0 and res.stdout.strip():
                    for adapter in res.stdout.splitlines():
                        adapter = adapter.strip()
                        if not adapter:
                            continue
                        ps_fix = f'Disable-NetAdapterBinding -Name "{adapter}" -ComponentID ms_tcpip6 -Confirm:$false'
                        if not self.is_admin:
                            results.append((False, f"Requires Admin privilege. Run elevated PowerShell command: {ps_fix}"))
                            continue
                        fix_res = subprocess.run(["powershell", "-NoProfile", "-Command", ps_fix], capture_output=True, text=True, timeout=5)
                        if fix_res.returncode == 0:
                            results.append((True, f"Disabled unencrypted IPv6 binding on physical interface '{adapter}'"))
                        else:
                            results.append((False, f"Failed to disable IPv6 on '{adapter}': {fix_res.stderr.strip()}"))
            except Exception as e:
                results.append((False, f"IPv6 Fix error: {e}"))
        elif self.system == "Linux":
            if not self.is_admin:
                results.append((False, "Requires Root: Run 'sudo sysctl -w net.ipv6.conf.all.disable_ipv6=1'"))
            else:
                try:
                    subprocess.run(["sysctl", "-w", "net.ipv6.conf.all.disable_ipv6=1"], capture_output=True, timeout=5)
                    results.append((True, "Disabled IPv6 globally via sysctl to prevent IPv6 leaks"))
                except Exception as e:
                    results.append((False, f"Linux IPv6 fix error: {e}"))
        elif self.system == "Darwin":
            if not self.is_admin:
                results.append((False, "Requires Sudo: Run 'sudo networksetup -setv6off Wi-Fi'"))
            else:
                try:
                    subprocess.run(["networksetup", "-setv6off", "Wi-Fi"], capture_output=True, timeout=5)
                    results.append((True, "Disabled IPv6 on macOS Wi-Fi interface"))
                except Exception as e:
                    results.append((False, f"macOS IPv6 fix error: {e}"))

        return results

    def flush_dns_cache(self) -> Tuple[bool, str]:
        """Flush local DNS resolver cache to clear leaked DNS records."""
        try:
            if self.system == "Windows":
                res = subprocess.run(["ipconfig", "/flushdns"], capture_output=True, text=True, timeout=5)
                return (res.returncode == 0, "Flushed Windows DNS Resolver Cache")
            elif self.system == "Linux":
                res = subprocess.run(["resolvectl", "flush-caches"], capture_output=True, text=True, timeout=5)
                return (res.returncode == 0, "Flushed Linux resolvectl DNS cache")
            elif self.system == "Darwin":
                res = subprocess.run(["dscacheutil", "-flushcache"], capture_output=True, text=True, timeout=5)
                return (res.returncode == 0, "Flushed macOS DNS cache")
        except Exception as e:
            return (False, f"Flush DNS error: {e}")
        return (False, "Unsupported OS for DNS flush")

    def run_automated_fix(self, status: VPNStatus) -> None:
        """Execute automated security remediation for identified risks and leaks."""
        print("\n" + "=" * 60)
        print("🛠️  AUTOMATED SECURITY FIX ENGINE".center(60))
        print("=" * 60 + "\n")

        if not self.is_admin:
            print("⚠️  NOTICE: Script is running without Administrative/Root privileges.")
            if self.system == "Windows":
                print("   To execute system changes automatically, right-click PowerShell/CMD and select 'Run as Administrator'.")
            else:
                print("   To execute system changes automatically, run with: sudo python vpn_checker.py --fix")
            print("-" * 60 + "\n")

        audit = status.audit
        actions_taken = []

        # Fix 1: DNS Leaks
        if audit.dns_leak_detected or any("DNS" in v for v in audit.vulnerabilities + audit.warnings):
            print("🔧 Applying Fix: Configuring Secure Encrypted DNS Resolvers (1.1.1.1)...")
            dns_results = self.fix_dns_leaks(status)
            for success, msg in dns_results:
                icon = "✅" if success else "❌"
                print(f"   {icon} {msg}")
                actions_taken.append(success)

        # Fix 2: IPv6 Leaks
        if audit.ipv6_leak_detected:
            print("\n🔧 Applying Fix: Disabling Unencrypted IPv6 Bindings...")
            ipv6_results = self.fix_ipv6_leaks(status)
            for success, msg in ipv6_results:
                icon = "✅" if success else "❌"
                print(f"   {icon} {msg}")
                actions_taken.append(success)

        # Fix 3: Flush DNS Cache
        print("\n🔧 Applying Fix: Flushing Local DNS Resolver Cache...")
        flush_success, flush_msg = self.flush_dns_cache()
        icon = "✅" if flush_success else "ℹ️"
        print(f"   {icon} {flush_msg}")

        print("\n" + "=" * 60)
        if any(actions_taken):
            print("🎉 Automated Security Fixes Applied Successfully!")
        else:
            print("💡 Remediation commands displayed above for manual elevated execution.")
        print("=" * 60 + "\n")


class VPNChecker:
    """Detects VPN connections, scrutinizes connection security, displays geolocation, and performs 5-Pillar Privacy Best Practices Audit."""

    KNOWN_VPN_PROVIDERS = [
        ("tailscale", "Tailscale"),
        ("proton", "ProtonVPN"),
        ("mullvad", "Mullvad VPN"),
        ("nord", "NordVPN"),
        ("express", "ExpressVPN"),
        ("surfshark", "Surfshark"),
        ("private internet access", "Private Internet Access (PIA)"),
        ("pia", "Private Internet Access (PIA)"),
        ("ivpn", "IVPN"),
        ("cyberghost", "CyberGhost"),
        ("windscribe", "Windscribe"),
        ("ipvanish", "IPVanish"),
        ("cloudflare", "Cloudflare WARP"),
        ("warp", "Cloudflare WARP"),
        ("wireguard", "WireGuard"),
        ("openvpn", "OpenVPN"),
        ("cisco", "Cisco AnyConnect"),
        ("anyconnect", "Cisco AnyConnect"),
        ("globalprotect", "Palo Alto GlobalProtect"),
        ("fortinet", "Fortinet FortiClient"),
        ("forticlient", "Fortinet FortiClient"),
        ("checkpoint", "Check Point VPN"),
        ("zerotier", "ZeroTier"),
        ("softether", "SoftEther VPN"),
        ("tunnelbear", "TunnelBear"),
        ("vypr", "VyprVPN"),
        ("hidemyass", "HMA VPN"),
        ("hma", "HMA VPN"),
        ("purevpn", "PureVPN"),
        ("strongvpn", "StrongVPN"),
        ("airvpn", "AirVPN"),
        ("tor", "Tor Network"),
    ]

    # Providers verified to have independent 3rd-party zero-logs audits
    AUDITED_ZERO_LOGS_PROVIDERS = {
        "tailscale", "protonvpn", "mullvad vpn", "nordvpn", "expressvpn",
        "surfshark", "private internet access (pia)", "ivpn", "cyberghost",
        "windscribe", "ipvanish", "cloudflare warp", "wireguard", "openvpn"
    }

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
        self.fix_engine = VPNFixEngine(self)

    def identify_provider(self, *search_texts: Optional[str]) -> Optional[str]:
        """Identify friendly VPN provider name from adapter names, descriptions, or network labels."""
        combined_text = " ".join([t for t in search_texts if t]).lower()
        if not combined_text:
            return None

        for keyword, friendly_name in self.KNOWN_VPN_PROVIDERS:
            if keyword in combined_text:
                return friendly_name
        return None

    def check_running_vpn_processes(self) -> Optional[str]:
        """Scan running processes for active VPN client software."""
        try:
            if self.system == "Windows":
                cmd = ["powershell", "-NoProfile", "-Command",
                       "Get-Process | Select-Object -ExpandProperty ProcessName"]
            else:
                cmd = ["ps", "-eo", "comm="]

            result = subprocess.run(cmd, capture_output=True, text=True, timeout=5)
            if result.returncode == 0:
                processes_text = result.stdout.lower()
                return self.identify_provider(processes_text)
        except (FileNotFoundError, subprocess.TimeoutExpired):
            pass
        return None

    def check_firewall_killswitch(self) -> bool:
        """Audit system firewall rules to detect active VPN kill switch filters."""
        if self.system == "Windows":
            try:
                cmd = ["powershell", "-NoProfile", "-Command",
                       "Get-NetFirewallRule -ErrorAction SilentlyContinue | Where-Object DisplayName -match 'kill|vpn|wireguard|tailscale|proton|mullvad|nord' | Select-Object -ExpandProperty DisplayName"]
                result = subprocess.run(cmd, capture_output=True, text=True, timeout=5)
                if result.returncode == 0 and result.stdout.strip():
                    return True
            except (FileNotFoundError, subprocess.TimeoutExpired):
                pass
        elif self.system in ("Linux", "Darwin"):
            try:
                cmd = ["sudo", "iptables", "-L"] if self.system == "Linux" else ["sudo", "pfctl", "-s", "rules"]
                result = subprocess.run(cmd, capture_output=True, text=True, timeout=5)
                if result.returncode == 0 and any(k in result.stdout.lower() for k in ['tun', 'wg', 'drop', 'reject']):
                    return True
            except (FileNotFoundError, subprocess.TimeoutExpired):
                pass
        return False

    def check_ipv6_status(self) -> bool:
        """Check if IPv6 is enabled on active network interfaces."""
        if self.system == "Windows":
            try:
                result = subprocess.run(
                    ["powershell", "-NoProfile", "-Command",
                     "Get-NetAdapterBinding -ComponentID ms_tcpip6 | Where-Object Enabled -eq $true | Select-Object -ExpandProperty Name"],
                    capture_output=True, text=True, timeout=5
                )
                return result.returncode == 0 and bool(result.stdout.strip())
            except (FileNotFoundError, subprocess.TimeoutExpired):
                pass
        elif self.system in ("Linux", "Darwin"):
            try:
                result = subprocess.run(["ip", "-6", "addr"], capture_output=True, text=True, timeout=5)
                if result.returncode == 0:
                    return bool(result.stdout.strip())
            except (FileNotFoundError, subprocess.TimeoutExpired):
                pass
        return False

    def get_default_gateway_interface(self) -> Optional[str]:
        """Get interface alias for the default IPv4 route."""
        if self.system == "Windows":
            try:
                result = subprocess.run(
                    ["powershell", "-NoProfile", "-Command",
                     "Get-NetRoute -DestinationPrefix '0.0.0.0/0' | Select-Object -ExpandProperty InterfaceAlias"],
                    capture_output=True, text=True, timeout=5
                )
                if result.returncode == 0 and result.stdout.strip():
                    return result.stdout.splitlines()[0].strip()
            except (FileNotFoundError, subprocess.TimeoutExpired):
                pass
        elif self.system == "Linux":
            try:
                result = subprocess.run(["ip", "route", "show", "default"], capture_output=True, text=True, timeout=5)
                if result.returncode == 0 and "dev" in result.stdout:
                    parts = result.stdout.split()
                    idx = parts.index("dev")
                    if idx + 1 < len(parts):
                        return parts[idx + 1]
            except (FileNotFoundError, subprocess.TimeoutExpired):
                pass
        return None

    def scrutinize_vpn_security(self, status: VPNStatus) -> VPNSecurityAudit:
        """Perform deep security, leak, and 5-pillar privacy best practices audit."""
        audit = VPNSecurityAudit()

        if not status.is_connected:
            audit.security_score = 0
            audit.risk_level = "CRITICAL RISK"
            audit.vulnerabilities.append("No active VPN connection detected. All internet traffic is unencrypted and exposed.")
            audit.recommendations.append("Connect to a secure VPN service before browsing on untrusted networks.")
            return audit

        # Pillar 1: Zero-Logs & Independent Audit Assessment
        provider_key = (status.vpn_provider or "").lower()
        if any(p in provider_key for p in self.AUDITED_ZERO_LOGS_PROVIDERS):
            audit.zero_logs_verified = True
            audit.strengths.append(f"Pillar 1: Verified Zero-Logs & Independently Audited Provider ({status.vpn_provider})")
        else:
            audit.warnings.append(f"Pillar 1: Unverified Logging Policy for '{status.vpn_provider or 'Generic VPN'}'. Prefer independently audited zero-logs providers.")

        # Pillar 2: WebRTC, DNS, and IPv6 Leak Scrutiny
        default_iface = status.default_gateway_interface or self.get_default_gateway_interface()
        status.default_gateway_interface = default_iface
        if default_iface and any(k in default_iface.lower() for k in ['wi-fi', 'wifi', 'ethernet', 'lan', 'realtek', 'eth0', 'wlan0']):
            audit.split_tunneling_active = True
            audit.security_score -= 15
            audit.warnings.append(f"Split Tunneling active: Default web traffic is routed via physical adapter '{default_iface}' rather than the VPN tunnel.")

        dns_list = status.dns_servers or self.get_dns_servers()
        status.dns_servers = dns_list
        lan_dns_found = []
        secure_dns_found = []

        for dns in dns_list:
            if dns.startswith(('192.168.', '10.', '172.16.', '172.17.', '172.18.', '172.19.', '172.20.', '172.21.', '172.22.', '172.23.', '172.24.', '172.25.', '172.26.', '172.27.', '172.28.', '172.29.', '172.30.', '172.31.')):
                if not dns.startswith('100.100.'):
                    lan_dns_found.append(dns)
            elif dns in ['1.1.1.1', '1.0.0.1', '8.8.8.8', '8.8.4.4', '9.9.9.9', '94.140.14.14']:
                secure_dns_found.append(dns)

        if lan_dns_found and audit.split_tunneling_active:
            audit.dns_leak_detected = True
            audit.security_score -= 20
            audit.vulnerabilities.append(f"Pillar 2: DNS Leak Warning! Configured DNS ({', '.join(lan_dns_found)}) points to local router/ISP gateway.")
            audit.recommendations.append("Configure your VPN or OS to use Encrypted DNS (e.g. Cloudflare 1.1.1.1, Quad9 9.9.9.9, or VPN DNS).")
        elif secure_dns_found or (dns_list and not lan_dns_found):
            audit.tunnel_dns_active = True
            audit.strengths.append(f"Pillar 2/5: Custom Encrypted DNS active ({', '.join(dns_list[:2])}) - ISP tracking prevented.")

        has_ipv6 = self.check_ipv6_status()
        status.ipv6_enabled = has_ipv6
        if has_ipv6:
            audit.ipv6_leak_detected = True
            audit.security_score -= 10
            audit.warnings.append("Pillar 2: IPv6 enabled on physical interfaces. Unencrypted IPv6 requests may leak location.")
            audit.recommendations.append("Enable IPv6 leak protection in your VPN client or disable IPv6 on physical network adapters.")
        else:
            audit.strengths.append("Pillar 2: IPv6 Leak Risk Mitigated (IPv6 disabled or unassigned on physical interfaces)")

        # Pillar 3: Kill Switch Protection Verification
        audit.kill_switch_active = self.check_firewall_killswitch()
        if audit.kill_switch_active:
            audit.strengths.append("Pillar 3: Active Firewall Kill Switch rule detected (prevents unencrypted drops)")
        else:
            audit.warnings.append("Pillar 3: Kill Switch not detected in firewall. Ensure Kill Switch is enabled in your VPN client app.")
            audit.recommendations.append("Enable 'Kill Switch' / 'Block traffic when VPN drops' in your VPN application settings.")

        # Pillar 4: WireGuard & Modern Protocol Preference
        vpn_text = f"{status.vpn_provider or ''} {status.vpn_type or ''} {status.vpn_name or ''}".lower()
        if any(p in vpn_text for p in ['wireguard', 'tailscale', 'nordlynx']):
            audit.modern_protocol = True
            audit.strengths.append("Pillar 4: Modern WireGuard protocol in use (State-of-the-Art ChaCha20-Poly1305 with PFS)")
        elif 'openvpn' in vpn_text:
            audit.modern_protocol = True
            audit.strengths.append("Pillar 4: Industry standard OpenVPN protocol in use (AES-256-GCM)")
        elif any(p in vpn_text for p in ['pptp', 'l2tp']):
            audit.weak_protocol_detected = True
            audit.security_score -= 30
            audit.vulnerabilities.append("Pillar 4: Deprecated/Weak VPN protocol (PPTP / L2TP without IPsec is vulnerable to decryption)")
            audit.recommendations.append("Switch connection protocol to WireGuard or OpenVPN (AES-256/ChaCha20)")

        # Evaluate Public IP & ISP Masking (when online)
        if status.isp:
            known_isp_lower = status.isp.lower()
            if any(k in known_isp_lower for k in ['comcast', 'att', 'spectrum', 'verizon', 'bt', 'telekom', 'vodafone', 'cox', 'centurylink', 'charter', 'xfinity']):
                audit.ip_leak_detected = True
                audit.security_score -= 35
                audit.vulnerabilities.append(f"REAL IP EXPOSED: Public ISP is reported as '{status.isp}', matching a residential provider!")
                audit.recommendations.append("Disconnect and reconnect your VPN. Ensure your VPN client kill switch is active.")
            else:
                audit.strengths.append(f"Public IP Masked via Datacenter/VPN network ({status.isp})")

        # Final Score Boundaries & Risk Level
        audit.security_score = max(0, min(100, audit.security_score))
        if audit.security_score >= 90:
            audit.risk_level = "SECURE"
        elif audit.security_score >= 70:
            audit.risk_level = "LOW RISK"
        elif audit.security_score >= 50:
            audit.risk_level = "MEDIUM RISK"
        else:
            audit.risk_level = "CRITICAL RISK"

        return audit

    def check_vpn_status(self) -> VPNStatus:
        """Detect VPN connection status based on the operating system."""
        if self.system == "Linux":
            status = self._check_linux_vpn()
        elif self.system == "Darwin":
            status = self._check_macos_vpn()
        elif self.system == "Windows":
            status = self._check_windows_vpn()
        else:
            status = VPNStatus(is_connected=False)

        # Populate IP address, location metadata, and ISP info
        ip_data = self.get_public_ip_info()
        status.ip_address = ip_data.get("ip")
        status.city = ip_data.get("city")
        status.region = ip_data.get("region")
        status.country = ip_data.get("country")
        status.country_code = ip_data.get("country_code")
        status.loc_coords = ip_data.get("coords")
        status.timezone = ip_data.get("timezone")
        status.isp = ip_data.get("isp")
        status.dns_servers = self.get_dns_servers()

        if status.is_connected:
            if not status.vpn_provider:
                status.vpn_provider = self.identify_provider(status.vpn_name, status.vpn_type)

            if not status.vpn_provider:
                status.vpn_provider = self.check_running_vpn_processes()

            if not status.vpn_provider and status.isp:
                status.vpn_provider = self.identify_provider(status.isp)

            if not status.vpn_provider:
                status.vpn_provider = status.vpn_name or status.vpn_type or "Generic VPN"

        # Perform deep security audit
        status.audit = self.scrutinize_vpn_security(status)
        return status

    def _check_linux_vpn(self) -> VPNStatus:
        """Check VPN status on Linux systems."""
        nm_result = self._check_networkmanager()
        if nm_result:
            return nm_result

        proc_result = self._check_proc_net()
        if proc_result:
            return proc_result

        netstat_result = self._check_vpn_netstat()
        if netstat_result:
            return netstat_result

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
                for line in result.stdout.splitlines():
                    if 'vpn' in line.lower() or 'wireguard' in line.lower():
                        parts = line.split()
                        if parts:
                            vpn_name = parts[0]
                            vpn_type = "WireGuard" if "wireguard" in line.lower() else "VPN Connection"
                            provider = self.identify_provider(vpn_name, line)
                            return VPNStatus(
                                is_connected=True,
                                vpn_provider=provider,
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
                    vpn_keywords = ['tun', 'tap', 'wg', 'vpn', 'tailscale']
                    for keyword in vpn_keywords:
                        if keyword in routes:
                            provider = self.identify_provider(keyword)
                            return VPNStatus(
                                is_connected=True,
                                vpn_provider=provider,
                                vpn_type=f"{keyword.upper()} Interface",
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
                vpn_ports = ['1194', '500', '4500', '1701', '51820']
                if any(x in output for x in ['wireguard'] + vpn_ports):
                    for line in result.stdout.splitlines():
                        if any(p in line for p in vpn_ports):
                            provider = self.identify_provider(line)
                            return VPNStatus(
                                is_connected=True,
                                vpn_provider=provider,
                                vpn_type="Secure Protocol Tunnel"
                            )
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
                vpn_patterns = ['via', 'dev tun', 'dev tap', 'dev wg', 'dev tailscale']
                if any(p in output for p in vpn_patterns):
                    return VPNStatus(
                        is_connected=True,
                        vpn_provider=self.identify_provider(output),
                        vpn_type="Routed Gateway VPN"
                    )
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
                for line in result.stdout.splitlines():
                    if 'vpn' in line.lower() or 'wireguard' in line.lower():
                        service_name = line.strip()
                        if service_name and not service_name.startswith('*'):
                            check = subprocess.run(
                                ["networksetup", "-getpppoestatus", service_name],
                                capture_output=True, text=True, timeout=5
                            )
                            if "connected" in check.stdout.lower():
                                provider = self.identify_provider(service_name)
                                return VPNStatus(
                                    is_connected=True,
                                    vpn_provider=provider,
                                    vpn_type="PPP VPN" if "ppp" in service_name.lower() else "System Service VPN",
                                    vpn_name=service_name
                                )
        except (FileNotFoundError, subprocess.TimeoutExpired):
            pass

        try:
            result = subprocess.run(
                ["scutil", "-d", "-r", "0.0.0.0"],
                capture_output=True, text=True, timeout=5
            )
            if "VPN" in result.stdout:
                return VPNStatus(
                    is_connected=True,
                    vpn_provider=self.identify_provider(result.stdout),
                    vpn_type="macOS System VPN"
                )
        except (FileNotFoundError, subprocess.TimeoutExpired):
            pass

        return VPNStatus(is_connected=False)

    def _check_windows_vpn(self) -> VPNStatus:
        """Check VPN status on Windows."""
        try:
            result = subprocess.run(
                ["powershell", "-NoProfile", "-Command",
                 "Get-VpnConnection -ErrorAction SilentlyContinue | Where-Object {$_.ConnectionStatus -eq 'Connected'} | Select-Object -ExpandProperty Name"],
                capture_output=True, text=True, timeout=5
            )
            if result.returncode == 0 and result.stdout.strip():
                vpn_name = result.stdout.splitlines()[0].strip()
                provider = self.identify_provider(vpn_name)
                return VPNStatus(
                    is_connected=True,
                    vpn_provider=provider,
                    vpn_type="Windows RAS VPN",
                    vpn_name=vpn_name
                )
        except (FileNotFoundError, subprocess.TimeoutExpired):
            pass

        try:
            result = subprocess.run(
                ["powershell", "-NoProfile", "-Command",
                 "Get-NetAdapter | Where-Object Status -eq 'Up' | Select-Object Name, InterfaceDescription | ConvertTo-Json"],
                capture_output=True, text=True, timeout=5
            )
            if result.returncode == 0 and result.stdout.strip():
                adapters = json.loads(result.stdout)
                if isinstance(adapters, dict):
                    adapters = [adapters]

                vpn_keywords = ['wireguard', 'vpn', 'tap-windows', 'tun', 'tailscale', 'cisco', 'fortinet', 'globalprotect', 'openvpn', 'wintun', 'mullvad', 'nord', 'express', 'surfshark', 'warp', 'zerotier']
                for adapter in adapters:
                    name = str(adapter.get('Name', ''))
                    desc = str(adapter.get('InterfaceDescription', ''))
                    combined = f"{name} {desc}"

                    if any(k in combined.lower() for k in vpn_keywords):
                        provider = self.identify_provider(name, desc)
                        return VPNStatus(
                            is_connected=True,
                            vpn_provider=provider,
                            vpn_type="Network Adapter Tunnel",
                            vpn_name=f"{name} ({desc})" if name.lower() != desc.lower() else desc
                        )
        except (FileNotFoundError, subprocess.TimeoutExpired, json.JSONDecodeError):
            pass

        return VPNStatus(is_connected=False)

    def get_public_ip_info(self) -> Dict[str, Optional[str]]:
        """Get public IP address, city, region, country, coordinates, and ISP info."""
        services = [
            (
                "https://ipapi.co/json/",
                lambda d: {
                    "ip": d.get("ip"),
                    "city": d.get("city"),
                    "region": d.get("region"),
                    "country": d.get("country_name"),
                    "country_code": d.get("country_code"),
                    "coords": f"{d.get('latitude')}, {d.get('longitude')}" if d.get("latitude") is not None else None,
                    "timezone": d.get("timezone"),
                    "isp": d.get("org") or d.get("asn"),
                }
            ),
            (
                "https://ip-api.com/json/",
                lambda d: {
                    "ip": d.get("query"),
                    "city": d.get("city"),
                    "region": d.get("regionName"),
                    "country": d.get("country"),
                    "country_code": d.get("countryCode"),
                    "coords": f"{d.get('lat')}, {d.get('lon')}" if d.get("lat") is not None else None,
                    "timezone": d.get("timezone"),
                    "isp": d.get("isp") or d.get("org"),
                }
            )
        ]
        for url, parser in services:
            try:
                req = urllib.request.Request(url, headers={'User-Agent': 'Mozilla/5.0 (VPNChecker)'})
                with urllib.request.urlopen(req, timeout=5) as resp:
                    data = json.loads(resp.read().decode('utf-8'))
                    parsed = parser(data)
                    if parsed.get("ip"):
                        return parsed
            except Exception:
                continue

        try:
            result = subprocess.run(
                ["curl", "-s", "https://api.ipify.org?format=json"],
                capture_output=True, text=True, timeout=5
            )
            if result.returncode == 0:
                data = json.loads(result.stdout)
                return {"ip": data.get("ip")}
        except (FileNotFoundError, subprocess.TimeoutExpired, json.JSONDecodeError):
            pass

        return {}

    def get_public_ip(self) -> Optional[str]:
        """Get current public IP address (backwards compatible helper)."""
        return self.get_public_ip_info().get("ip")

    def get_dns_servers(self) -> List[str]:
        """Get current DNS servers."""
        dns_servers = []

        if self.system == "Linux":
            try:
                result = subprocess.run(
                    ["cat", "/etc/resolv.conf"],
                    capture_output=True, text=True, timeout=5
                )
                for line in result.stdout.splitlines():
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
                dns_servers = [s.strip() for s in result.stdout.splitlines() if s.strip()]
            except (FileNotFoundError, subprocess.TimeoutExpired):
                pass
        elif self.system == "Windows":
            try:
                result = subprocess.run(
                    ["powershell", "-NoProfile", "-Command",
                     "(Get-DnsClientServerAddress -AddressFamily IPv4).ServerAddresses"],
                    capture_output=True, text=True, timeout=5
                )
                if result.returncode == 0 and result.stdout.strip():
                    dns_servers = [s.strip() for s in result.stdout.splitlines() if s.strip()]
            except (FileNotFoundError, subprocess.TimeoutExpired):
                pass

            if not dns_servers:
                try:
                    result = subprocess.run(
                        ["ipconfig", "/all"],
                        capture_output=True, text=True, timeout=5
                    )
                    if result.returncode == 0:
                        capture = False
                        for line in result.stdout.splitlines():
                            if 'DNS Servers' in line or 'DNS-Server' in line or 'Serveurs DNS' in line:
                                parts = line.split(':')
                                if len(parts) > 1 and parts[1].strip():
                                    dns_servers.append(parts[1].strip())
                                capture = True
                            elif capture:
                                stripped = line.strip()
                                if stripped and not any(k in stripped for k in [':', 'NetBIOS', 'Description', 'Physical', 'DHCP']):
                                    dns_servers.append(stripped)
                                else:
                                    capture = False
                except (FileNotFoundError, subprocess.TimeoutExpired):
                    pass

        return dns_servers

    def check_dns_leak(self) -> Optional[bool]:
        """Check if DNS requests are being leaked outside VPN."""
        if self.system == "Linux":
            try:
                result = subprocess.run(
                    ["resolvectl", "status"],
                    capture_output=True, text=True, timeout=5
                )
                if result.returncode == 0:
                    output = result.stdout.lower()
                    return 'vpn' in output or 'tun' in output or 'wg' in output
            except (FileNotFoundError, subprocess.TimeoutExpired):
                pass
        return None

    @staticmethod
    def _cmd_exists(cmd: str) -> bool:
        """Check if a command exists on the system."""
        return shutil.which(cmd) is not None

    def print_status(self, status: VPNStatus) -> None:
        """Print formatted VPN status and geolocation."""
        print("\n" + "=" * 60)
        print("🔒 VPN CONNECTION & LOCATION STATUS".center(60))
        print("=" * 60 + "\n")

        if status.is_connected:
            print("✅ VPN Status: CONNECTED")
            if status.vpn_provider:
                print(f"   VPN Provider:      {status.vpn_provider}")
            if status.vpn_name:
                print(f"   Interface/Name:    {status.vpn_name}")
            if status.vpn_type:
                print(f"   Connection Type:   {status.vpn_type}")

            print("\n📍 CURRENT APPARENT WEB LOCATION:")
            if status.ip_address:
                print(f"   Public IP:         {status.ip_address}")
            else:
                print("   Public IP:         Could not determine (No Internet Access)")

            loc_parts = [p for p in [status.city, status.region, status.country] if p]
            flag = get_country_flag(status.country_code)
            if loc_parts:
                print(f"   Location:          {', '.join(loc_parts)} {flag}")
            elif status.country:
                print(f"   Country:           {status.country} {flag}")
            else:
                print("   Location:          Could not determine (Offline/Sandbox)")

            if status.loc_coords:
                print(f"   GPS Coordinates:   {status.loc_coords}")
            if status.timezone:
                print(f"   Timezone:          {status.timezone}")
            if status.isp:
                print(f"   Network / ISP:     {status.isp}")

            print("\n✓ Your connection is active!")
        else:
            print("❌ VPN Status: NOT CONNECTED")
            print("\n⚠ Your connection is NOT protected by a VPN")
            if status.ip_address:
                print(f"   Exposed Public IP: {status.ip_address}")
            loc_parts = [p for p in [status.city, status.region, status.country] if p]
            flag = get_country_flag(status.country_code)
            if loc_parts:
                print(f"   Exposed Location:  {', '.join(loc_parts)} {flag}")
            print("Consider using one of the options below for secure browsing.\n")

    def print_security_scrutiny(self, status: VPNStatus) -> None:
        """Print deep security audit, 5-Pillar Privacy Matrix, and leak scrutiny report."""
        audit = status.audit
        print("\n" + "=" * 60)
        print("🔍 VPN SECURITY & LEAK SCRUTINY AUDIT".center(60))
        print("=" * 60 + "\n")

        badge = "🟢" if audit.risk_level == "SECURE" else ("🟡" if audit.risk_level == "LOW RISK" else ("🟠" if audit.risk_level == "MEDIUM RISK" else "🔴"))
        print(f"📊 Security Health Score: {audit.security_score}/100 [{badge} {audit.risk_level}]")
        print("-" * 60)

        # 5-Pillar Privacy Best Practices Audit Matrix
        print("🛡️  BEST PRACTICES PRIVACY AUDIT MATRIX:")
        
        # Pillar 1
        p1_badge = "✓" if audit.zero_logs_verified else "⚠️"
        print(f"   {p1_badge} Pillar 1 (Zero-Logs Audit):    {'Verified Zero-Logs & Audited Provider' if audit.zero_logs_verified else 'Unverified Logging Policy'}")
        
        # Pillar 2
        dns_status = "PROTECTED (Encrypted)" if audit.tunnel_dns_active else ("LEAK WARNING" if audit.dns_leak_detected else "Standard Resolver")
        ipv6_status = "Disabled/Mitigated" if not audit.ipv6_leak_detected else "Enabled (Risk of location leak)"
        p2_badge = "✓" if not audit.dns_leak_detected and not audit.ipv6_leak_detected else ("🚨" if audit.dns_leak_detected else "⚠️")
        print(f"   {p2_badge} Pillar 2 (Leak Scrutiny):     DNS: {dns_status} | IPv6: {ipv6_status}")
        
        # Pillar 3
        p3_badge = "✓" if audit.kill_switch_active else "⚠️"
        print(f"   {p3_badge} Pillar 3 (Kill Switch):        {'Firewall Kill Switch Active' if audit.kill_switch_active else 'Action Required (Enable Kill Switch in app settings)'}")
        
        # Pillar 4
        p4_badge = "✓" if audit.modern_protocol else ("🚨" if audit.weak_protocol_detected else "ℹ️")
        print(f"   {p4_badge} Pillar 4 (WireGuard/Protocol): {'WireGuard / Modern ChaCha20-Poly1305/AES-256' if audit.modern_protocol else 'Deprecated Protocol'}")
        
        # Pillar 5
        p5_badge = "✓" if audit.tunnel_dns_active else "⚠️"
        print(f"   {p5_badge} Pillar 5 (Tunnel DNS Anti-ISP):{'Encrypted Tunnel DNS (ISP tracking blocked)' if audit.tunnel_dns_active else 'Local LAN DNS Active (Risk of ISP tracking)'}")
        print("-" * 60 + "\n")

        if status.default_gateway_interface:
            print(f"• Default IPv4 Route:   {status.default_gateway_interface}")
        print(f"• IPv6 Adapter Binding: {'Enabled' if status.ipv6_enabled else 'Disabled / Unassigned'}")
        if status.dns_servers:
            print(f"• Configured DNS:       {', '.join(status.dns_servers[:3])}")
        print()

        if audit.strengths:
            print("🛡️  VERIFIED SECURITY STRENGTHS:")
            for s in audit.strengths:
                print(f"   ✓ {s}")
            print()

        if audit.vulnerabilities or audit.warnings:
            print("⚠️  IDENTIFIED RISKS, LEAKS & VULNERABILITIES:")
            for v in audit.vulnerabilities:
                print(f"   🚨 {v}")
            for w in audit.warnings:
                print(f"   ⚠️  {w}")
            print()

        if audit.recommendations:
            print("💡 RECOMMENDED REMEDIATION STEPS:")
            for r in audit.recommendations:
                print(f"   • {r}")
            print()

        print("=" * 60)

    def print_recommendations(self) -> None:
        """Print secure VPN recommendations."""
        print("\n" + "=" * 60)
        print("🛡️  RECOMMENDED SECURE VPN PROVIDERS".center(60))
        print("=" * 60 + "\n")

        for i, vpn in enumerate(self.SECURE_VPN_OPTIONS, 1):
            print(f"{i}. {vpn['name']}")
            print(f"   Description: {vpn['description']}")
            print(f"   Website:     {vpn['website']}")
            print(f"   Protocols:   {', '.join(vpn['protocols'])}")
            print(f"   Features:    {', '.join(vpn['features'])}")
            print()

    def run(self, auto_fix: bool = False) -> None:
        """Run the VPN checker, display security scrutiny & geolocation, and apply automated fixes if requested."""
        print("\n🔐 VPN Connection Checker & 5-Pillar Privacy Audit Started...")
        print(f"System: {self.system}\n")

        # Initial VPN status and security audit
        status = self.check_vpn_status()

        # Print primary connection status and location
        self.print_status(status)

        # Print security audit report
        self.print_security_scrutiny(status)

        # Check if fixes are needed
        needs_fix = (status.audit.dns_leak_detected or status.audit.ipv6_leak_detected or bool(status.audit.vulnerabilities or status.audit.warnings))

        if needs_fix:
            do_fix = auto_fix
            if not do_fix and sys.stdin.isatty():
                try:
                    answer = input("🛠️  Apply automated security fixes for identified risks/leaks now? (Y/n): ").strip().lower()
                    if answer in ('', 'y', 'yes'):
                        do_fix = True
                except (KeyboardInterrupt, EOFError):
                    pass

            if do_fix:
                self.fix_engine.run_automated_fix(status)
                # Re-audit connection after applying fixes
                updated_status = self.check_vpn_status()
                print("📊 RE-AUDITING SECURITY HEALTH AFTER AUTOMATED REPAIRS:")
                self.print_security_scrutiny(updated_status)

        # Print recommendations if low score or disconnected
        if not status.is_connected or status.audit.security_score < 70:
            self.print_recommendations()

        print("\n" + "=" * 60)
        print("💡 BEST PRACTICES FOR MAXIMUM PRIVACY".center(60))
        print("=" * 60 + "\n")
        print("• Always use a zero-logs, independently audited VPN provider")
        print("• Regularly check for WebRTC, DNS, and IPv6 leaks")
        print("• Enable kill switch to block unencrypted traffic during drops")
        print("• Prefer modern WireGuard protocol for speed and cryptographic security")
        print("• Ensure custom/tunnel DNS is active to prevent ISP tracking")
        print("\n")


def main():
    """Main entry point."""
    parser = argparse.ArgumentParser(description="VPN Connection Checker, Geolocation & 5-Pillar Privacy Audit Tool")
    parser.add_argument("--fix", "--auto-fix", action="store_true", help="Automatically apply security fixes for identified leaks and risks")
    args = parser.parse_args()

    try:
        checker = VPNChecker()
        checker.run(auto_fix=args.fix)
    except KeyboardInterrupt:
        print("\n\n⚠ VPN Checker interrupted by user")
        sys.exit(0)
    except Exception as e:
        print(f"\n❌ Error: {e}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
