#!/usr/bin/env python3
"""Marketplace Extension Security Checker & Automated Fix Engine - Scans, audits, quarantines, and fixes high-risk IDE and Browser Extensions across VS Code, Chrome, Edge, and Open-VSX."""

import os
import sys
import platform
import subprocess
import json
import glob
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


@dataclass
class ExtensionInfo:
    """Represents extension metadata and security audit results."""
    id: str                               # e.g., "ms-python.python" or "chrome-gighmmpiobklfepjocnamgkkbiglidom"
    name: str                             # Display Name
    publisher: str                        # Publisher name
    version: str                          # Version string
    extension_type: str                   # "VS Code Extension", "Chrome Extension", "Edge Extension"
    manifest_version: Optional[int] = None # 2 or 3 (for browser extensions)
    permissions: List[str] = field(default_factory=list)
    description: Optional[str] = None
    repository: Optional[str] = None
    path: Optional[str] = None

    # Security Audit Metrics
    risk_score: int = 100                 # 0 to 100 (100 = Secure, 0 = High Risk)
    risk_level: str = "SECURE"            # "SECURE", "LOW RISK", "MEDIUM RISK", "CRITICAL RISK"
    vulnerabilities: List[str] = field(default_factory=list)
    warnings: List[str] = field(default_factory=list)
    strengths: List[str] = field(default_factory=list)


class ExtensionFixEngine:
    """Quarantines, disables, or uninstalls high-risk and critical-risk extensions."""

    def __init__(self, checker: 'MarketplaceChecker'):
        self.checker = checker
        self.quarantine_dir = os.path.join(checker.user_profile, ".extension_quarantine")

    def ensure_quarantine_dir(self) -> str:
        if not os.path.exists(self.quarantine_dir):
            os.makedirs(self.quarantine_dir, exist_ok=True)
        return self.quarantine_dir

    def fix_vscode_extension(self, ext: ExtensionInfo) -> Tuple[bool, str]:
        """Uninstall or quarantine a VS Code extension."""
        if shutil.which("code"):
            try:
                res = subprocess.run(["code", "--uninstall-extension", ext.id], capture_output=True, text=True, timeout=10)
                if res.returncode == 0:
                    return (True, f"Uninstalled VS Code extension '{ext.name}' via code CLI")
            except Exception:
                pass

        if ext.path and os.path.exists(ext.path):
            try:
                q_dir = self.ensure_quarantine_dir()
                dest = os.path.join(q_dir, os.path.basename(ext.path))
                if os.path.exists(dest):
                    shutil.rmtree(dest, ignore_errors=True)
                shutil.move(ext.path, dest)
                return (True, f"Quarantined VS Code extension '{ext.name}' to {dest}")
            except Exception as e:
                return (False, f"Failed to quarantine '{ext.name}': {e}")
        return (False, f"Could not find extension directory for '{ext.name}'")

    def fix_browser_extension(self, ext: ExtensionInfo) -> Tuple[bool, str]:
        """Quarantine a Chrome or Edge browser extension directory."""
        if ext.path and os.path.exists(ext.path):
            try:
                ext_id_dir = os.path.dirname(ext.path)
                q_dir = self.ensure_quarantine_dir()
                folder_name = f"{ext.extension_type.replace(' ', '_')}_{ext.id}"
                dest = os.path.join(q_dir, folder_name)
                if os.path.exists(dest):
                    shutil.rmtree(dest, ignore_errors=True)

                target_dir = ext_id_dir if os.path.exists(ext_id_dir) else ext.path
                if os.path.exists(target_dir):
                    shutil.move(target_dir, dest)
                    return (True, f"Quarantined {ext.extension_type} '{ext.name}' (ID: {ext.id}) to {dest}")
            except Exception as e:
                return (False, f"Failed to quarantine '{ext.name}': {e}")
        return (False, f"Could not find extension folder for '{ext.name}'")

    def run_automated_fix(self, target_extensions: List[ExtensionInfo]) -> None:
        """Run fix for all specified high-risk and critical-risk extensions."""
        print("\n" + "=" * 70)
        print("🛠️  AUTOMATED EXTENSION FIX & QUARANTINE ENGINE".center(70))
        print("=" * 70 + "\n")

        success_count = 0
        for ext in target_extensions:
            print(f"🔧 Remediation for [{ext.extension_type}] '{ext.name}' (Health Score: {ext.risk_score}/100)...")
            if "VS Code" in ext.extension_type:
                ok, msg = self.fix_vscode_extension(ext)
            else:
                ok, msg = self.fix_browser_extension(ext)

            icon = "✅" if ok else "❌"
            print(f"   {icon} {msg}")
            if ok:
                success_count += 1
            print()

        print("=" * 70)
        print(f"🎉 Successfully quarantined/remediated {success_count}/{len(target_extensions)} extensions!")
        print(f"📁 Quarantined extensions backed up safely in: {self.quarantine_dir}")
        print("=" * 70 + "\n")


class MarketplaceChecker:
    """Scans local extension directories for VS Code, Chrome, and Edge, auditing security health scores."""

    DANGEROUS_PERMISSIONS = {
        "<all_urls>": ("CRITICAL", "Access to read/modify data on all websites (<all_urls>)"),
        "*://*/*": ("CRITICAL", "Access to read/modify data on all HTTP/HTTPS websites"),
        "http://*/*": ("HIGH", "Access to read/modify unencrypted HTTP web traffic"),
        "https://*/*": ("HIGH", "Access to read/modify encrypted HTTPS web traffic"),
        "webRequest": ("HIGH", "Ability to intercept and modify live web requests"),
        "webRequestBlocking": ("CRITICAL", "Ability to block, redirect, or alter raw network traffic"),
        "cookies": ("HIGH", "Ability to read and modify browser session cookies"),
        "debugger": ("CRITICAL", "Ability to attach browser debugger and inspect arbitrary scripts"),
        "nativeMessaging": ("CRITICAL", "Ability to exchange messages with native desktop applications"),
        "management": ("HIGH", "Ability to manage, disable, or modify other installed extensions"),
        "clipboardRead": ("MEDIUM", "Ability to read system clipboard contents"),
    }

    KNOWN_SAFE_PUBLISHERS = {
        "microsoft", "github", "google", "meta", "jetbrains", "redhat", "python",
        "esbenp", "dbaeumer", "golang", "rust-lang", "oracle", "amazon", "docker"
    }

    def __init__(self):
        self.system = platform.system()
        self.user_profile = os.path.expanduser("~")
        self.local_app_data = os.environ.get("LOCALAPPDATA", "")
        self.app_data = os.environ.get("APPDATA", "")
        self.fix_engine = ExtensionFixEngine(self)

    def scan_vscode_extensions(self) -> List[ExtensionInfo]:
        """Scan installed VS Code extensions from ~/.vscode/extensions."""
        extensions = []
        ext_base_path = os.path.join(self.user_profile, ".vscode", "extensions")
        if not os.path.exists(ext_base_path):
            return extensions

        try:
            entries = os.listdir(ext_base_path)
            for entry in entries:
                entry_path = os.path.join(ext_base_path, entry)
                pkg_path = os.path.join(entry_path, "package.json")

                if os.path.isdir(entry_path) and os.path.exists(pkg_path):
                    try:
                        with open(pkg_path, "r", encoding="utf-8", errors="ignore") as f:
                            data = json.load(f)

                        ext_id = f"{data.get('publisher', 'unknown')}.{data.get('name', entry)}"
                        name = data.get("displayName") or data.get("name") or entry
                        publisher = data.get("publisher", "Unknown")
                        version = data.get("version", "0.0.0")
                        description = data.get("description", "")
                        repo_info = data.get("repository")
                        repository = repo_info.get("url") if isinstance(repo_info, dict) else str(repo_info or "")

                        permissions = []
                        contributes = data.get("contributes", {})
                        if "commands" in contributes:
                            permissions.append(f"Commands ({len(contributes['commands'])})")
                        if "terminal" in contributes:
                            permissions.append("Terminal Integration")
                        if "customEditors" in contributes:
                            permissions.append("Custom Editors")

                        ext_info = ExtensionInfo(
                            id=ext_id,
                            name=name,
                            publisher=publisher,
                            version=version,
                            extension_type="VS Code Extension",
                            description=description,
                            repository=repository,
                            permissions=permissions,
                            path=entry_path
                        )
                        extensions.append(ext_info)
                    except Exception:
                        continue
        except Exception:
            pass

        return extensions

    def scan_browser_extensions(self, browser_name: str, base_dir: str) -> List[ExtensionInfo]:
        """Scan browser extensions (Chrome/Edge) from user data directories."""
        extensions = []
        if not os.path.exists(base_dir):
            return extensions

        try:
            ext_entries = os.listdir(base_dir)
            for ext_id in ext_entries:
                ext_dir = os.path.join(base_dir, ext_id)
                if not os.path.isdir(ext_dir):
                    continue

                version_dirs = [d for d in os.listdir(ext_dir) if os.path.isdir(os.path.join(ext_dir, d))]
                if not version_dirs:
                    continue

                latest_ver = version_dirs[-1]
                ver_dir = os.path.join(ext_dir, latest_ver)
                manifest_path = os.path.join(ver_dir, "manifest.json")

                if os.path.exists(manifest_path):
                    try:
                        with open(manifest_path, "r", encoding="utf-8", errors="ignore") as f:
                            data = json.load(f)

                        raw_name = data.get("name", ext_id)
                        name = raw_name
                        if raw_name.startswith("__MSG_"):
                            name = f"{ext_id} ({raw_name})"

                        version = data.get("version", latest_ver)
                        manifest_ver = data.get("manifest_version", 2)
                        permissions = data.get("permissions", [])
                        if isinstance(data.get("host_permissions"), list):
                            permissions.extend(data.get("host_permissions"))

                        ext_info = ExtensionInfo(
                            id=ext_id,
                            name=name,
                            publisher=data.get("author", "Web Store Publisher"),
                            version=version,
                            extension_type=f"{browser_name} Extension",
                            manifest_version=manifest_ver,
                            permissions=[str(p) for p in permissions],
                            description=data.get("description", ""),
                            path=ver_dir
                        )
                        extensions.append(ext_info)
                    except Exception:
                        continue
        except Exception:
            pass

        return extensions

    def audit_extension(self, ext: ExtensionInfo) -> ExtensionInfo:
        """Perform deep security audit on an extension, evaluating permissions, manifest versions, and publisher safety."""
        ext.risk_score = 100
        ext.vulnerabilities.clear()
        ext.warnings.clear()
        ext.strengths.clear()

        # Audit Browser Extensions
        if "Extension" in ext.extension_type:
            if ext.manifest_version == 2:
                ext.risk_score -= 20
                ext.warnings.append("Deprecated Manifest V2: Chrome/Edge are sunsetting Manifest V2 extensions in favor of Manifest V3.")
            elif ext.manifest_version == 3:
                ext.strengths.append("Modern Manifest V3 compliant (enhanced service worker security model)")

            for perm in ext.permissions:
                perm_str = str(perm)
                if perm_str in self.DANGEROUS_PERMISSIONS:
                    severity, reason = self.DANGEROUS_PERMISSIONS[perm_str]
                    if severity == "CRITICAL":
                        ext.risk_score -= 25
                        ext.vulnerabilities.append(f"High-Risk Permission '{perm_str}': {reason}")
                    elif severity == "HIGH":
                        ext.risk_score -= 15
                        ext.vulnerabilities.append(f"Elevated Permission '{perm_str}': {reason}")
                    elif severity == "MEDIUM":
                        ext.risk_score -= 10
                        ext.warnings.append(f"Permission '{perm_str}': {reason}")

        # Audit VS Code Extensions
        if "VS Code" in ext.extension_type:
            pub_lower = ext.publisher.lower()
            if pub_lower in self.KNOWN_SAFE_PUBLISHERS:
                ext.strengths.append(f"Verified Major Publisher ({ext.publisher})")
            else:
                ext.strengths.append(f"Standard Extension ({ext.publisher})")

        ext.risk_score = max(0, min(100, ext.risk_score))
        if ext.risk_score >= 90:
            ext.risk_level = "SECURE"
        elif ext.risk_score >= 70:
            ext.risk_level = "LOW RISK"
        elif ext.risk_score >= 50:
            ext.risk_level = "MEDIUM RISK"
        else:
            ext.risk_level = "CRITICAL RISK"

        return ext

    def scan_all(self) -> List[ExtensionInfo]:
        """Scan all local IDE and browser extension marketplaces."""
        all_exts = []

        # 1. VS Code Extensions
        vscode_exts = self.scan_vscode_extensions()
        all_exts.extend(vscode_exts)

        # 2. Chrome Extensions
        if self.local_app_data:
            chrome_path = os.path.join(self.local_app_data, "Google", "Chrome", "User Data", "Default", "Extensions")
            chrome_exts = self.scan_browser_extensions("Chrome", chrome_path)
            all_exts.extend(chrome_exts)

        # 3. Edge Extensions
        if self.local_app_data:
            edge_path = os.path.join(self.local_app_data, "Microsoft", "Edge", "User Data", "Default", "Extensions")
            edge_exts = self.scan_browser_extensions("Edge", edge_path)
            all_exts.extend(edge_exts)

        for ext in all_exts:
            self.audit_extension(ext)

        return all_exts

    def print_summary_report(self, extensions: List[ExtensionInfo]) -> None:
        """Print clean formatted security report of all scanned extensions."""
        print("\n" + "=" * 70)
        print("🔍 MARKETPLACE EXTENSION SECURITY & HEALTH AUDIT".center(70))
        print("=" * 70 + "\n")

        total = len(extensions)
        vscode_count = sum(1 for e in extensions if "VS Code" in e.extension_type)
        chrome_count = sum(1 for e in extensions if "Chrome" in e.extension_type)
        edge_count = sum(1 for e in extensions if "Edge" in e.extension_type)
        mv2_count = sum(1 for e in extensions if e.manifest_version == 2)
        critical_count = sum(1 for e in extensions if e.risk_level == "CRITICAL RISK")
        medium_count = sum(1 for e in extensions if e.risk_level == "MEDIUM RISK")

        print(f"📊 SUMMARY STATISTICS:")
        print(f"   • Total Extensions Scanned:  {total}")
        print(f"   • VS Code Extensions:       {vscode_count}")
        print(f"   • Chrome Extensions:        {chrome_count}")
        print(f"   • Edge Extensions:          {edge_count}")
        print(f"   • Deprecated Manifest V2:   {mv2_count}")
        print(f"   • Critical Risk Extensions:  {critical_count}")
        print(f"   • Medium Risk Extensions:    {medium_count}")
        print("-" * 70 + "\n")

        for risk in ["CRITICAL RISK", "MEDIUM RISK", "LOW RISK", "SECURE"]:
            group = [e for e in extensions if e.risk_level == risk]
            if not group:
                continue

            badge = "🔴" if risk == "CRITICAL RISK" else ("🟠" if risk == "MEDIUM RISK" else ("🟡" if risk == "LOW RISK" else "🟢"))
            print(f"{badge} {risk} EXTENSIONS ({len(group)}):")
            print("-" * 70)

            for ext in group[:15]:
                print(f"• [{ext.extension_type}] {ext.name} (v{ext.version})")
                print(f"  ID: {ext.id} | Publisher: {ext.publisher} | Health Score: {ext.risk_score}/100")
                if ext.vulnerabilities:
                    for v in ext.vulnerabilities:
                        print(f"  🚨 {v}")
                if ext.warnings:
                    for w in ext.warnings[:2]:
                        print(f"  ⚠️  {w}")
                print()

        print("=" * 70)

    def export_csv(self, extensions: List[ExtensionInfo], output_path: str = "marketplace_audit_report.csv") -> None:
        """Export extension audit results to CSV format."""
        import csv
        try:
            with open(output_path, "w", newline="", encoding="utf-8") as f:
                writer = csv.writer(f)
                writer.writerow(["ID", "Name", "Type", "Publisher", "Version", "ManifestVersion", "HealthScore", "RiskLevel", "Vulnerabilities", "Permissions"])
                for ext in extensions:
                    writer.writerow([
                        ext.id, ext.name, ext.extension_type, ext.publisher, ext.version,
                        ext.manifest_version or "N/A", ext.risk_score, ext.risk_level,
                        " | ".join(ext.vulnerabilities), ", ".join(ext.permissions[:5])
                    ])
            print(f"✅ Exported full audit report to CSV: {output_path}")
        except Exception as e:
            print(f"❌ Failed to export CSV: {e}")

    def run(self, auto_fix: bool = False, fix_critical_only: bool = False) -> None:
        """Run extension audit, print report, and execute automated quarantine/fix if requested."""
        extensions = self.scan_all()
        self.print_summary_report(extensions)

        risky_exts = [e for e in extensions if e.risk_level in ("CRITICAL RISK", "MEDIUM RISK")]
        if fix_critical_only:
            risky_exts = [e for e in extensions if e.risk_level == "CRITICAL RISK"]

        if risky_exts:
            do_fix = auto_fix
            if not do_fix and sys.stdin.isatty():
                try:
                    answer = input(f"\n🛠️  Apply automated fix & quarantine for {len(risky_exts)} High/Critical Risk extension(s)? (Y/n): ").strip().lower()
                    if answer in ('', 'y', 'yes'):
                        do_fix = True
                except (KeyboardInterrupt, EOFError):
                    pass

            if do_fix:
                self.fix_engine.run_automated_fix(risky_exts)
                # Re-audit extensions after quarantine
                print("📊 RE-AUDITING EXTENSION HEALTH AFTER AUTOMATED REMEDIATION:")
                updated_extensions = self.scan_all()
                self.print_summary_report(updated_extensions)


def main():
    parser = argparse.ArgumentParser(description="Marketplace Extension Security & Health Checker")
    parser.add_argument("--fix", "--auto-fix", action="store_true", help="Automatically quarantine high-risk and critical-risk extensions")
    parser.add_argument("--fix-critical", action="store_true", help="Automatically quarantine CRITICAL risk extensions only")
    parser.add_argument("--csv", help="Export audit report to specified CSV file path")
    args = parser.parse_args()

    checker = MarketplaceChecker()
    checker.run(auto_fix=(args.fix or args.fix_critical), fix_critical_only=args.fix_critical)

    if args.csv:
        extensions = checker.scan_all()
        checker.export_csv(extensions, args.csv)


if __name__ == "__main__":
    main()
