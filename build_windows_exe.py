#!/usr/bin/env python3
"""
Build script for creating Windows .exe from vpn_checker.py
Run this on a Windows system to create the .exe file.

Usage on Windows:
    python build_windows_exe.py
"""

import PyInstaller.__main__
import sys

def build_windows_exe():
    """Build Windows executable using PyInstaller."""
    args = [
        'vpn_checker.py',
        '--onefile',                           # Single executable file
        '--windowed',                          # No console window
        '--name=vpn-checker',                  # Output filename
        '--icon=NONE',                         # Icon (can be customized)
        '--add-data=README.md:.',             # Include documentation
        '--distpath=./dist/windows',           # Output directory
        '--buildpath=./build/windows',         # Build directory
        '--specpath=./spec',                   # Spec files directory
        '--clean',                             # Clean previous builds
    ]

    print("Building Windows .exe for VPN Checker...")
    print("This may take a minute...\n")

    try:
        PyInstaller.__main__.run(args)
        print("\n" + "="*60)
        print("✅ BUILD SUCCESSFUL!")
        print("="*60)
        print("\nYour Windows executable is ready:")
        print("  📁 Location: dist/windows/vpn-checker.exe")
        print("\nYou can now distribute this .exe file to Windows users.")
        print("No Python installation required on the target system!")
        return 0
    except Exception as e:
        print(f"\n❌ BUILD FAILED: {e}", file=sys.stderr)
        return 1

if __name__ == '__main__':
    sys.exit(build_windows_exe())
