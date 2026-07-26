#!/usr/bin/env python3
"""Setup script for VPN Connection Checker."""

from setuptools import setup, find_packages

with open("README.md", "r", encoding="utf-8") as fh:
    long_description = fh.read()

setup(
    name="vpn-checker",
    version="1.0.0",
    author="VPN Checker Team",
    description="Cross-platform VPN connection detector with secure recommendations",
    long_description=long_description,
    long_description_content_type="text/markdown",
    url="https://github.com/yourusername/vpn-checker",
    py_modules=["vpn_checker"],
    classifiers=[
        "Programming Language :: Python :: 3",
        "Programming Language :: Python :: 3.6",
        "Programming Language :: Python :: 3.7",
        "Programming Language :: Python :: 3.8",
        "Programming Language :: Python :: 3.9",
        "Programming Language :: Python :: 3.10",
        "Programming Language :: Python :: 3.11",
        "License :: OSI Approved :: MIT License",
        "Operating System :: OS Independent",
        "Development Status :: 4 - Beta",
        "Intended Audience :: End Users/Desktop",
        "Intended Audience :: System Administrators",
        "Topic :: System :: Networking",
        "Topic :: Security",
    ],
    python_requires=">=3.6",
    entry_points={
        "console_scripts": [
            "vpn-checker=vpn_checker:main",
        ],
    },
    keywords="vpn checker security privacy wireguard openvpn network",
    project_urls={
        "Bug Reports": "https://github.com/yourusername/vpn-checker/issues",
        "Source": "https://github.com/yourusername/vpn-checker",
        "Documentation": "https://github.com/yourusername/vpn-checker/blob/main/README.md",
    },
)
