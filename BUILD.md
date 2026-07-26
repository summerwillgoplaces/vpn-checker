# Building Executables for VPN Checker

This guide explains how to create standalone executables for different platforms.

## Overview

VPN Checker can be packaged as a standalone executable for easy distribution. No Python installation is required on the target system.

- **Windows**: `vpn-checker.exe` (7-10 MB)
- **macOS**: `vpn-checker` (7-10 MB)
- **Linux**: `vpn-checker` (7-10 MB)

## Prerequisites

### All Platforms
```bash
pip install pyinstaller
```

### Optional
- For custom icons on Windows/macOS, have an `.ico` file ready

## Building on Windows

### Option 1: Automated Build Script (Recommended)

```bash
python build_windows_exe.py
```

Output: `dist/windows/vpn-checker.exe`

### Option 2: Manual Build

```bash
pyinstaller --onefile ^
    --windowed ^
    --name=vpn-checker ^
    --distpath=./dist/windows ^
    --buildpath=./build/windows ^
    vpn_checker.py
```

Output: `dist/windows/vpn-checker.exe`

### Testing on Windows

```bash
# Run the executable
dist\windows\vpn-checker.exe

# Or from command line
.\dist\windows\vpn-checker.exe
```

## Building on macOS

```bash
pyinstaller --onefile \
    --windowed \
    --name=vpn-checker \
    --distpath=./dist/macos \
    --buildpath=./build/macos \
    vpn_checker.py
```

Output: `dist/macos/vpn-checker`

To create a .app bundle (optional):
```bash
pyinstaller --onedir \
    --windowed \
    --name=vpn-checker \
    --distpath=./dist/macos \
    --buildpath=./build/macos \
    vpn_checker.py
```

## Building on Linux

```bash
pyinstaller --onefile \
    --windowed \
    --name=vpn-checker \
    --distpath=./dist/linux \
    --buildpath=./build/linux \
    vpn_checker.py
```

Output: `dist/linux/vpn-checker`

### Making it executable
```bash
chmod +x dist/linux/vpn-checker
```

## Advanced: Custom Icon

### Windows Icon (.ico)

1. Create or find a `.ico` file (256x256 or larger)
2. Place it in the project directory as `icon.ico`
3. Build with:

```bash
pyinstaller --onefile \
    --windowed \
    --name=vpn-checker \
    --icon=icon.ico \
    vpn_checker.py
```

### macOS Icon (.icns)

1. Create an `.icns` file from your image
2. Build with:

```bash
pyinstaller --onefile \
    --windowed \
    --name=vpn-checker \
    --icon=icon.icns \
    vpn_checker.py
```

## Build Configuration Options

| Flag | Purpose |
|------|---------|
| `--onefile` | Single executable file (vs. folder with dependencies) |
| `--windowed` | No console window (for GUI apps) |
| `--name=NAME` | Output executable name |
| `--icon=PATH` | Custom icon file |
| `--distpath=PATH` | Output directory for the executable |
| `--buildpath=PATH` | Temporary build directory |
| `--specpath=PATH` | Directory for .spec files |
| `--clean` | Remove previous builds before starting |
| `--add-data=SRC:DST` | Include data files |

## Troubleshooting

### "PyInstaller not found"
```bash
pip install pyinstaller
```

### Large executable size
The executable includes Python runtime (7-10 MB is normal for bundled Python apps).

### Antivirus warnings
Standalone executables sometimes trigger antivirus software due to compression. This is normal and doesn't indicate malware.

### "No module named vpn_checker"
Make sure you're running the build from the project root directory where `vpn_checker.py` is located.

### Windows Defender SmartScreen warning
This can occur with newly built executables. It's a false positive. You can:
1. Click "More info" → "Run anyway"
2. Build and sign the executable with a code signing certificate
3. Report it to Microsoft if it's a consistent issue

## Distribution

### Sharing the Executable

1. **Windows Users**
   - Share `dist/windows/vpn-checker.exe`
   - No installation needed, just run the .exe file

2. **macOS Users**
   - Share `dist/macos/vpn-checker` (or .app bundle)
   - Make it executable: `chmod +x vpn-checker`

3. **Linux Users**
   - Share `dist/linux/vpn-checker`
   - Make it executable: `chmod +x vpn-checker`

### Creating a Release

1. Build executables for all platforms
2. Organize into folders:
   ```
   vpn-checker-v1.0.0/
   ├── windows/
   │   └── vpn-checker.exe
   ├── macos/
   │   └── vpn-checker
   └── linux/
       └── vpn-checker
   ```
3. Create a `.zip` or `.tar.gz` archive
4. Upload to GitHub Releases or your distribution platform

## CI/CD Automation

For automated builds on each commit, add this GitHub Actions workflow:

`.github/workflows/build.yml`:
```yaml
name: Build Executables

on:
  push:
    tags:
      - 'v*'

jobs:
  build:
    runs-on: ${{ matrix.os }}
    strategy:
      matrix:
        os: [windows-latest, macos-latest, ubuntu-latest]

    steps:
      - uses: actions/checkout@v3
      - uses: actions/setup-python@v4
        with:
          python-version: '3.11'
      
      - name: Install PyInstaller
        run: pip install pyinstaller
      
      - name: Build executable
        run: pyinstaller --onefile vpn_checker.py
      
      - name: Upload artifact
        uses: actions/upload-artifact@v3
        with:
          name: vpn-checker-${{ matrix.os }}
          path: dist/
```

## Notes

- Always test the built executable on the target platform before distribution
- Include the README.md with distributed executables for instructions
- Consider creating a simple installer for Windows users (NSIS, InnoSetup)
- For continuous releases, automate builds with CI/CD (GitHub Actions, GitLab CI)

## License

These build scripts and instructions are part of the VPN Checker project and are under the MIT License.
