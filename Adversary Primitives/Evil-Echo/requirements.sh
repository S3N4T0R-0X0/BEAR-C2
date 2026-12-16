#!/usr/bin/env bash

set -euo pipefail

echo "[+] Updating package index..."
sudo apt update

echo "[+] Installing build tools and cross-compiler..."
sudo apt install -y \
    build-essential \
    g++ \
    g++-mingw-w64-x86-64 \
    mingw-w64 \
    binutils-mingw-w64-x86-64

echo "[+] Installing ffmpeg (used by file_to_mp3.py)..."
sudo apt install -y ffmpeg

echo "[+] Installing Python 3 and pip..."
sudo apt install -y python3 python3-pip python3-venv

echo "[+] Installing Python packages (numpy, reedsolo)..."
# Prefer pip --user to avoid messing with system site-packages
python3 -m pip install --user --upgrade pip
python3 -m pip install --user numpy reedsolo

echo "[+] Checking for minimp3.h (needed to compile mp3_to_file.cpp)..."
if [ ! -f "minimp3.h" ]; then
    echo "[!] minimp3.h not found in the current directory."
    echo "[!] Downloading it from GitHub..."
    wget -q https://raw.githubusercontent.com/lieff/minimp3/master/minimp3.h -O minimp3.h
    echo "[+] Saved minimp3.h"
else
    echo "[+] minimp3.h already present"
fi

echo "[+] Verifying toolchain..."
if command -v x86_64-w64-mingw32-g++ >/dev/null 2>&1; then
    echo "[+] x86_64-w64-mingw32-g++ found: $(x86_64-w64-mingw32-g++ --version | head -n1)"
else
    echo "[-] x86_64-w64-mingw32-g++ NOT found. Cross-compilation will fail."
    exit 1
fi

if command -v ffmpeg >/dev/null 2>&1; then
    echo "[+] ffmpeg found: $(ffmpeg -version | head -n1)"
else
    echo "[-] ffmpeg NOT found. Encoding MP3s will fail."
    exit 1
fi

if python3 -c "import numpy, reedsolo" 2>/dev/null; then
    echo "[+] Python packages (numpy, reedsolo) OK"
else
    echo "[-] Python packages not importable. Try: python3 -m pip install --user numpy reedsolo"
    exit 1
fi

cat <<'EOF'

============================================================
[+] All requirements installed.

Build the Windows decoder (.exe) from Kali:
    x86_64-w64-mingw32-g++ -O2 -std=c++17 mp3_to_file.cpp \
        -o decode_mp3x.exe -static -lwinhttp -lws2_32

Encode a file into MP3X:
    python3 file_to_mp3.py --force input.bin poc.MP3

Run the decoder on Windows:
    C:\Users\win\Desktop>decode_mp3x.exe
    (reads poc.MP3 from the same folder → writes ll.ps1 → runs it via PowerShell)

Notes:
  - mp3_to_file.cpp links only Windows built-in libraries (WinHTTP), so
    no external DLLs are needed at runtime on Windows.
  - The audio decoding in the .exe uses the embedded minimp3 header — no
    ffmpeg is needed on the Windows machine.
============================================================
EOF
