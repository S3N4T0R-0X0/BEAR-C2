#!/usr/bin/env python3
"""
fast_file_to_mp3.py — encode any file into an MP3 using 2-band MFSK (MP3X).
1 byte per symbol: high nibble -> band A, low nibble -> band B.
Streams raw PCM into ffmpeg. Pairs with the original file_to_mp3.py decoder
(MAGIC "MP3X", BAND_A/B, SYM_MS=50).
"""

import sys
import os
import struct
import zlib
import time
import shutil
import subprocess
import numpy as np
import reedsolo

# --- Config (MUST match file_to_mp3.py decoder) ---
SAMPLE_RATE = 44100
SYM_MS      = 50

BAND_A_BASE = 1000
BAND_A_STEP = 250
BAND_A_MIN  = BAND_A_BASE - 125
BAND_A_MAX  = BAND_A_BASE + 15 * BAND_A_STEP + 125

BAND_B_BASE = 6000
BAND_B_STEP = 250
BAND_B_MIN  = BAND_B_BASE - 125
BAND_B_MAX  = BAND_B_BASE + 15 * BAND_B_STEP + 125

MAGIC     = b"MP3X"
ECC_BYTES = 32

CHUNK_BYTES = 4096          # symbols (bytes) per stdin write
DISK_SAFETY = 0.85

rs = reedsolo.RSCodec(ECC_BYTES)


def human(n):
    n = float(n)
    for u in ("B", "KB", "MB", "GB", "TB", "PB"):
        if n < 1024:
            return f"{n:.1f} {u}"
        n /= 1024
    return f"{n:.1f} EB"


def build_tone_bank():
    """Precompute 16 combined A+B tones (one per byte value 0x00..0xFF)."""
    sps = int(SAMPLE_RATE * SYM_MS / 1000)
    t   = np.arange(sps) / SAMPLE_RATE
    win = np.hanning(sps)

    # Precompute the 16 single-band tones for A and B
    tones_a = []
    tones_b = []
    for nib in range(16):
        fa = BAND_A_BASE + nib * BAND_A_STEP
        fb = BAND_B_BASE + nib * BAND_B_STEP
        tones_a.append(np.sin(2 * np.pi * fa * t))
        tones_b.append(np.sin(2 * np.pi * fb * t))

    # One combined tone per byte value
    bank = [None] * 256
    for high in range(16):
        for low in range(16):
            # average the two sines so total amplitude stays ~0.5
            combined = 0.25 * (tones_a[high] + tones_b[low]) * win
            bank[(high << 4) | low] = np.int16(
                np.clip(combined, -1.0, 1.0) * 32767
            ).tobytes()
    return bank, sps


def encode_file_to_mp3(input_filepath, output_mp3path, force=False):
    if not os.path.isfile(input_filepath):
        print(f"[-] No such file: {input_filepath}")
        return False

    size = os.path.getsize(input_filepath)
    rs_bytes = ((size + 12) * 255 // 223) + ECC_BYTES + 16
    symbols  = rs_bytes                    # 1 symbol per byte in MP3X
    sps      = int(SAMPLE_RATE * SYM_MS / 1000)
    secs     = symbols * SYM_MS / 1000.0
    est_mp3  = secs * 320_000 / 8

    print(f"[i] Input           : {input_filepath} ({human(size)})")
    print(f"[i] RS-encoded size : ~{rs_bytes:,} bytes (= symbols)")
    print(f"[i] Audio length    : {secs:,.0f} s  (~{secs/3600:.2f} h, ~{secs/86400:.2f} days)")
    print(f"[i] Est. MP3 size   : ~{human(est_mp3)} (streamed)")

    free = shutil.disk_usage(".").free
    if est_mp3 > free * DISK_SAFETY:
        print(f"[-] Not enough disk for the MP3 (~{human(free)} free).")
        return False

    if not force:
        print("\nPress Enter to continue, Ctrl-C to abort. (or re-run with --force)")
        try:
            input()
        except (EOFError, KeyboardInterrupt):
            print("\n[-] Aborted.")
            return False

    with open(input_filepath, "rb") as f:
        data = f.read()
    length = len(data)
    crc = zlib.crc32(data) & 0xFFFFFFFF
    payload = MAGIC + struct.pack(">I", length) + struct.pack(">I", crc) + data

    print("[+] Reed-Solomon encoding...")
    encoded = bytes(rs.encode(payload))
    n_symbols = len(encoded)
    print(f"[+] Encoded: {n_symbols:,} symbols")

    print("[+] Building tone bank (256 combined tones)...")
    tone_bank, _ = build_tone_bank()

    # ffmpeg reads raw s16le mono PCM from stdin, encodes MP3
    cmd = [
        "ffmpeg", "-y", "-threads", "0",
        "-f", "s16le", "-ar", str(SAMPLE_RATE), "-ac", "1",
        "-i", "pipe:0",
        "-codec:a", "libmp3lame", "-b:a", "320k",
        "-compression_level", "0",
        output_mp3path,
    ]
    print("[+] Starting ffmpeg (streaming symbols)...")
    proc = subprocess.Popen(
        cmd, stdin=subprocess.PIPE,
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )

    t0 = time.time()
    written = 0
    try:
        for start in range(0, n_symbols, CHUNK_BYTES):
            chunk = encoded[start:start + CHUNK_BYTES]
            buf = bytearray()
            for b in chunk:
                buf += tone_bank[b]
            try:
                proc.stdin.write(bytes(buf))
            except BrokenPipeError:
                print("\n[-] ffmpeg closed the pipe early. Aborting.")
                proc.kill()
                return False

            written += len(chunk)
            if (start // CHUNK_BYTES) % 8 == 0:
                elapsed = time.time() - t0
                rate = written / max(elapsed, 1e-9)
                eta = (n_symbols - written) / max(rate, 1e-9)
                pct = 100.0 * written / n_symbols
                print(f"    {written:,}/{n_symbols:,} symbols ({pct:6.2f}%)  "
                      f"{rate:,.0f} sym/s  ETA {eta/3600:.2f} h", flush=True)

        proc.stdin.close()
        print("[+] Symbols sent; waiting for ffmpeg to finalize MP3...")
        ret = proc.wait()
        if ret != 0:
            print(f"[-] ffmpeg exited with code {ret}.")
            return False
    except KeyboardInterrupt:
        print("\n[-] Interrupted; killing ffmpeg.")
        try:
            proc.kill()
        except Exception:
            pass
        return False
    finally:
        try:
            proc.stdin.close()
        except Exception:
            pass

    out_size = os.path.getsize(output_mp3path) if os.path.exists(output_mp3path) else 0
    print(f"[+] Done: {output_mp3path} ({human(out_size)})")
    print(f"    Original: {length:,} bytes, CRC32=0x{crc:08X}")
    print(f"    Verify with: python3 file_to_mp3.py {output_mp3path} recovered.bin")
    return True


def main():
    force = "--force" in sys.argv[1:]
    args = [a for a in sys.argv[1:] if a != "--force"]
    if len(args) < 2:
        print("Usage: python3 fast_file_to_mp3.py [--force] <input_file> <output.mp3>")
        sys.exit(1)
    ok = encode_file_to_mp3(args[0], args[1], force=force)
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
