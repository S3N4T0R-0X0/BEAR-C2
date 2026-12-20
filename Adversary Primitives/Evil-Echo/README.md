# Evil-Echo
A security research tool for covert payload delivery over audio steganography via MP3 files, with automated Windows execution.

> [!CAUTION]
> **Important Notice**: This project is strictly for educational, research, and defensive security purposes only. Unauthorized use of these techniques may violate laws and result in serious legal consequences.


**Evil-Echo** is a POC security research project demonstrating how an arbitrary file can be hidden inside an ordinary MP3 audio track, uploaded to a public cloud storage service, and retrieved and executed automatically on a target Windows machine — **using only the Windows OS's built-in capabilities** (WinHTTP, PowerShell) and no external tools.

<img width="1344" height="756" alt="Untitled" src="https://github.com/user-attachments/assets/071db07b-5ba2-459e-8a3d-f2411e6141fe" />


A special thanks to **[Mohamed Montaser](https://www.linkedin.com/in/m-montaser?utm_source=share_via&utm_content=profile&utm_medium=member_android)** for his valuable contribution to this security research.

It was built as a proof-of-concept to explore:
- Covert-channel data exfiltration / ingress through audio
- Robustness of acoustic modulation against lossy MP3 compression
- Delivery via trusted third-party infrastructure (Google Drive)
- Execution without triggering endpoint AV signatures that rely on known stagers

The core idea is a **2-band MFSK (Multiple Frequency Shift Keying)** modulation scheme — named **"MP3X"** — that encodes 1 byte per audio symbol (50 ms) using two simultaneous tones:

- **Band A** (1 kHz – 4.75 kHz): encodes the high nibble (16 values)
- **Band B** (6 kHz – 9.75 kHz): encodes the low nibble (16 values)

Because the tones are widely separated and use step spacing of 250 Hz, the signal survives lossy MP3 compression at 320 kbps — enough for Reed-Solomon error correction to reconstruct the original bytes even when some symbols are corrupted.

---

## Stage 1: Payload Encoding (File → MP3)

In the first stage, the payload script (`PowerRatankba.ps1`) is converted into an audio file (`poc.MP3`) using the 2-band MFSK (MP3X) encoder. This stage transforms any arbitrary file into a robust, compression-resistant audio signal that looks and behaves like a normal MP3 track.

<img width="653" height="383" alt="Screenshot From 2026-12-16 05-03-50" src="https://github.com/user-attachments/assets/536dabcb-f901-406b-90d7-3cf78a12ef9e" />

**Command:**

```bash
python3 file_to_mp3.py PowerRatankba.ps1 poc.MP3
```

**Observed execution details:**

- Input file: `PowerRatankba.ps1` — 18.1 KB (18,487 bytes)
- RS-encoded size: ~21,201 bytes (symbols)
- Encoded output: 21,155 symbols after Reed-Solomon (255,223) encoding with 32 ECC bytes
- Tone bank: 256 precomputed combined A+B tones (16 high nibbles × 16 low nibbles)
- Audio length: 1,060 seconds (~17 minutes 40 seconds) at 50 ms/symbol
- Estimated & final MP3 size: ~40.4 MB (320 kbps CBR, streamed via ffmpeg libmp3lame)
- Original payload CRC32: `0x619604B8`

**How the encoding works:**

1. The payload is wrapped with a 12-byte header (`MP3X` magic + 4-byte length + 4-byte CRC32).
2. `reedsolo.RSCodec(32)` encodes the payload into 21,155 symbols (each symbol is one byte).
3. Each byte is mapped to a 50 ms audio symbol using two simultaneous sine tones:
   - Band A: `1000 Hz + 250 Hz × high nibble`
   - Band B: `6000 Hz + 250 Hz × low nibble`
4. Raw 16-bit mono PCM at 44.1 kHz is streamed into ffmpeg, producing `poc.MP3` at 320 kbps.

At the same stage on Kali, the Windows decoder is cross-compiled from `mp3_to_file.cpp`:

```bash
x86_64-w64-mingw32-g++ -O2 -std=c++17 mp3_to_file.cpp \
    -o decode_mp3x.exe -static -lwinhttp -lws2_32
```

---

## Stage 2: Cloud Hosting (Google Drive)

In the second stage, the generated `poc.MP3` is uploaded to Google Drive so it can be retrieved by the target Windows machine. This stage leverages a trusted, high-reputation cloud service to host the steganographic audio file, enabling reliable and stealthy delivery over normal HTTPS traffic.

<img width="766" height="263" alt="Screenshot From 2026-12-16 05-09-25" src="https://github.com/user-attachments/assets/2e9e3d56-e481-474e-b27f-195388e03d58" />

**Setup steps:**

1. Open Google Drive (My Drive) in a browser.
2. Upload `poc.MP3` (the 40.4 MB audio file generated in Stage 1).
3. Right-click the uploaded file → Share → set access to "Anyone with the link".
4. Copy the share link (format: `https://drive.google.com/file/d/<FILE_ID>/view?usp=sharing`).
5. Update the `DRIVE_URL` constant in `mp3_to_file.cpp` with this link, then recompile `decode_mp3x.exe`.

<img width="924" height="583" alt="Screenshot From 2026-12-20 04-42-38" src="https://github.com/user-attachments/assets/8c15a6ac-af9c-47cb-af55-bb9a64cf3fbf" />


**Why Google Drive works reliably:**

- The share link is converted by the decoder into a direct-download URL:  
  `https://drive.google.com/uc?export=download&id=<FILE_ID>`
- WinHTTP follows redirects and handles Google Drive's "virus scan confirmation" page by parsing the `confirm=` token if the file is large.
- Because Drive is a trusted, high-reputation domain, the download blends into normal HTTPS traffic and bypasses simple domain blocklists.

**Resulting delivery chain:**

1. Uploaded file: `poc.MP3` on Google Drive (My Drive)
2. Target download path: Windows host → WinHTTP GET → `drive.google.com/uc?export=download&id=<FILE_ID>` → local `poc.MP3`
3. Next step: `decode_mp3x.exe` decodes `poc.MP3` → reconstructs `PowerRatankba.ps1` → executes it via PowerShell.

---

## Stage 3: Target Execution (Windows)

In the third stage, the compiled decode_mp3x.exe is run on the target Windows machine. It downloads the MP3 from Google Drive using only built-in WinHTTP, demultiplexes the 2-band MFSK signal, applies Reed-Solomon error correction, verifies the CRC32, writes the recovered payload, executes it via PowerShell, and optionally installs persistence.

<img width="992" height="539" alt="photo_2026-12-16_05-52-10" src="https://github.com/user-attachments/assets/4921865d-e987-4ca7-87d9-dfa0c1b40a83" />

This completes the end-to-end chain: encode → host → download → decode → execute, using only native Windows components and a normal-looking MP3 file.

## Stage 4: PowerRatankba.ps1 (Backdoor)

This PowerShell script is a reverse shell with persistence, meaning it allows an attacker to gain remote access to the infected machine and ensures it runs every time the system starts.

<img width="1265" height="596" alt="Screenshot From 2026-12-16 06-05-36" src="https://github.com/user-attachments/assets/820ec8a6-83fd-4e17-838d-e15c4a8e9cfc" />

Once connected:

- waits for commands from the attacker.

- executes the commands on the victim’s machine.

- sends the command output back to the attacker.

Persistence (Runs at Startup): The script modifies the Windows Registry (Run key) to automatically start on reboot. Every time the user logs in, the malicious script executes again, ensuring the attacker regains control.

<img width="1366" height="741" alt="Screenshot From 2026-12-20 05-00-08" src="https://github.com/user-attachments/assets/1ce6efe5-c88e-4ec7-87b5-0bb500f14dc5" />


## Security Relevance

This tool demonstrates several techniques relevant to defensive security:

### Steganographic Audio Channels

The MP3X format is a POC for covert data transmission through audio files. Unlike LSB steganography (which is fragile to any lossy codec), MFSK modulation survives MP3 compression because the tones are separated by 250 Hz and occupy a relatively narrow band. Any file (including PowerShell scripts) can be encoded this way.

**Defensive implications:**

- File content inspection (AV, DLP) will not see the payload — it looks like valid MP3 audio
- Network monitoring sees an ordinary MP3 download
- Email attachment scanning is bypassed

### Trusted-Cloud Delivery

Using Google Drive as the delivery mechanism means:

- Traffic goes to a trusted, high-reputation domain (`drive.google.com`)
- TLS is normal
- Content-type inspection at the network layer is difficult (it's an audio file)
