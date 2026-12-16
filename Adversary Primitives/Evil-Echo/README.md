# Evil-Echo
---

A security research tool for covert payload delivery over audio steganography via MP3 files, with automated Windows execution.
Evil-Echo is a POC security research project demonstrating how an arbitrary file can be hidden inside an ordinary MP3 audio track, uploaded to a public cloud storage service, and retrieved and executed automatically on a target Windows machine — **using only the Windows OS's built-in capabilities** (WinHTTP, PowerShell) and no external tools.

<img width="1344" height="756" alt="Untitled" src="https://github.com/user-attachments/assets/47e5413d-4756-4a8f-acd6-4711d37a94f9" />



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





## Security Relevance

This tool demonstrates several techniques relevant to defensive security:
Steganographic audio channels

The MP3X format is a POC for covert data transmission through audio files. Unlike LSB steganography (which is fragile to any lossy codec), MFSK modulation survives MP3 compression because the tones are separated by 250 Hz and occupy a relatively narrow band. Any file (including PowerShell scripts) can be encoded this way.

Defensive implications:

    File content inspection (AV, DLP) will not see the payload — it looks like valid MP3 audio

    Network monitoring sees an ordinary MP3 download

    Email attachment scanning is bypassed

Trusted-cloud delivery

Using Google Drive as the delivery mechanism means:

    Traffic goes to a trusted, high-reputation domain (drive.google.com)

    TLS is normal

    Domain-based blocklists don't apply

    Content-type inspection at the network layer is difficult (it's an audio file)


