# LaunchPad — ESP32 Firmware Flasher & Serial Console

A desktop GUI utility built with **PySide6** and **esptool** for flashing ESP32-series microcontrollers (`ESP32`, `ESP32-S2`, `ESP32-S3`, `ESP32-C2`, `ESP32-C3`, `ESP32-C6`, `ESP32-H2`), verifying firmware integrity, and monitoring UART output.

## Key Features

- **Flexible Firmware Sources:**
  - **Local Binary / ESP-IDF Build:** Flash standalone `.bin` images (auto-detecting Application `0x10000` vs. Merged full-flash `0x0` offset) or select an ESP-IDF `build/` folder to parse `flasher_args.json` automatically.
  - **Remote Server (FTP / HTTPS):** Browse remote FTP directories or HTTPS JSON manifests with SHA-256 checksum verification and local caching.
- **Hardware Safety Checks:** Probes target chip ID and MAC address prior to flashing to prevent cross-chip mismatches and unsafe `0x0` application overwrites.
- **Post-Flash Boot Verification:** Monitors serial telemetry after hardware reset to detect boot loops, invalid headers, or panic resets, and logs each session to `flash_audit_log.csv`.
- **Built-in Serial Monitor:** Includes DTR/RTS board reset, configurable baud rates (`9600` to `921600`), timestamps, and serial command transmission.


# LaunchPad — ESP32 Firmware Flasher & Serial Console

A desktop GUI utility built with **PySide6** and **esptool** for flashing ESP32-series microcontrollers (`ESP32`, `ESP32-S2`, `ESP32-S3`, `ESP32-C2`, `ESP32-C3`, `ESP32-C6`, `ESP32-H2`), verifying firmware integrity, and monitoring UART output.

![LaunchPad Interface](screenshot.png)


## Setup & Run from Source

```bash
python -m venv venv
.\venv\Scripts\activate
pip install -r requirements.txt
python launchpad.py