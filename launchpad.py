import csv
import ftplib
import hashlib
import io
import json
import os
import re
import shutil
import struct
import sys
import time
import urllib.request
from datetime import datetime

import esptool
import serial
import serial.tools.list_ports

from PySide6.QtCore import Qt, QThread, Signal
from PySide6.QtGui import QFont, QIcon
from PySide6.QtWidgets import (
    QApplication,
    QCheckBox,
    QComboBox,
    QDialog,
    QDialogButtonBox,
    QFileDialog,
    QFormLayout,
    QFrame,
    QHBoxLayout,
    QInputDialog,
    QLabel,
    QLineEdit,
    QMessageBox,
    QProgressBar,
    QPushButton,
    QRadioButton,
    QTextEdit,
    QVBoxLayout,
    QWidget,
)
from shiboken6 import isValid

# --- DEFAULT BRANDING & STATION CONFIGURATION ---
APP_VERSION = "v4.1"

DEFAULT_CONFIG = {
    "brand_name": "EMBEDDED STUDIO",
    "app_title": "LaunchPad",
    "app_subtitle": f"ESP32 Firmware Flasher & Serial Console  •  {APP_VERSION}",
    "operator": "Developer",
    "use_cache": True,
    "remote_type": "ftp",  # "ftp" or "http"
    "manifest_url": "https://example.com/firmware/manifest.json",
    "ftp_host": "",
    "ftp_port": 21,
    "ftp_user": "",
    "ftp_pass": "",
    "ftp_dir": "/",
    "ftp_saved_dirs": ["/"],
}

# --- MODERN TEAL & NAVY THEME PALETTE ---
THEME_STYLESHEET = """
QWidget#root {
    background-color: #f8fafc;
    color: #0f172a;
    font-family: "Segoe UI";
}
QFrame#card {
    background-color: #ffffff;
    border: 1px solid #e2e8f0;
    border-radius: 10px;
}
QFrame#card QLabel, QFrame#card QCheckBox, QFrame#card QRadioButton {
    color: #0f172a;
}
QRadioButton {
    spacing: 7px;
}
QRadioButton::indicator {
    width: 13px;
    height: 13px;
    border-radius: 7px;
    border: 2px solid #94a3b8;
    background-color: #ffffff;
}
QRadioButton::indicator:hover {
    border-color: #0d9488;
}
QRadioButton::indicator:checked {
    border: 2px solid #0d9488;
    background-color: #0d9488;
}
QCheckBox {
    spacing: 7px;
}
QCheckBox::indicator {
    width: 14px;
    height: 14px;
    border-radius: 3px;
    border: 1.5px solid #94a3b8;
    background-color: #ffffff;
}
QCheckBox::indicator:hover {
    border-color: #0d9488;
}
QCheckBox::indicator:checked {
    border: 1.5px solid #0d9488;
    background-color: #0d9488;
}
QLineEdit, QComboBox {
    background-color: #ffffff;
    color: #0f172a;
    border: 1px solid #cbd5e1;
    border-radius: 6px;
    padding: 5px 10px;
    min-height: 22px;
}
QLineEdit:focus, QComboBox:focus {
    border: 1px solid #0d9488;
}
QLineEdit:read-only {
    background-color: #f8fafc;
    color: #334155;
}
QComboBox::drop-down {
    border: none;
    width: 22px;
}
QPushButton {
    background-color: #ffffff;
    color: #0f172a;
    border: 1px solid #cbd5e1;
    border-radius: 6px;
    padding: 5px 12px;
    font-weight: 500;
}
QPushButton:hover {
    background-color: #f0fdfa;
    border-color: #0d9488;
    color: #0f766e;
}
QPushButton:pressed {
    background-color: #ccfbf1;
}
QPushButton:disabled {
    background-color: #f1f5f9;
    color: #94a3b8;
    border-color: #e2e8f0;
}
QProgressBar {
    background-color: #e2e8f0;
    border: none;
    border-radius: 5px;
}
QProgressBar::chunk {
    background-color: #0d9488;
    border-radius: 5px;
}
"""

CHIP_ID_MAP = {
    0x0000: "ESP32",
    0x0002: "ESP32-S2",
    0x0005: "ESP32-C3",
    0x0009: "ESP32-S3",
    0x000C: "ESP32-C2",
    0x000D: "ESP32-C6",
    0x0010: "ESP32-H2",
}

ANSI_ESCAPE_RE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]?|\x1b")


def app_base_dir() -> str:
    """Directory where the .exe or .py script resides (for config, cache, and QC CSV logs)."""
    if getattr(sys, "frozen", False):
        return os.path.dirname(sys.executable)
    return os.path.dirname(os.path.abspath(__file__))


def resource_path(relative_path: str) -> str:
    """Resolve external or PyInstaller-bundled asset paths."""
    external = os.path.join(app_base_dir(), relative_path)
    if os.path.exists(external):
        return external
    bundled = getattr(sys, "_MEIPASS", os.path.dirname(os.path.abspath(__file__)))
    return os.path.join(bundled, relative_path)


def load_config() -> dict:
    cfg = dict(DEFAULT_CONFIG)
    cfg_path = os.path.join(app_base_dir(), "loader_config.json")
    if os.path.isfile(cfg_path):
        try:
            with open(cfg_path, "r", encoding="utf-8") as f:
                loaded = json.load(f)
                cfg.update(loaded)
        except Exception:
            pass

    cur_dir = cfg.get("ftp_dir", "/") or "/"
    saved = list(cfg.get("ftp_saved_dirs") or [])
    if cur_dir not in saved:
        saved.insert(0, cur_dir)
    cfg["ftp_saved_dirs"] = saved
    return cfg


def save_config(cfg: dict):
    cfg_path = os.path.join(app_base_dir(), "loader_config.json")
    with open(cfg_path, "w", encoding="utf-8") as f:
        json.dump(cfg, f, indent=2)


def append_qc_audit_log(row: dict):
    """Append a flashing audit record to flash_audit_log.csv next to the executable."""
    csv_path = os.path.join(app_base_dir(), "flash_audit_log.csv")
    fieldnames = [
        "Timestamp",
        "Operator",
        "Brand",
        "Target_Chip",
        "MAC_Address",
        "Port",
        "Source",
        "Firmware",
        "Offset",
        "SHA256",
        "Duration_Sec",
        "Status",
        "Details",
    ]
    file_exists = os.path.isfile(csv_path)
    try:
        with open(csv_path, "a", newline="", encoding="utf-8") as f:
            writer = csv.DictWriter(f, fieldnames=fieldnames)
            if not file_exists:
                writer.writeheader()
            writer.writerow({k: row.get(k, "") for k in fieldnames})
    except Exception:
        pass


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def inspect_firmware_bin(bin_path: str) -> dict:
    """Inspect a firmware .bin file to detect image type, target chip architecture, and flash offset."""
    info = {
        "kind": "unknown",
        "chip": "",
        "summary": "Unknown binary format",
        "recommended_addr": "0x10000",
    }
    try:
        with open(bin_path, "rb") as f:
            header = f.read(0x9000)

        # Parse ESP image header (0xE9) chip_id at bytes 12..14
        if len(header) >= 14 and header[0] == 0xE9:
            chip_id = struct.unpack("<H", header[12:14])[0]
            info["chip"] = CHIP_ID_MAP.get(chip_id, "")

        # Check for ESP-IDF esp_app_desc_t magic (0xABCD5432) at offset 32 (0x20)
        if len(header) >= 176 and header[32:36] == b"\x32\x54\xcd\xab":
            ver = header[48:80].split(b"\x00", 1)[0].decode("utf-8", errors="ignore")
            proj = header[80:112].split(b"\x00", 1)[0].decode("utf-8", errors="ignore")
            idf = header[144:176].split(b"\x00", 1)[0].decode("utf-8", errors="ignore")
            chip_txt = f"  |  Target: {info['chip']}" if info["chip"] else ""
            info["kind"] = "app"
            info["summary"] = f"Application Binary{chip_txt}  |  Project: {proj}  |  Version: {ver}  |  IDF: {idf}"
            info["recommended_addr"] = "0x10000"
            return info

        # Check for partition table magic (0xAA 0x50) at offset 0x8000 (Merged full-flash image)
        if len(header) >= 0x8002 and header[0x8000:0x8002] == b"\xaa\x50":
            chip_txt = f" ({info['chip']})" if info["chip"] else ""
            info["kind"] = "merged"
            info["summary"] = f"Merged Full-Flash Image{chip_txt} (Bootloader + Partition Table + App)"
            info["recommended_addr"] = "0x0"
            return info

        if len(header) > 0 and header[0] == 0xE9:
            chip_txt = f" ({info['chip']})" if info["chip"] else ""
            info["kind"] = "bootloader_or_merged"
            info["summary"] = f"Firmware Image Header{chip_txt} — verify offset before programming"
            info["recommended_addr"] = "0x0"
    except Exception as exc:
        info["summary"] = f"Could not inspect file: {exc}"
    return info


def parse_idf_build_dir(build_dir: str) -> tuple[list[tuple[str, str]], str]:
    """Parse ESP-IDF build/flasher_args.json to collect all partition binaries and offsets."""
    args_file = os.path.join(build_dir, "flasher_args.json")
    if not os.path.isfile(args_file):
        raise FileNotFoundError("flasher_args.json not found in the selected build folder.")

    with open(args_file, "r", encoding="utf-8") as f:
        data = json.load(f)

    flash_files = data.get("flash_files", {})
    if not flash_files:
        raise ValueError("No flash_files entries found in flasher_args.json.")

    pairs = []
    for offset, rel_path in sorted(flash_files.items(), key=lambda item: int(item[0], 16)):
        full_path = os.path.normpath(os.path.join(build_dir, rel_path))
        if not os.path.isfile(full_path):
            raise FileNotFoundError(f"Missing binary referenced by build: {full_path}")
        pairs.append((offset, full_path))

    chip = data.get("extra_esptool_args", {}).get("chip", "esp32").upper()
    return pairs, chip


class BrandedSplashScreen(QWidget):
    """Frameless loading screen displayed during application initialization."""

    def __init__(self, cfg: dict):
        super().__init__()
        self.setWindowFlags(Qt.SplashScreen | Qt.FramelessWindowHint | Qt.WindowStaysOnTopHint)
        self.setAttribute(Qt.WA_TranslucentBackground)
        self.setFixedSize(460, 240)

        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)

        frame = QFrame()
        frame.setStyleSheet(
            "QFrame { background-color: #0b192c; border: 1px solid #1e3a5f; border-radius: 12px; }"
        )
        layout = QVBoxLayout(frame)
        layout.setContentsMargins(28, 24, 28, 22)
        layout.setSpacing(8)

        lbl_brand = QLabel(cfg.get("brand_name", "EMBEDDED STUDIO").upper())
        lbl_brand.setFont(QFont("Segoe UI", 9.5, QFont.Bold))
        lbl_brand.setStyleSheet("color: #2dd4bf; letter-spacing: 1.6px; border: none;")

        lbl_title = QLabel(cfg.get("app_title", "LaunchPad"))
        lbl_title.setFont(QFont("Segoe UI", 18, QFont.Bold))
        lbl_title.setStyleSheet("color: #f8fafc; border: none;")

        lbl_sub = QLabel(
            cfg.get("app_subtitle", f"ESP32 Firmware Flasher & Serial Console  •  {APP_VERSION}")
        )
        lbl_sub.setStyleSheet("color: #94a3b8; font-size: 9.5pt; border: none;")

        layout.addWidget(lbl_brand)
        layout.addWidget(lbl_title)
        layout.addWidget(lbl_sub)
        layout.addStretch()

        self.status_lbl = QLabel("Initializing flashing workspace...")
        self.status_lbl.setStyleSheet("color: #cbd5e1; font-size: 9pt; border: none;")
        layout.addWidget(self.status_lbl)

        self.progress = QProgressBar()
        self.progress.setRange(0, 100)
        self.progress.setValue(10)
        self.progress.setTextVisible(False)
        self.progress.setFixedHeight(7)
        self.progress.setStyleSheet(
            "QProgressBar { background-color: #162a45; border-radius: 3px; border: none; }"
            "QProgressBar::chunk { background-color: #14b8a6; border-radius: 3px; }"
        )
        layout.addWidget(self.progress)

        lbl_copy = QLabel(f"© {datetime.now().year} {cfg.get('brand_name', 'EMBEDDED STUDIO')}  •  Open Source Utility")
        lbl_copy.setStyleSheet("color: #64748b; font-size: 8pt; border: none;")
        layout.addWidget(lbl_copy)

        outer.addWidget(frame)

    def set_progress(self, value: int, message: str):
        self.progress.setValue(value)
        self.status_lbl.setText(message)
        QApplication.processEvents()


class ServerConfigDialog(QDialog):
    def __init__(self, cfg: dict, parent=None):
        super().__init__(parent)
        self.setWindowTitle("Station, Branding & Server Settings")
        self.resize(540, 440)
        self.cfg = dict(cfg)
        self.setStyleSheet(THEME_STYLESHEET)

        layout = QVBoxLayout(self)
        form = QFormLayout()
        form.setSpacing(10)

        self.brand_edit = QLineEdit(self.cfg.get("brand_name", "EMBEDDED STUDIO"))
        self.title_edit = QLineEdit(self.cfg.get("app_title", "LaunchPad"))
        self.subtitle_edit = QLineEdit(
            self.cfg.get("app_subtitle", f"ESP32 Firmware Flasher & Serial Console  •  {APP_VERSION}")
        )
        self.chk_cache = QCheckBox("Enable verified local firmware cache (faster batch flashing)")
        self.chk_cache.setChecked(bool(self.cfg.get("use_cache", True)))

        self.type_combo = QComboBox()
        self.type_combo.addItem("FTP Server Directory", "ftp")
        self.type_combo.addItem("HTTPS Manifest JSON", "http")
        idx = 0 if self.cfg.get("remote_type", "ftp") == "ftp" else 1
        self.type_combo.setCurrentIndex(idx)
        self.type_combo.currentIndexChanged.connect(self._toggle_fields)

        self.url_edit = QLineEdit(self.cfg.get("manifest_url", ""))
        self.url_edit.setPlaceholderText("https://your-server.com/firmware/manifest.json")

        self.ftp_host_edit = QLineEdit(self.cfg.get("ftp_host", ""))
        self.ftp_port_edit = QLineEdit(str(self.cfg.get("ftp_port", 21)))
        self.ftp_user_edit = QLineEdit(self.cfg.get("ftp_user", ""))
        self.ftp_pass_edit = QLineEdit(self.cfg.get("ftp_pass", ""))
        self.ftp_pass_edit.setEchoMode(QLineEdit.Password)
        self.ftp_dir_edit = QLineEdit(self.cfg.get("ftp_dir", "/"))

        form.addRow("Header Tag / Label:", self.brand_edit)
        form.addRow("Application Title:", self.title_edit)
        form.addRow("Subtitle / Lineup:", self.subtitle_edit)
        form.addRow("Batch Cache:", self.chk_cache)
        form.addRow("Server Type:", self.type_combo)
        form.addRow("FTP Host:", self.ftp_host_edit)
        form.addRow("FTP Port:", self.ftp_port_edit)
        form.addRow("FTP Username:", self.ftp_user_edit)
        form.addRow("FTP Password:", self.ftp_pass_edit)
        form.addRow("Default FTP Folder:", self.ftp_dir_edit)
        form.addRow("Manifest URL:", self.url_edit)
        layout.addLayout(form)

        buttons = QDialogButtonBox(QDialogButtonBox.Save | QDialogButtonBox.Cancel)
        buttons.accepted.connect(self.accept)
        buttons.rejected.connect(self.reject)
        layout.addWidget(buttons)

        self._toggle_fields()

    def _toggle_fields(self):
        is_http = self.type_combo.currentData() == "http"
        self.url_edit.setEnabled(is_http)
        for w in (self.ftp_host_edit, self.ftp_port_edit, self.ftp_user_edit, self.ftp_pass_edit, self.ftp_dir_edit):
            w.setEnabled(not is_http)

    def get_updated_config(self) -> dict:
        self.cfg["brand_name"] = self.brand_edit.text().strip() or "EMBEDDED STUDIO"
        self.cfg["app_title"] = self.title_edit.text().strip() or "LaunchPad"
        self.cfg["app_subtitle"] = (
            self.subtitle_edit.text().strip() or f"ESP32 Firmware Flasher & Serial Console  •  {APP_VERSION}"
        )
        self.cfg["use_cache"] = self.chk_cache.isChecked()
        self.cfg["remote_type"] = self.type_combo.currentData()
        self.cfg["manifest_url"] = self.url_edit.text().strip()
        self.cfg["ftp_host"] = self.ftp_host_edit.text().strip()
        try:
            self.cfg["ftp_port"] = int(self.ftp_port_edit.text().strip() or "21")
        except ValueError:
            self.cfg["ftp_port"] = 21
        self.cfg["ftp_user"] = self.ftp_user_edit.text().strip()
        self.cfg["ftp_pass"] = self.ftp_pass_edit.text()

        new_dir = self.ftp_dir_edit.text().strip() or "/"
        self.cfg["ftp_dir"] = new_dir
        saved = list(self.cfg.get("ftp_saved_dirs") or [])
        if new_dir not in saved:
            saved.insert(0, new_dir)
        self.cfg["ftp_saved_dirs"] = saved
        return self.cfg


class RemoteListWorker(QThread):
    """Fetches available firmware releases and subdirectories from FTP or HTTPS manifest."""

    done_signal = Signal(int, bool, list, list, str)

    def __init__(self, cfg: dict, req_id: int):
        super().__init__()
        self.cfg = dict(cfg)
        self.req_id = req_id

    def run(self):
        try:
            if self.cfg.get("remote_type", "ftp") == "ftp":
                releases, subdirs = self._fetch_ftp()
            else:
                releases = self._fetch_http_manifest()
                subdirs = []
            self.done_signal.emit(
                self.req_id, True, releases, subdirs, f"Loaded {len(releases)} release(s) from server."
            )
        except Exception as exc:
            self.done_signal.emit(self.req_id, False, [], [], f"Server connection error: {exc}")

    def _fetch_http_manifest(self) -> list[dict]:
        url = self.cfg.get("manifest_url", "").strip()
        if not url:
            raise ValueError("Manifest URL is empty. Click 'Station & Server Config' to configure.")

        req = urllib.request.Request(url, headers={"User-Agent": f"ESP32-LaunchPad/{APP_VERSION}"})
        with urllib.request.urlopen(req, timeout=12) as resp:
            data = json.loads(resp.read().decode("utf-8"))

        raw_releases = data.get("releases", [])
        releases = []
        for item in raw_releases:
            ver = item.get("version", "unknown")
            channel = item.get("channel", "RELEASED")
            date_str = item.get("date", "")
            notes = item.get("notes", "")
            files = item.get("files", [])

            total_bytes = sum(int(f.get("size", 0)) for f in files)
            size_mb = f"{total_bytes / (1024 * 1024):.2f} MB" if total_bytes else ""
            short_sha = files[0].get("sha256", "")[:8] if files and files[0].get("sha256") else ""

            dropdown_label = " · ".join(p for p in [ver, channel, size_mb, date_str] if p)
            meta_parts = [ver, channel]
            if total_bytes:
                meta_parts.append(f"{total_bytes:,} bytes")
            if short_sha:
                meta_parts.append(f"sha256:{short_sha}...")
            meta_line = " · ".join(meta_parts)
            if notes:
                meta_line += f"  —  {notes}"

            releases.append(
                {
                    "source_type": "http",
                    "label": dropdown_label,
                    "meta": meta_line,
                    "files": files,
                }
            )
        return releases

    def _fetch_ftp(self) -> tuple[list[dict], list[str]]:
        host = self.cfg.get("ftp_host", "")
        if not host:
            raise ValueError("FTP Host is empty. Click 'Station & Server Config' to configure.")

        ftp_dir = self.cfg.get("ftp_dir", "/") or "/"
        ftp = ftplib.FTP()
        ftp.connect(host, int(self.cfg.get("ftp_port", 21)), timeout=12)
        ftp.login(self.cfg.get("ftp_user", "anonymous"), self.cfg.get("ftp_pass", ""))
        ftp.cwd(ftp_dir)

        try:
            ftp.voidcmd("TYPE I")
        except Exception:
            pass

        raw_names = [os.path.basename(n) for n in ftp.nlst() if os.path.basename(n) not in (".", "..")]
        sibling_set = set(raw_names)

        # Discover subdirectories on the FTP path for easy navigation
        subdirs = []
        base_clean = "/" + ftp_dir.strip("/") if ftp_dir.strip("/") else ""
        for entry in sorted(raw_names):
            if "." in entry and entry.lower().endswith((".bin", ".sha256", ".txt", ".json", ".md5")):
                continue
            try:
                ftp.cwd(entry)
                ftp.cwd("..")
                full_sub = f"{base_clean}/{entry}" if base_clean else f"/{entry}"
                subdirs.append(full_sub)
            except Exception:
                pass

        version_note = ""
        if "version.txt" in sibling_set:
            try:
                buf = io.BytesIO()
                ftp.retrbinary("RETR version.txt", buf.write, blocksize=1024)
                txt = buf.getvalue().decode("utf-8", errors="ignore").strip().splitlines()
                if txt:
                    version_note = f"  |  version.txt: {txt[0][:60]}"
            except Exception:
                pass

        bin_names = sorted([n for n in raw_names if n.lower().endswith(".bin")], reverse=True)
        releases = []

        for name in bin_names:
            size = 0
            try:
                size = ftp.size(name) or 0
            except Exception:
                size = 0

            has_sha = f"{name}.sha256" in sibling_set
            size_str = f"{size / (1024 * 1024):.2f} MB" if size > 0 else "Binary"
            sha_badge = " · SHA-256" if has_sha else ""
            bytes_info = f"{size:,} bytes" if size > 0 else "size unavailable"

            releases.append(
                {
                    "source_type": "ftp",
                    "label": f"{name}  ({size_str}{sha_badge})",
                    "meta": f"FTP: {host}{base_clean}/{name}  |  {bytes_info}{version_note}",
                    "ftp_filename": name,
                    "ftp_size": size,
                    "ftp_siblings": list(sibling_set),
                    "ftp_cfg": dict(self.cfg),
                }
            )
        ftp.quit()
        return releases, subdirs


class StreamRedirector:
    def __init__(self, log_signal, progress_signal=None):
        self.log_signal = log_signal
        self.progress_signal = progress_signal

    def write(self, text: str):
        cleaned = text.strip()
        if cleaned:
            self.log_signal.emit(cleaned)
            if self.progress_signal:
                match = re.search(r"\((\d+)\s*%\)", cleaned)
                if match:
                    self.progress_signal.emit(int(match.group(1)))

    def flush(self):
        pass


class ChipInfoWorker(QThread):
    log_signal = Signal(str)
    done_signal = Signal(bool, str)

    def __init__(self, port: str):
        super().__init__()
        self.port = port

    def run(self):
        old_out, old_err = sys.stdout, sys.stderr
        captured = []

        class Capture:
            def __init__(self, sig):
                self.sig = sig

            def write(self, txt):
                s = txt.strip()
                if s:
                    captured.append(s)
                    self.sig.emit(s)

            def flush(self):
                pass

        sys.stdout = sys.stderr = Capture(self.log_signal)
        try:
            try:
                esptool.main(["--port", self.port, "chip-id"])
            except SystemExit as exc:
                if exc.code not in (0, None):
                    raise RuntimeError(f"esptool exited with code {exc.code}")

            chip_line = next(
                (line for line in captured if "Detecting chip type" not in line and "ESP32" in line),
                "Target MCU",
            )
            mac_line = next((line for line in captured if "MAC:" in line), "")
            summary = f"{chip_line}  |  {mac_line}".strip(" |")
            self.done_signal.emit(True, summary)
        except Exception as exc:
            self.done_signal.emit(False, f"Target inspection error: {exc}")
        finally:
            sys.stdout, sys.stderr = old_out, old_err


class FlashWorker(QThread):
    log_signal = Signal(str)
    progress_signal = Signal(int)
    done_signal = Signal(bool, str, dict)

    ERROR_SIGNATURES = (
        "SHA-256 comparison failed",
        "invalid header",
        "Guru Meditation Error",
        "rst:0x7 (TG0WDT_SYS_RST)",
        "rst:0x10 (RTCWDT_RTC_RST)",
        "Backtrace:",
        "abort() was called",
    )

    def __init__(
        self,
        port: str,
        baud: str,
        erase_all: bool,
        verify_boot: bool,
        use_cache: bool = True,
        local_pairs=None,
        local_expected_chip: str = "",
        remote_release=None,
        remote_offset_choice: str = "Auto-Detect",
    ):
        super().__init__()
        self.port = port
        self.baud = baud
        self.erase_all = erase_all
        self.verify_boot = verify_boot
        self.use_cache = use_cache
        self.local_pairs = local_pairs or []
        self.local_expected_chip = local_expected_chip
        self.remote_release = remote_release
        self.remote_offset_choice = remote_offset_choice

    def _run_esptool(self, args) -> list[str]:
        captured = []
        orig_writer = sys.stdout

        class TeeWriter:
            def write(self, txt):
                s = txt.strip()
                if s:
                    captured.append(s)
                orig_writer.write(txt)

            def flush(self):
                orig_writer.flush()

        sys.stdout = sys.stderr = TeeWriter()
        try:
            try:
                esptool.main(args)
            except SystemExit as exc:
                if exc.code not in (0, None):
                    raise RuntimeError(f"esptool exited with code {exc.code}")
            return captured
        finally:
            sys.stdout = sys.stderr = orig_writer

    def _probe_connected_target(self) -> tuple[str, str]:
        """Identify connected chip model and MAC address before writing flash."""
        self.log_signal.emit("--- Inspecting connected target hardware ---")
        lines = self._run_esptool(["--port", self.port, "chip-id"])
        detected_chip = ""
        mac_addr = ""
        for line in lines:
            if "Detecting chip type..." in line:
                parts = line.split("...")
                if len(parts) > 1:
                    detected_chip = parts[-1].strip().upper()
            elif line.startswith("Chip is "):
                m = re.search(r"(ESP32(?:-[A-Z0-9]+)?)", line, re.IGNORECASE)
                if m:
                    detected_chip = m.group(1).upper()
            elif "MAC:" in line:
                m = re.search(r"([0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){5})", line)
                if m:
                    mac_addr = m.group(1).lower()
        return detected_chip, mac_addr

    def _prepare_remote_release(self) -> tuple[list[tuple[str, str]], str, str, str]:
        """Download (or reuse verified cache) for remote release. Returns (pairs, fw_name, sha256, bin_chip)."""
        rel = self.remote_release
        cache_root = os.path.join(app_base_dir(), "firmware_cache")
        os.makedirs(cache_root, exist_ok=True)
        pairs = []
        primary_name = ""
        primary_sha = ""
        bin_chip = ""

        if rel["source_type"] == "http":
            files = rel.get("files", [])
            if not files:
                raise ValueError("Selected remote release contains no binary files.")

            for idx, entry in enumerate(files):
                url = entry["url"]
                offset = entry.get("offset", "0x10000")
                expected_sha = entry.get("sha256", "").strip().lower()
                fname = os.path.basename(url.split("?")[0]) or f"part_{idx}.bin"
                dest = os.path.join(cache_root, fname)

                use_cached = False
                if self.use_cache and os.path.isfile(dest) and expected_sha:
                    if sha256_file(dest) == expected_sha:
                        use_cached = True
                        self.log_signal.emit(f"--- Using verified local cache: {fname} ---")

                if not use_cached:
                    self.log_signal.emit(f"--- Downloading {fname} ---")
                    req = urllib.request.Request(url, headers={"User-Agent": f"ESP32-LaunchPad/{APP_VERSION}"})
                    with urllib.request.urlopen(req, timeout=30) as resp, open(dest, "wb") as out:
                        shutil.copyfileobj(resp, out)

                actual_sha = sha256_file(dest)
                if expected_sha and actual_sha != expected_sha:
                    os.remove(dest)
                    raise RuntimeError(
                        f"Checksum mismatch on {fname}: expected {expected_sha[:12]}..., got {actual_sha[:12]}..."
                    )
                self.log_signal.emit(f"Checksum verified: {fname} (sha256:{actual_sha[:12]}...)")

                info = inspect_firmware_bin(dest)
                if not bin_chip and info.get("chip"):
                    bin_chip = info["chip"]
                if idx == 0:
                    primary_name = fname
                    primary_sha = actual_sha
                pairs.append((offset, dest))

        elif rel["source_type"] == "ftp":
            fcfg = rel["ftp_cfg"]
            fname = rel["ftp_filename"]
            expected_size = int(rel.get("ftp_size", 0))
            siblings = set(rel.get("ftp_siblings", []))
            safe_sub = re.sub(r"[^a-zA-Z0-9_-]", "_", fcfg.get("ftp_dir", "root").strip("/")) or "root"
            sub_cache = os.path.join(cache_root, safe_sub)
            os.makedirs(sub_cache, exist_ok=True)
            dest = os.path.join(sub_cache, fname)

            ftp = ftplib.FTP()
            ftp.connect(fcfg["ftp_host"], int(fcfg.get("ftp_port", 21)), timeout=20)
            ftp.login(fcfg.get("ftp_user", "anonymous"), fcfg.get("ftp_pass", ""))
            ftp.cwd(fcfg.get("ftp_dir", "/"))

            expected_sha = ""
            sha_file = f"{fname}.sha256"
            if sha_file in siblings:
                sha_buf = io.BytesIO()
                ftp.retrbinary(f"RETR {sha_file}", sha_buf.write)
                raw_sha = sha_buf.getvalue().decode("utf-8", errors="ignore")
                match = re.search(r"\b([a-fA-F0-9]{64})\b", raw_sha)
                if match:
                    expected_sha = match.group(1).lower()

            use_cached = False
            if self.use_cache and os.path.isfile(dest):
                if expected_sha and sha256_file(dest) == expected_sha:
                    use_cached = True
                elif not expected_sha and expected_size > 0 and os.path.getsize(dest) == expected_size:
                    use_cached = True

            if use_cached:
                self.log_signal.emit(f"--- Using verified local cache: {fname} ---")
            else:
                self.log_signal.emit(f"--- Downloading {fname} via FTP ---")
                with open(dest, "wb") as out:
                    ftp.retrbinary(f"RETR {fname}", out.write)

            ftp.quit()

            actual_sha = sha256_file(dest)
            if expected_sha and actual_sha != expected_sha:
                os.remove(dest)
                raise RuntimeError(
                    f"Checksum mismatch against {sha_file}: expected {expected_sha[:12]}..., got {actual_sha[:12]}..."
                )
            if expected_sha:
                self.log_signal.emit(f"Checksum verified against {sha_file} ({actual_sha[:12]}...)")

            info = inspect_firmware_bin(dest)
            bin_chip = info.get("chip", "")
            choice = self.remote_offset_choice.split(" ")[0]
            if choice == "Auto-Detect":
                offset = info.get("recommended_addr", "0x10000")
                self.log_signal.emit(f"Auto-detected binary type: {info['kind'].upper()} -> Offset {offset}")
            else:
                offset = choice
                if info["kind"] == "app" and offset == "0x0":
                    raise RuntimeError(
                        "Offset mismatch: Server binary is an Application image, not a Merged image. "
                        "Select Auto-Detect or 0x10000 (App)."
                    )
                if info["kind"] == "merged" and offset != "0x0":
                    raise RuntimeError(
                        "Offset mismatch: Server binary is a Merged full-flash image. "
                        "Select Auto-Detect or 0x0 (Merged)."
                    )

            primary_name = fname
            primary_sha = actual_sha
            pairs.append((offset, dest))

        return pairs, primary_name, primary_sha, bin_chip

    def _build_write_args(self, baud_rate: str, flash_pairs: list[tuple[str, str]]) -> list[str]:
        args = [
            "--port", self.port,
            "--baud", baud_rate,
            "--after", "hard-reset",
            "write-flash", "-z",
        ]
        for offset, path in flash_pairs:
            args.extend([offset, path])
        return args

    def run(self):
        old_stdout, old_stderr = sys.stdout, sys.stderr
        redirector = StreamRedirector(self.log_signal, self.progress_signal)
        sys.stdout = redirector
        sys.stderr = redirector

        start_ts = time.time()
        meta = {
            "chip": "",
            "mac": "",
            "firmware": "",
            "offset": "",
            "sha256": "",
            "duration": "0.0",
        }

        try:
            if self.remote_release:
                flash_pairs, fw_name, fw_sha, bin_chip = self._prepare_remote_release()
            else:
                flash_pairs = self.local_pairs
                fw_name = os.path.basename(flash_pairs[-1][1]) if flash_pairs else ""
                fw_sha = sha256_file(flash_pairs[-1][1]) if flash_pairs else ""
                bin_chip = self.local_expected_chip

            meta["firmware"] = fw_name
            meta["offset"] = ", ".join(off for off, _ in flash_pairs)
            meta["sha256"] = fw_sha

            # Hardware & Firmware Compatibility Guard
            connected_chip, mac_addr = self._probe_connected_target()
            meta["chip"] = connected_chip
            meta["mac"] = mac_addr

            if bin_chip and connected_chip and bin_chip != connected_chip:
                raise RuntimeError(
                    f"Hardware mismatch: Firmware was compiled for {bin_chip}, "
                    f"but connected board is {connected_chip}."
                )

            if self.erase_all:
                self.log_signal.emit("--- Erasing target flash memory ---")
                self._run_esptool(["--port", self.port, "--baud", self.baud, "erase-flash"])

            for offset, path in flash_pairs:
                self.log_signal.emit(f"--- Queued: {os.path.basename(path)} @ {offset} ---")

            try:
                self._run_esptool(self._build_write_args(self.baud, flash_pairs))
            except Exception as first_err:
                if self.baud != "115200":
                    self.log_signal.emit(
                        f"Write at {self.baud} baud interrupted ({first_err}). Retrying at 115200 baud..."
                    )
                    self.progress_signal.emit(0)
                    self._run_esptool(self._build_write_args("115200", flash_pairs))
                else:
                    raise

            self.progress_signal.emit(100)

            if self.verify_boot:
                ok, reason = self.verify_serial_boot()
            else:
                ok, reason = True, "Programming complete — firmware written to flash."

            meta["duration"] = f"{time.time() - start_ts:.1f}"
            self.done_signal.emit(ok, reason, meta)
        except Exception as exc:
            meta["duration"] = f"{time.time() - start_ts:.1f}"
            self.done_signal.emit(False, str(exc), meta)
        finally:
            sys.stdout = old_stdout
            sys.stderr = old_stderr

    def verify_serial_boot(self) -> tuple[bool, str]:
        self.log_signal.emit("--- Verifying target startup over serial (6s) ---")
        time.sleep(0.4)
        boot_lines = []

        with serial.Serial(self.port, 115200, timeout=0.25) as ser:
            start = time.time()
            while time.time() - start < 6.0:
                raw = ser.readline()
                if not raw:
                    continue
                line = ANSI_ESCAPE_RE.sub("", raw.decode("utf-8", errors="replace")).strip()
                if not line:
                    continue
                self.log_signal.emit(line)
                boot_lines.append(line)

                for err_sig in self.ERROR_SIGNATURES:
                    if err_sig in line:
                        return False, f"Startup verification error ({err_sig} detected)."

        if not boot_lines:
            return False, "No serial telemetry received after hardware reset."
        return True, "Programming complete — firmware verified and running."


class SerialReaderThread(QThread):
    line_received = Signal(str)
    error_occurred = Signal(str)

    def __init__(self, ser: serial.Serial):
        super().__init__()
        self.ser = ser
        self.running = True

    def run(self):
        while self.running and self.ser and self.ser.is_open:
            try:
                raw = self.ser.readline()
                if raw:
                    text = ANSI_ESCAPE_RE.sub("", raw.decode("utf-8", errors="replace")).rstrip("\r\n")
                    self.line_received.emit(text)
            except Exception as exc:
                if self.running:
                    self.error_occurred.emit(str(exc))
                break

    def stop(self):
        self.running = False
        self.wait(1000)


class SerialMonitorWindow(QWidget):
    def __init__(self, port: str, baud: str = "115200"):
        super().__init__()
        self.port = port
        self.baud = int(baud)
        self.ser = None
        self.reader = None

        self.setWindowTitle(f"Serial Monitor — {port} @ {baud}")
        self.resize(840, 520)
        self.setStyleSheet(THEME_STYLESHEET)
        self.setup_ui()
        self.connect_serial()

    def setup_ui(self):
        layout = QVBoxLayout(self)

        top = QHBoxLayout()
        self.baud_combo = QComboBox()
        self.baud_combo.addItems(["115200", "921600", "460800", "9600"])
        self.baud_combo.setCurrentText(str(self.baud))

        self.btn_reset = QPushButton("Reset board")
        self.btn_reset.clicked.connect(self.reset_board)

        self.btn_toggle = QPushButton("Disconnect")
        self.btn_toggle.clicked.connect(self.toggle_connection)

        top.addWidget(QLabel(f"Port: {self.port}"))
        top.addWidget(QLabel("Baud:"))
        top.addWidget(self.baud_combo)
        top.addStretch()
        top.addWidget(self.btn_reset)
        top.addWidget(self.btn_toggle)
        layout.addLayout(top)

        self.console = QTextEdit()
        self.console.setReadOnly(True)
        self.console.setStyleSheet(
            "background-color: #091322; color: #e2e8f0; font-family: Consolas; "
            "font-size: 10pt; border: 1px solid #1e293b; border-radius: 8px; padding: 6px;"
        )
        layout.addWidget(self.console, 1)

        send_row = QHBoxLayout()
        self.input_box = QLineEdit()
        self.input_box.setPlaceholderText("Send serial command (e.g., AT)...")
        self.input_box.returnPressed.connect(self.send_data)

        self.eol_combo = QComboBox()
        self.eol_combo.addItems(["Newline (\\n)", "CR+LF (\\r\\n)", "None"])

        btn_send = QPushButton("Send")
        btn_send.setStyleSheet(
            "QPushButton { background-color: #0d9488; color: #ffffff; border: none; font-weight: 600; }"
            "QPushButton:hover { background-color: #0f766e; }"
        )
        btn_send.clicked.connect(self.send_data)

        send_row.addWidget(self.input_box, 1)
        send_row.addWidget(self.eol_combo)
        send_row.addWidget(btn_send)
        layout.addLayout(send_row)

        bottom = QHBoxLayout()
        self.chk_autoscroll = QCheckBox("Autoscroll")
        self.chk_autoscroll.setChecked(True)
        self.chk_timestamps = QCheckBox("Show timestamps")

        btn_copy = QPushButton("Copy")
        btn_copy.clicked.connect(lambda: QApplication.clipboard().setText(self.console.toPlainText()))

        btn_clear = QPushButton("Clear output")
        btn_clear.clicked.connect(self.console.clear)

        bottom.addWidget(self.chk_autoscroll)
        bottom.addWidget(self.chk_timestamps)
        bottom.addStretch()
        bottom.addWidget(btn_copy)
        bottom.addWidget(btn_clear)
        layout.addLayout(bottom)

    def connect_serial(self):
        try:
            self.baud = int(self.baud_combo.currentText())
            self.ser = serial.Serial(self.port, self.baud, timeout=0.2)
            self.reader = SerialReaderThread(self.ser)
            self.reader.line_received.connect(self.append_line)
            self.reader.error_occurred.connect(lambda e: self.append_line(f"[ERROR] {e}"))
            self.reader.start()
            self.btn_toggle.setText("Disconnect")
            self.setWindowTitle(f"Serial Monitor — connected: {self.port} @ {self.baud}")
        except Exception as exc:
            self.console.append(f"[ERROR] Could not open {self.port}: {exc}")

    def disconnect_serial(self):
        if self.reader:
            self.reader.stop()
            self.reader = None
        if self.ser and self.ser.is_open:
            self.ser.close()
        self.btn_toggle.setText("Connect")
        self.setWindowTitle(f"Serial Monitor — disconnected: {self.port}")

    def toggle_connection(self):
        if self.ser and self.ser.is_open:
            self.disconnect_serial()
        else:
            self.connect_serial()

    def reset_board(self):
        if self.ser and self.ser.is_open:
            self.ser.setDTR(False)
            self.ser.setRTS(True)
            time.sleep(0.1)
            self.ser.setRTS(False)

    def send_data(self):
        if not (self.ser and self.ser.is_open):
            return
        text = self.input_box.text()
        eol_map = {"Newline (\\n)": "\n", "CR+LF (\\r\\n)": "\r\n", "None": ""}
        self.ser.write((text + eol_map[self.eol_combo.currentText()]).encode("utf-8"))
        self.input_box.clear()

    def append_line(self, line: str):
        if self.chk_timestamps.isChecked():
            ts = datetime.now().strftime("%H:%M:%S.%f")[:-3]
            line = f"[{ts}] {line}"
        self.console.append(line)
        if self.chk_autoscroll.isChecked():
            sb = self.console.verticalScrollBar()
            sb.setValue(sb.maximum())

    def closeEvent(self, event):
        self.disconnect_serial()
        event.accept()


class DeviceLoaderApp(QWidget):
    def __init__(self, cfg: dict):
        super().__init__()
        self.cfg = cfg
        self.resize(980, 750)

        self.local_mode = "single"
        self.bin_path = ""
        self.bin_info = {}
        self.idf_flash_pairs = []
        self.idf_expected_chip = ""
        self.remote_releases = []

        self._bg_threads: set[QThread] = set()
        self._remote_req_id = 0
        self._active_remote_key = None

        self.worker = None
        self.list_worker = None
        self.chip_worker = None
        self.monitor_win = None

        self.setup_ui()
        self._apply_branding()
        self.refresh_ports()
        self._toggle_firmware_source()

    def _is_running(self, thread) -> bool:
        if thread is None:
            return False
        try:
            return isValid(thread) and thread.isRunning()
        except RuntimeError:
            return False

    def _track_thread(self, thread: QThread, attr_name: str = ""):
        self._bg_threads.add(thread)

        def _cleanup():
            self._bg_threads.discard(thread)
            if attr_name and getattr(self, attr_name, None) is thread:
                setattr(self, attr_name, None)
            try:
                if isValid(thread):
                    thread.deleteLater()
            except RuntimeError:
                pass

        thread.finished.connect(_cleanup)

    def _create_card(self, step_num: str, title: str) -> tuple[QFrame, QVBoxLayout]:
        card = QFrame()
        card.setObjectName("card")

        card_layout = QVBoxLayout(card)
        card_layout.setContentsMargins(16, 14, 16, 14)
        card_layout.setSpacing(10)

        hdr = QHBoxLayout()
        badge = QLabel(step_num)
        badge.setFixedSize(24, 24)
        badge.setAlignment(Qt.AlignCenter)
        badge.setStyleSheet(
            "background-color: #f0fdfa; color: #0f766e; border: 1px solid #99f6e4; "
            "font-weight: bold; border-radius: 6px;"
        )
        lbl = QLabel(title)
        lbl.setFont(QFont("Segoe UI", 10.5, QFont.Bold))
        lbl.setStyleSheet("color: #0b192c;")
        hdr.addWidget(badge)
        hdr.addSpacing(4)
        hdr.addWidget(lbl)
        hdr.addStretch()
        card_layout.addLayout(hdr)
        return card, card_layout

    def setup_ui(self):
        self.setStyleSheet(THEME_STYLESHEET)
        self.setObjectName("root")

        root = QVBoxLayout(self)
        root.setContentsMargins(0, 0, 0, 0)
        root.setSpacing(0)

        # Top Branded Header Bar
        header = QFrame()
        header.setStyleSheet("background-color: #0b192c; border-bottom: 2px solid #0d9488;")
        h_layout = QHBoxLayout(header)
        h_layout.setContentsMargins(22, 14, 22, 14)

        title_col = QVBoxLayout()
        title_col.setSpacing(2)
        self.lbl_brand_tag = QLabel()
        self.lbl_brand_tag.setFont(QFont("Segoe UI", 8.5, QFont.Bold))
        self.lbl_brand_tag.setStyleSheet("color: #2dd4bf; letter-spacing: 1.5px; border: none;")

        self.lbl_main_title = QLabel()
        self.lbl_main_title.setFont(QFont("Segoe UI", 15, QFont.Bold))
        self.lbl_main_title.setStyleSheet("color: #f8fafc; border: none;")

        self.lbl_sub_title = QLabel()
        self.lbl_sub_title.setStyleSheet("color: #94a3b8; font-size: 8.5pt; border: none;")

        title_col.addWidget(self.lbl_brand_tag)
        title_col.addWidget(self.lbl_main_title)
        title_col.addWidget(self.lbl_sub_title)
        h_layout.addLayout(title_col)
        h_layout.addStretch()

        # Operator Identity Pill
        op_col = QVBoxLayout()
        op_col.setAlignment(Qt.AlignRight)
        op_col.setSpacing(4)
        self.operator_lbl = QLabel(self.cfg.get("operator", "Developer"))
        self.operator_lbl.setFont(QFont("Segoe UI", 9.5, QFont.Bold))
        self.operator_lbl.setStyleSheet("color: #f8fafc; border: none;")
        self.operator_lbl.setAlignment(Qt.AlignRight)

        btn_switch_op = QPushButton("Switch operator")
        btn_switch_op.setStyleSheet(
            "QPushButton { background-color: #162a45; color: #e2e8f0; border: 1px solid #334155; "
            "border-radius: 5px; font-size: 8pt; padding: 3px 10px; }"
            "QPushButton:hover { background-color: #1e3a5f; border-color: #2dd4bf; color: #2dd4bf; }"
        )
        btn_switch_op.clicked.connect(self.switch_operator)
        op_col.addWidget(self.operator_lbl)
        op_col.addWidget(btn_switch_op)
        h_layout.addLayout(op_col)

        root.addWidget(header)

        # Workspace Container
        body = QVBoxLayout()
        body.setContentsMargins(18, 16, 18, 16)
        body.setSpacing(12)

        # Card 1: Firmware Selection
        card1, c1 = self._create_card("1", "Firmware Selection")

        source_row = QHBoxLayout()
        self.rb_remote = QRadioButton("Remote server")
        self.rb_local = QRadioButton("Local file / IDF build")
        self.rb_local.setChecked(True)
        self.rb_remote.toggled.connect(self._toggle_firmware_source)
        source_row.addWidget(self.rb_local)
        source_row.addSpacing(18)
        source_row.addWidget(self.rb_remote)
        source_row.addStretch()

        self.btn_srv_cfg = QPushButton("Station & Server Config")
        self.btn_srv_cfg.clicked.connect(self.open_server_config)
        source_row.addWidget(self.btn_srv_cfg)
        c1.addLayout(source_row)

        # Remote Row
        self.remote_widget = QWidget()
        rem_row = QHBoxLayout(self.remote_widget)
        rem_row.setContentsMargins(0, 0, 0, 0)

        self.btn_dir_up = QPushButton("Up")
        self.btn_dir_up.setToolTip("Go to parent FTP directory")
        self.btn_dir_up.setMaximumWidth(46)
        self.btn_dir_up.clicked.connect(self._navigate_parent_ftp_dir)

        self.ftp_dir_lbl = QLabel("Folder:")
        self.ftp_dir_combo = QComboBox()
        self.ftp_dir_combo.setEditable(True)
        self.ftp_dir_combo.setInsertPolicy(QComboBox.NoInsert)
        self.ftp_dir_combo.setMinimumWidth(220)
        self.ftp_dir_combo.addItems(self.cfg.get("ftp_saved_dirs", ["/"]))
        self.ftp_dir_combo.setCurrentText(self.cfg.get("ftp_dir", "/"))
        self.ftp_dir_combo.activated.connect(self._on_ftp_dir_changed)

        self.remote_combo = QComboBox()
        self.remote_combo.currentIndexChanged.connect(self._on_remote_selected)

        self.remote_addr_combo = QComboBox()
        self.remote_addr_combo.addItems(["Auto-Detect", "0x10000 (App)", "0x20000 (OTA App)", "0x0 (Merged)"])

        self.btn_rem_refresh = QPushButton("Refresh")
        self.btn_rem_refresh.clicked.connect(lambda: self._on_ftp_dir_changed(force=True))

        rem_row.addWidget(self.ftp_dir_lbl)
        rem_row.addWidget(self.btn_dir_up)
        rem_row.addWidget(self.ftp_dir_combo)
        rem_row.addWidget(self.remote_combo, 1)
        rem_row.addWidget(self.remote_addr_combo)
        rem_row.addWidget(self.btn_rem_refresh)
        self.remote_widget.setVisible(False)
        c1.addWidget(self.remote_widget)

        # Local Row
        self.local_widget = QWidget()
        loc_row = QHBoxLayout(self.local_widget)
        loc_row.setContentsMargins(0, 0, 0, 0)
        self.fw_path_edit = QLineEdit()
        self.fw_path_edit.setReadOnly(True)
        self.fw_path_edit.setPlaceholderText("Select a local .bin file OR an ESP-IDF build/ folder...")

        self.addr_combo = QComboBox()
        self.addr_combo.addItems(["0x10000 (App)", "0x20000 (OTA App)", "0x0 (Merged)"])

        self.btn_browse_bin = QPushButton("Browse .bin")
        self.btn_browse_bin.clicked.connect(self.browse_bin)

        self.btn_browse_idf = QPushButton("IDF build/ folder")
        self.btn_browse_idf.clicked.connect(self.browse_idf_build)

        loc_row.addWidget(self.fw_path_edit, 1)
        loc_row.addWidget(self.addr_combo)
        loc_row.addWidget(self.btn_browse_bin)
        loc_row.addWidget(self.btn_browse_idf)
        c1.addWidget(self.local_widget)

        # Inline Server / Fetch Loading Bar
        self.fetch_bar = QProgressBar()
        self.fetch_bar.setRange(0, 0)
        self.fetch_bar.setFixedHeight(4)
        self.fetch_bar.setTextVisible(False)
        self.fetch_bar.setVisible(False)
        c1.addWidget(self.fetch_bar)

        self.fw_meta_lbl = QLabel("No local firmware loaded.")
        self.fw_meta_lbl.setStyleSheet("color: #475569; font-size: 9pt;")
        c1.addWidget(self.fw_meta_lbl)
        body.addWidget(card1)

        # Card 2: Target Board
        card2, c2 = self._create_card("2", "Target Board & Verification")
        port_row = QHBoxLayout()
        self.port_combo = QComboBox()

        btn_refresh = QPushButton("Refresh")
        btn_refresh.clicked.connect(self.refresh_ports)

        self.baud_combo = QComboBox()
        self.baud_combo.addItems(["921600", "460800", "115200"])

        btn_chip = QPushButton("Read Chip / MAC")
        btn_chip.clicked.connect(self.read_chip_info)

        btn_monitor = QPushButton("Serial monitor")
        btn_monitor.clicked.connect(self.open_serial_monitor)

        port_row.addWidget(QLabel("Port:"))
        port_row.addWidget(self.port_combo, 1)
        port_row.addWidget(btn_refresh)
        port_row.addWidget(QLabel("Baud:"))
        port_row.addWidget(self.baud_combo)
        port_row.addWidget(btn_chip)
        port_row.addWidget(btn_monitor)
        c2.addLayout(port_row)

        opt_row = QHBoxLayout()
        self.chk_erase = QCheckBox("Erase whole flash first")
        self.chk_verify = QCheckBox("Verify startup over serial after flashing")
        self.chk_verify.setChecked(True)

        opt_row.addWidget(self.chk_erase)
        opt_row.addSpacing(18)
        opt_row.addWidget(self.chk_verify)
        opt_row.addStretch()
        c2.addLayout(opt_row)

        self.chip_info_lbl = QLabel("Chip info: Click 'Read Chip / MAC' to inspect target board.")
        self.chip_info_lbl.setStyleSheet("color: #475569; font-size: 9pt;")
        c2.addWidget(self.chip_info_lbl)
        body.addWidget(card2)

        # Card 3: Program & Output
        card3, c3 = self._create_card("3", "Program & Console Output")
        prog_row = QHBoxLayout()
        self.btn_flash = QPushButton("FLASH DEVICE")
        self.btn_flash.setMinimumHeight(40)
        self.btn_flash.setStyleSheet(
            "QPushButton { background-color: #0d9488; color: #ffffff; font-weight: bold; "
            "font-size: 9.5pt; letter-spacing: 0.5px; padding: 6px 24px; border: none; border-radius: 7px; }"
            "QPushButton:hover { background-color: #0f766e; }"
            "QPushButton:pressed { background-color: #115e59; }"
            "QPushButton:disabled { background-color: #94a3b8; color: #f8fafc; }"
        )
        self.btn_flash.clicked.connect(self.start_flash)

        bar_col = QVBoxLayout()
        bar_col.setSpacing(6)
        self.progress = QProgressBar()
        self.progress.setTextVisible(False)
        self.progress.setFixedHeight(9)

        status_row = QHBoxLayout()
        self.badge_status = QLabel("READY")
        self.badge_status.setStyleSheet(
            "background-color: #f1f5f9; color: #334155; border: 1px solid #cbd5e1; "
            "font-weight: bold; padding: 2px 9px; border-radius: 9px; font-size: 8pt;"
        )
        self.status_label = QLabel("Select firmware and target port to begin.")
        self.status_label.setStyleSheet("color: #334155; font-size: 9pt;")
        status_row.addWidget(self.badge_status)
        status_row.addSpacing(6)
        status_row.addWidget(self.status_label, 1)

        bar_col.addWidget(self.progress)
        bar_col.addLayout(status_row)

        btn_save_log = QPushButton("Save Log")
        btn_save_log.clicked.connect(self.save_log)

        prog_row.addWidget(self.btn_flash)
        prog_row.addSpacing(6)
        prog_row.addLayout(bar_col, 1)
        prog_row.addSpacing(6)
        prog_row.addWidget(btn_save_log)
        c3.addLayout(prog_row)

        self.log_box = QTextEdit()
        self.log_box.setReadOnly(True)
        self.log_box.setStyleSheet(
            "background-color: #091322; color: #e2e8f0; font-family: Consolas; "
            "font-size: 9.5pt; border: 1px solid #1e293b; border-radius: 8px; padding: 8px;"
        )
        c3.addWidget(self.log_box, 1)
        body.addWidget(card3, 1)

        root.addLayout(body)
        self._sync_ftp_controls_visibility()

    def _apply_branding(self):
        brand = self.cfg.get("brand_name", "EMBEDDED STUDIO").upper()
        title = self.cfg.get("app_title", "LaunchPad")
        subtitle = self.cfg.get("app_subtitle", f"ESP32 Firmware Flasher & Serial Console  •  {APP_VERSION}")

        self.setWindowTitle(f"{brand} — {title} {APP_VERSION}")
        self.lbl_brand_tag.setText(brand)
        self.lbl_main_title.setText(title)
        self.lbl_sub_title.setText(subtitle)

        icon_path = resource_path("app_icon.ico")
        if os.path.exists(icon_path):
            self.setWindowIcon(QIcon(icon_path))

    def _set_status(self, state: str, text: str):
        styles = {
            "READY": "background-color: #f1f5f9; color: #334155; border: 1px solid #cbd5e1;",
            "FLASHING": "background-color: #fef3c7; color: #92400e; border: 1px solid #fde68a;",
            "VERIFIED": "background-color: #dcfce7; color: #166534; border: 1px solid #86efac;",
            "ERROR": "background-color: #fee2e2; color: #991b1b; border: 1px solid #fca5a5;",
        }
        self.badge_status.setText(state)
        self.badge_status.setStyleSheet(
            f"{styles.get(state, styles['READY'])} font-weight: bold; padding: 2px 9px; border-radius: 9px; font-size: 8pt;"
        )
        self.status_label.setText(text)

    def _sync_ftp_controls_visibility(self):
        is_ftp = self.cfg.get("remote_type", "ftp") == "ftp"
        self.ftp_dir_lbl.setVisible(is_ftp)
        self.btn_dir_up.setVisible(is_ftp)
        self.ftp_dir_combo.setVisible(is_ftp)
        self.remote_addr_combo.setVisible(is_ftp)

    def _navigate_parent_ftp_dir(self):
        cur = self.ftp_dir_combo.currentText().strip() or "/"
        parts = [p for p in cur.strip("/").split("/") if p]
        parent = "/" + "/".join(parts[:-1]) if len(parts) > 1 else "/"
        self.ftp_dir_combo.setCurrentText(parent)
        self._on_ftp_dir_changed(force=True)

    def _on_ftp_dir_changed(self, *args, force: bool = False):
        if self.cfg.get("remote_type", "ftp") == "ftp":
            chosen = self.ftp_dir_combo.currentText().strip() or "/"
            self.cfg["ftp_dir"] = chosen
            saved = list(self.cfg.get("ftp_saved_dirs") or [])
            if chosen not in saved:
                saved.insert(0, chosen)
                self.cfg["ftp_saved_dirs"] = saved
                self.ftp_dir_combo.blockSignals(True)
                self.ftp_dir_combo.clear()
                self.ftp_dir_combo.addItems(saved)
                self.ftp_dir_combo.setCurrentText(chosen)
                self.ftp_dir_combo.blockSignals(False)
            save_config(self.cfg)
        self.refresh_remote_releases(force=force)

    def switch_operator(self):
        name, ok = QInputDialog.getText(
            self, "Switch Operator", "Enter operator / developer name:", text=self.cfg.get("operator", "")
        )
        if ok and name.strip():
            self.cfg["operator"] = name.strip()
            self.operator_lbl.setText(self.cfg["operator"])
            save_config(self.cfg)

    def open_server_config(self):
        dlg = ServerConfigDialog(self.cfg, self)
        if dlg.exec() == QDialog.Accepted:
            self.cfg = dlg.get_updated_config()
            save_config(self.cfg)
            self._apply_branding()
            self.ftp_dir_combo.blockSignals(True)
            self.ftp_dir_combo.clear()
            self.ftp_dir_combo.addItems(self.cfg.get("ftp_saved_dirs", ["/"]))
            self.ftp_dir_combo.setCurrentText(self.cfg.get("ftp_dir", "/"))
            self.ftp_dir_combo.blockSignals(False)
            self._sync_ftp_controls_visibility()
            if self.rb_remote.isChecked():
                self.refresh_remote_releases(force=True)
            else:
                self.remote_releases = []

    def _toggle_firmware_source(self):
        is_remote = self.rb_remote.isChecked()
        self.remote_widget.setVisible(is_remote)
        self.local_widget.setVisible(not is_remote)
        if is_remote:
            if not self.remote_releases:
                self.refresh_remote_releases()
            else:
                self._on_remote_selected(self.remote_combo.currentIndex())
        else:
            self.fetch_bar.setVisible(False)
            if self.local_mode == "single" and self.bin_path:
                self.fw_meta_lbl.setText(self.bin_info.get("summary", self.bin_path))
            elif self.local_mode == "idf_build" and self.idf_flash_pairs:
                summary_items = ", ".join(f"{os.path.basename(p)}@{off}" for off, p in self.idf_flash_pairs)
                self.fw_meta_lbl.setText(f"ESP-IDF Build ({self.idf_expected_chip})  |  {summary_items}")
            else:
                self.fw_meta_lbl.setText("No local firmware loaded.")

    def refresh_remote_releases(self, force: bool = False):
        req_key = (
            self.cfg.get("remote_type", "ftp"),
            self.cfg.get("ftp_host", ""),
            self.cfg.get("ftp_dir", "/"),
            self.cfg.get("manifest_url", ""),
        )
        if not force and self._is_running(self.list_worker) and self._active_remote_key == req_key:
            return

        self._active_remote_key = req_key
        self._remote_req_id += 1
        req_id = self._remote_req_id

        self.remote_combo.clear()
        self.remote_releases = []
        self.fetch_bar.setVisible(True)
        self.btn_rem_refresh.setEnabled(False)
        self.fw_meta_lbl.setText("Loading directory & firmware releases from server...")

        worker = RemoteListWorker(self.cfg, req_id)
        worker.done_signal.connect(self._on_remote_list_loaded)
        self._track_thread(worker, "list_worker")
        self.list_worker = worker
        worker.start()

    def _on_remote_list_loaded(self, req_id: int, ok: bool, releases: list, subdirs: list, msg: str):
        if req_id != self._remote_req_id:
            return
        self.fetch_bar.setVisible(False)
        self.btn_rem_refresh.setEnabled(True)

        if not self.rb_remote.isChecked():
            return

        if not ok:
            self.fw_meta_lbl.setText(msg)
            return

        # Populate discovered FTP subdirectories into the Folder dropdown
        if subdirs and self.cfg.get("remote_type", "ftp") == "ftp":
            cur = self.ftp_dir_combo.currentText().strip() or "/"
            merged = list(self.cfg.get("ftp_saved_dirs") or [])
            for d in subdirs:
                if d not in merged:
                    merged.append(d)
            self.ftp_dir_combo.blockSignals(True)
            self.ftp_dir_combo.clear()
            self.ftp_dir_combo.addItems(merged)
            self.ftp_dir_combo.setCurrentText(cur)
            self.ftp_dir_combo.blockSignals(False)

        self.remote_releases = releases
        for rel in releases:
            self.remote_combo.addItem(rel["label"])
        if not releases:
            sub_hint = f" ({len(subdirs)} subfolder(s) available in Folder dropdown)" if subdirs else ""
            self.fw_meta_lbl.setText(f"No .bin files in this directory{sub_hint}.")
        else:
            self._on_remote_selected(0)

    def _on_remote_selected(self, idx: int):
        if not self.rb_remote.isChecked():
            return
        if 0 <= idx < len(self.remote_releases):
            rel = self.remote_releases[idx]
            self.fw_meta_lbl.setText(rel["meta"])
            self.remote_addr_combo.setVisible(rel["source_type"] == "ftp")

    def refresh_ports(self):
        self.port_combo.clear()
        for p in serial.tools.list_ports.comports():
            self.port_combo.addItem(f"{p.device} — {p.description}", p.device)

    def browse_bin(self):
        path, _ = QFileDialog.getOpenFileName(self, "Select Firmware Binary", "", "Binary Files (*.bin)")
        if not path:
            return
        self.local_mode = "single"
        self.bin_path = path
        self.fw_path_edit.setText(path)
        self.addr_combo.setEnabled(True)

        self.bin_info = inspect_firmware_bin(path)
        self.fw_meta_lbl.setText(self.bin_info["summary"])
        rec = self.bin_info.get("recommended_addr", "0x10000")
        for idx in range(self.addr_combo.count()):
            if self.addr_combo.itemText(idx).startswith(rec):
                self.addr_combo.setCurrentIndex(idx)
                break

    def browse_idf_build(self):
        folder = QFileDialog.getExistingDirectory(self, "Select ESP-IDF Project 'build' Folder")
        if not folder:
            return
        try:
            pairs, chip = parse_idf_build_dir(folder)
            self.local_mode = "idf_build"
            self.idf_flash_pairs = pairs
            self.idf_expected_chip = chip
            self.fw_path_edit.setText(folder)
            self.addr_combo.setEnabled(False)
            summary_items = ", ".join(f"{os.path.basename(p)}@{off}" for off, p in pairs)
            self.fw_meta_lbl.setText(f"ESP-IDF Build ({chip})  |  {summary_items}")
        except Exception as exc:
            QMessageBox.warning(self, "Invalid IDF Build Folder", str(exc))

    def read_chip_info(self):
        port = self.port_combo.currentData()
        if not port:
            self.log_box.append("[WARN] Select a COM port first.")
            return
        if self._is_running(self.chip_worker):
            return
        if self.monitor_win:
            self.monitor_win.disconnect_serial()

        self._set_status("FLASHING", f"Inspecting target device on {port}...")
        worker = ChipInfoWorker(port)
        worker.log_signal.connect(self.log_box.append)
        worker.done_signal.connect(self._chip_info_done)
        self._track_thread(worker, "chip_worker")
        self.chip_worker = worker
        worker.start()

    def _chip_info_done(self, ok: bool, summary: str):
        self.chip_info_lbl.setText(f"Chip info: {summary}")
        self._set_status("READY" if ok else "ERROR", summary if ok else "Target device inspection failed.")

    def open_serial_monitor(self):
        port = self.port_combo.currentData()
        if not port:
            self.log_box.append("[WARN] No COM port selected.")
            return
        if self.monitor_win:
            self.monitor_win.close()
        self.monitor_win = SerialMonitorWindow(port, "115200")
        self.monitor_win.show()

    def start_flash(self):
        if self._is_running(self.worker):
            return
        port = self.port_combo.currentData()
        if not port:
            self.log_box.append("[WARN] Select a target COM port first.")
            return

        is_remote = self.rb_remote.isChecked()
        remote_rel = None
        local_pairs = []
        local_chip = ""

        if is_remote:
            idx = self.remote_combo.currentIndex()
            if not (0 <= idx < len(self.remote_releases)):
                self.log_box.append("[WARN] No remote firmware release selected.")
                return
            remote_rel = self.remote_releases[idx]
        else:
            if self.local_mode == "single":
                if not self.bin_path:
                    self.log_box.append("[WARN] Select a local .bin file or an IDF build/ folder first.")
                    return
                address = self.addr_combo.currentText().split(" ")[0]
                if self.bin_info.get("kind") == "app" and address == "0x0":
                    reply = QMessageBox.warning(
                        self,
                        "Unsafe Flash Offset Warning",
                        "This file is an Application-only binary, NOT a merged image.\n\n"
                        "Flashing it at 0x0 will overwrite the bootloader and cause a boot loop.\n"
                        "Click 'No' to switch to 0x10000 (App), or 'Yes' only if you really want 0x0.",
                        QMessageBox.Yes | QMessageBox.No,
                        QMessageBox.No,
                    )
                    if reply == QMessageBox.No:
                        self.addr_combo.setCurrentIndex(0)
                        return
                local_pairs = [(address, self.bin_path)]
                local_chip = self.bin_info.get("chip", "")
            else:
                local_pairs = self.idf_flash_pairs
                local_chip = self.idf_expected_chip

        if self.monitor_win:
            self.monitor_win.disconnect_serial()

        self.log_box.clear()
        self.log_box.append(
            f"Brand: {self.cfg.get('brand_name', 'EMBEDDED STUDIO')}  |  "
            f"Operator: {self.cfg.get('operator', 'Developer')}  |  "
            f"Timestamp: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}"
        )
        self.progress.setValue(0)
        self.btn_flash.setEnabled(False)
        self._set_status(
            "FLASHING",
            "Downloading and programming target device..." if is_remote else "Programming target device...",
        )

        worker = FlashWorker(
            port=port,
            baud=self.baud_combo.currentText(),
            erase_all=self.chk_erase.isChecked(),
            verify_boot=self.chk_verify.isChecked(),
            use_cache=bool(self.cfg.get("use_cache", True)),
            local_pairs=local_pairs,
            local_expected_chip=local_chip,
            remote_release=remote_rel,
            remote_offset_choice=self.remote_addr_combo.currentText(),
        )
        worker.log_signal.connect(self.log_box.append)
        worker.progress_signal.connect(self.progress.setValue)
        worker.done_signal.connect(self.flash_finished)
        self._track_thread(worker, "worker")
        self.worker = worker
        worker.start()

    def flash_finished(self, ok: bool, msg: str, meta: dict):
        self.btn_flash.setEnabled(True)
        if meta.get("chip") or meta.get("mac"):
            self.chip_info_lbl.setText(f"Chip info: {meta.get('chip', 'Target')}  |  MAC: {meta.get('mac', 'N/A')}")

        if ok:
            self._set_status("VERIFIED", msg)
            self.log_box.append(f"\n[COMPLETE] {msg} ({meta.get('duration', '0')}s)")
        else:
            self._set_status("ERROR", msg)
            self.log_box.append(f"\n[ERROR] {msg}")

        # Write automated audit row to flash_audit_log.csv
        append_qc_audit_log(
            {
                "Timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                "Operator": self.cfg.get("operator", "Developer"),
                "Brand": self.cfg.get("brand_name", "EMBEDDED STUDIO"),
                "Target_Chip": meta.get("chip", ""),
                "MAC_Address": meta.get("mac", ""),
                "Port": self.port_combo.currentData() or "",
                "Source": "Remote" if self.rb_remote.isChecked() else "Local",
                "Firmware": meta.get("firmware", ""),
                "Offset": meta.get("offset", ""),
                "SHA256": meta.get("sha256", ""),
                "Duration_Sec": meta.get("duration", ""),
                "Status": "VERIFIED" if ok else "ERROR",
                "Details": msg,
            }
        )

    def save_log(self):
        default_name = f"flash_log_{datetime.now().strftime('%Y%m%d_%H%M%S')}.txt"
        path, _ = QFileDialog.getSaveFileName(self, "Save Flash Log", default_name, "Text Files (*.txt)")
        if path:
            with open(path, "w", encoding="utf-8") as f:
                f.write(self.log_box.toPlainText())

    def closeEvent(self, event):
        if self.monitor_win:
            self.monitor_win.close()
        for t in list(self._bg_threads):
            if self._is_running(t):
                t.wait(2000)
        event.accept()


if __name__ == "__main__":
    app = QApplication(sys.argv)
    app.setStyle("Fusion")

    cfg = load_config()

    splash = BrandedSplashScreen(cfg)
    splash.show()
    splash.set_progress(40, "Loading station configuration...")

    window = DeviceLoaderApp(cfg)
    splash.set_progress(100, "Launching flashing workspace...")

    window.show()
    splash.close()
    sys.exit(app.exec())