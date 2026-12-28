#!/usr/bin/env python3
"""Auto-detect ESP32-S3 COM port and flash the merged single-file firmware."""

import argparse
import subprocess
import sys
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
BIN_FILE = BASE_DIR / "ai-guard-esp32s3-full.bin"


def detect_esp32_ports() -> list[tuple[str, str]]:
    try:
        from serial.tools import list_ports
        ports = []
        for p in list_ports.comports():
            desc = f"{p.description} ({p.hwid})"
            ports.append((p.device, desc))
        return ports
    except Exception:
        return []


def pick_port(cli_port: str | None) -> str:
    if cli_port:
        return cli_port
    ports = detect_esp32_ports()
    # Prefer Espressif native USB (VID:303A) or CP210x / CH340 USB-UART
    preferred = [p for p in ports if any(k in p[1].upper() for k in ("303A", "10C4", "1A86", "USB SERIAL"))]
    if len(preferred) == 1:
        print(f"[自动识别] 检测到 ESP32-S3 串口: {preferred[0][0]} - {preferred[0][1]}")
        return preferred[0][0]
    if ports:
        print("检测到以下串口：")
        for idx, (dev, desc) in enumerate(ports, 1):
            print(f"  {idx}. {dev} - {desc}")
        raw = input("请输入要烧录的串口号（例如 COM5，直接回车选第 1 个）: ").strip()
        if not raw:
            return (preferred[0][0] if preferred else ports[0][0])
        if raw.isdigit() and 1 <= int(raw) <= len(ports):
            return ports[int(raw) - 1][0]
        return raw.upper()
    return input("未自动检测到串口，请手动输入 ESP32-S3 串口号（例如 COM5）: ").strip().upper()


def ensure_esptool():
    try:
        import esptool  # noqa: F401
        return [sys.executable, "-m", "esptool"]
    except ImportError:
        pio_esptool = Path.home() / ".platformio" / "packages" / "tool-esptoolpy" / "esptool.py"
        if pio_esptool.exists():
            return [sys.executable, str(pio_esptool)]
        print("[安装] 正在安装 esptool 与 pyserial（清华源）...")
        subprocess.check_call([
            sys.executable, "-m", "pip", "install", "-q",
            "-i", "https://pypi.tuna.tsinghua.edu.cn/simple", "esptool", "pyserial",
        ])
        return [sys.executable, "-m", "esptool"]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", default=None, help="Explicit COM port (e.g. COM5)")
    ap.add_argument("--baud", default="921600", help="Upload baud rate")
    args = ap.parse_args()

    if not BIN_FILE.exists():
        print(f"[错误] 未找到固件文件: {BIN_FILE}")
        sys.exit(1)

    esptool_cmd = ensure_esptool()
    port = pick_port(args.port)
    print(f"\n[开始烧录] 端口={port}  波特率={args.baud}  固件={BIN_FILE.name} ({BIN_FILE.stat().st_size/1048576:.2f} MB)")
    cmd = esptool_cmd + [
        "--chip", "esp32s3",
        "--port", port,
        "--baud", str(args.baud),
        "--before", "default_reset",
        "--after", "hard_reset",
        "write_flash", "-z",
        "--flash_mode", "qio",
        "--flash_freq", "80m",
        "--flash_size", "16MB",
        "0x0", str(BIN_FILE),
    ]
    rc = subprocess.call(cmd)
    if rc == 0:
        print("\n[烧录成功！]")
        print("1. 等待 3 秒，手机/电脑连接开发板热点 AI-Guard-XXXX（默认密码 12345678）")
        print("2. 浏览器打开 http://192.168.4.1/ 进入控制台，配置家中 2.4GHz Wi-Fi 与 Qwen4 API Key 即可使用！")
    else:
        print("\n[烧录失败] 请确认数据线插在 ESP32-S3 原生 USB 口且无其他串口工具占用，必要时按住 BOOT 键再点一下 RST 键重试。")
    sys.exit(rc)


if __name__ == "__main__":
    main()
