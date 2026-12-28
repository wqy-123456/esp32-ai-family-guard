import gzip
import json
import os
import re
from pathlib import Path

Import("env")

ROOT = Path(env["PROJECT_DIR"])
SRC = ROOT / "src"
WEB = ROOT / "web"
RULES = ROOT / "rules"
LOCAL = ROOT / ".local"

MAX_RULES = 85000
DOMAIN_RE = re.compile(r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$")

TV_HINTS = ("tv", "ott", "miui", "xiaomi", "hismart", "coocaa", "skyworth", "tcl", "mgtv", "iqiyi", "youku", "gitv", "cibn", "letv", "konka", "changhong")
MALWARE_HINTS = ("apk", "malware", "trojan", "phish", "virus", "crack", "miner", "coinhive", "cryptonight")
SCAM_HINTS = ("scam", "fraud", "casino", "bet", "gamble", "lottery", "porn", "sex", "fake", "verify-cn", "lipei", "butie", "hongbao")


def classify_domain(d: str) -> int:
    if any(k in d for k in SCAM_HINTS):
        return 1  # SCAM
    if any(k in d for k in TV_HINTS):
        return 2  # TV_AD
    if any(k in d for k in MALWARE_HINTS):
        return 4  # MALWARE
    return 3      # WEB_AD


def to_c_array(name: str, data: bytes) -> str:
    lines = [f"static const uint8_t {name}[{len(data)}] PROGMEM = {{"]
    for i in range(0, len(data), 16):
        chunk = ",".join(str(b) for b in data[i : i + 16])
        lines.append("  " + chunk + ",")
    lines.append("};")
    lines.append(f"static const size_t {name}_LEN = {len(data)};")
    return "\n".join(lines)


def build_rules_header():
    entries = {}

    anti_ad = RULES / "anti-ad-domains.txt"
    if anti_ad.exists():
        with anti_ad.open("r", encoding="utf-8", errors="ignore") as f:
            for line in f:
                s = line.strip().lower()
                if not s or s.startswith("#"):
                    continue
                if len(s) > 96 or not DOMAIN_RE.match(s):
                    continue
                entries[s] = classify_domain(s)
                if len(entries) >= MAX_RULES - 200:
                    break

    curated = RULES / "scam_and_tv.txt"
    if curated.exists():
        with curated.open("r", encoding="utf-8", errors="ignore") as f:
            for line in f:
                s = line.strip()
                if not s or s.startswith("#") or "|" not in s:
                    continue
                cat_s, dom = s.split("|", 1)
                dom = dom.strip().lower()
                cat = int(cat_s.strip())
                if dom and len(dom) <= 96:
                    entries[dom] = cat

    sorted_items = sorted(entries.items(), key=lambda x: x[0])
    # Prefix-delta binary format:
    # [prefix_len: uint8][suffix_len: uint8][category: uint8][suffix bytes...]
    blob = bytearray()
    prev = ""
    counts = {1: 0, 2: 0, 3: 0, 4: 0}
    total_str_bytes = 0
    for dom, cat in sorted_items:
        counts[cat] = counts.get(cat, 0) + 1
        total_str_bytes += len(dom) + 1
        p = 0
        lim = min(len(prev), len(dom), 255)
        while p < lim and prev[p] == dom[p]:
            p += 1
        suf = dom[p:].encode("ascii")
        blob.append(p)
        blob.append(len(suf))
        blob.append(cat)
        blob.extend(suf)
        prev = dom

    out = SRC / "generated_rules.h"
    content = "\n".join([
        "#pragma once",
        "#include <stdint.h>",
        "#include <stddef.h>",
        "#include <pgmspace.h>",
        f"static constexpr uint32_t BUILTIN_RULE_COUNT = {len(sorted_items)};",
        f"static constexpr uint32_t BUILTIN_STR_BYTES = {total_str_bytes};",
        f"static constexpr uint32_t BUILTIN_SCAM_COUNT = {counts[1]};",
        f"static constexpr uint32_t BUILTIN_TVAD_COUNT = {counts[2]};",
        f"static constexpr uint32_t BUILTIN_WEBAD_COUNT = {counts[3]};",
        f"static constexpr uint32_t BUILTIN_MALWARE_COUNT = {counts[4]};",
        to_c_array("BUILTIN_RULES_DELTA", bytes(blob)),
        "",
    ])
    if not out.exists() or out.read_text(encoding="utf-8") != content:
        out.write_text(content, encoding="utf-8")
    print(f"[embed_assets] Rules: {len(sorted_items)} domains (delta {len(blob)} B, raw arena {total_str_bytes} B)")


def build_web_header():
    dash = WEB / "dashboard.html"
    warn = WEB / "warning.html"
    parts = [
        "#pragma once",
        "#include <stdint.h>",
        "#include <stddef.h>",
        "#include <pgmspace.h>",
    ]
    for name, path in [("DASHBOARD_HTML_GZ", dash), ("WARNING_HTML_GZ", warn)]:
        raw = path.read_bytes() if path.exists() else b"<html><body>Missing asset</body></html>"
        gz = gzip.compress(raw, compresslevel=9, mtime=0)
        parts.append(to_c_array(name, gz))
        print(f"[embed_assets] Web {path.name}: {len(raw)} B -> {len(gz)} B gz")
    out = SRC / "generated_web.h"
    content = "\n".join(parts) + "\n"
    if not out.exists() or out.read_text(encoding="utf-8") != content:
        out.write_text(content, encoding="utf-8")


def build_local_seed():
    sec = LOCAL / "secrets.json"
    data = {
        "ai_endpoint": "https://dashscope.aliyuncs.com/compatible-mode/v1/chat/completions",
        "ai_model": "qwen4-35b-a3b",
        "ai_key": "",
        "wifi_ssid": "",
        "wifi_pass": "",
        "webhook_url": "",
    }
    clean_release = os.environ.get("AIGUARD_CLEAN_RELEASE", "") == "1"
    if sec.exists() and not clean_release:
        try:
            loaded = json.loads(sec.read_text(encoding="utf-8"))
            for k in data:
                if k in loaded and isinstance(loaded[k], str):
                    data[k] = loaded[k]
        except Exception as e:
            print(f"[embed_assets] Warning reading secrets.json: {e}")

    def esc(s: str) -> str:
        return s.replace("\\", "\\\\").replace('"', '\\"')

    lines = [
        "#pragma once",
        f'static constexpr const char *SEED_AI_ENDPOINT = "{esc(data["ai_endpoint"])}";',
        f'static constexpr const char *SEED_AI_MODEL = "{esc(data["ai_model"])}";',
        f'static constexpr const char *SEED_AI_KEY = "{esc(data["ai_key"])}";',
        f'static constexpr const char *SEED_WIFI_SSID = "{esc(data["wifi_ssid"])}";',
        f'static constexpr const char *SEED_WIFI_PASS = "{esc(data["wifi_pass"])}";',
        f'static constexpr const char *SEED_WEBHOOK_URL = "{esc(data["webhook_url"])}";',
        "",
    ]
    out = SRC / "local_seed.h"
    content = "\n".join(lines)
    if not out.exists() or out.read_text(encoding="utf-8") != content:
        out.write_text(content, encoding="utf-8")


build_rules_header()
build_web_header()
build_local_seed()
