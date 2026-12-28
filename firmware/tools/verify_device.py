#!/usr/bin/env python3
"""End-to-end automated acceptance test for AI Family Anti-Scam & Ad-Block DNS Guard (ESP32-S3)."""

import argparse
import concurrent.futures
import gzip
import json
import socket
import struct
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

NO_PROXY_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def build_dns_query(domain: str, txid: int = 0x1234, qtype: int = 1) -> bytes:
    header = struct.pack("!HHHHHH", txid, 0x0100, 1, 0, 0, 0)
    qname = b"".join(bytes([len(p)]) + p.encode("ascii") for p in domain.strip(".").split(".")) + b"\x00"
    question = qname + struct.pack("!HH", qtype, 1)
    return header + question


def parse_dns_a_records(pkt: bytes) -> tuple[int, list[str]]:
    if len(pkt) < 12:
        return -1, []
    txid, flags, qd, an, ns, ar = struct.unpack("!HHHHHH", pkt[:12])
    rcode = flags & 0x0F
    pos = 12
    # Skip questions
    for _ in range(qd):
        while pos < len(pkt):
            l = pkt[pos]
            if l == 0:
                pos += 1
                break
            if (l & 0xC0) == 0xC0:
                pos += 2
                break
            pos += 1 + l
        pos += 4

    ips = []
    for _ in range(an):
        if pos >= len(pkt):
            break
        if (pkt[pos] & 0xC0) == 0xC0:
            pos += 2
        else:
            while pos < len(pkt) and pkt[pos] != 0:
                pos += 1 + pkt[pos]
            pos += 1
        if pos + 10 > len(pkt):
            break
        rtype, rclass, ttl, rdlen = struct.unpack("!HHIH", pkt[pos : pos + 10])
        pos += 10
        if rtype == 1 and rdlen == 4 and pos + 4 <= len(pkt):
            ips.append(socket.inet_ntoa(pkt[pos : pos + 4]))
        pos += rdlen
    return rcode, ips


def dns_query(server_ip: str, domain: str, timeout: float = 3.0, txid: int = 0x2233) -> tuple[int, list[str], float]:
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(timeout)
    t0 = time.perf_counter()
    try:
        s.sendto(build_dns_query(domain, txid=txid), (server_ip, 53))
        data, _ = s.recvfrom(1024)
        dt_ms = (time.perf_counter() - t0) * 1000.0
        rcode, ips = parse_dns_a_records(data)
        return rcode, ips, dt_ms
    finally:
        s.close()


def http_json(ip: str, path: str, method: str = "GET", payload: dict | None = None, timeout: float = 15.0) -> dict:
    url = f"http://{ip}{path}"
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    headers = {"Content-Type": "application/json"} if data is not None else {}
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    with NO_PROXY_OPENER.open(req, timeout=timeout) as resp:
        raw = resp.read()
        if resp.headers.get("Content-Encoding") == "gzip":
            raw = gzip.decompress(raw)
        return json.loads(raw.decode("utf-8"))


def http_raw(ip: str, path: str, host: str | None = None, timeout: float = 8.0) -> tuple[int, str]:
    url = f"http://{ip}{path}"
    headers = {"Host": host} if host else {}
    req = urllib.request.Request(url, headers=headers, method="GET")
    with NO_PROXY_OPENER.open(req, timeout=timeout) as resp:
        raw = resp.read()
        if resp.headers.get("Content-Encoding") == "gzip":
            raw = gzip.decompress(raw)
        return resp.status, raw.decode("utf-8", errors="ignore")


def run_tests(board_ip: str, run_ai: bool, report_path: Path | None) -> int:
    results = []

    def check(name: str, ok: bool, detail: str):
        results.append({"name": name, "ok": ok, "detail": detail})
        tag = "PASS" if ok else "FAIL"
        print(f"[{tag}] {name}: {detail}")

    # 1. Status & PSRAM check
    st0 = http_json(board_ip, "/api/status")
    mem = st0["memory"]
    rules = st0["rules"]
    dev = st0["device"]
    check(
        "PSRAM 稳态内存与规则库装载",
        mem["managedPsramTotal"] >= 2 * 1024 * 1024 and rules["totalRules"] >= 50000,
        f"rules={rules['totalRules']}, managed={mem['managedPsramTotal']/1048576:.2f}MB, psramUsed={mem['psramUsed']/1048576:.2f}MB",
    )

    # 2. Local management domain
    rc, ips, ms = dns_query(board_ip, "guard.home")
    check("本地管理域名 guard.home 解析", rc == 0 and board_ip in ips, f"ips={ips}, {ms:.1f}ms")

    # 3. L1 Scam domain hijack + Host-aware red warning page
    rc, ips, ms = dns_query(board_ip, "yibao-butie-demo.top")
    check("L1 诈骗域名劫持至板载红牌页 IP", rc == 0 and board_ip in ips, f"ips={ips}, {ms:.1f}ms")

    code, html = http_raw(board_ip, "/", host="yibao-butie-demo.top")
    check(
        "Host 感知长辈大字防诈红牌页",
        code == 200 and "高危风险网站" in html and "AI 反诈守护盒" in html,
        f"http={code}, len={len(html)}",
    )

    winfo = http_json(board_ip, "/api/warn-info?domain=yibao-butie-demo.top")
    check(
        "红牌警告页 /api/warn-info 详情接口",
        winfo.get("blocked") is True and winfo.get("category") == "scam",
        f"cat={winfo.get('category')}, risk={winfo.get('risk')}",
    )

    # 4. Smart TV Ad & Web Ad block (0.0.0.0)
    rc_tv, ips_tv, ms_tv = dns_query(board_ip, "ad.xiaomi.com")
    rc_tv2, ips_tv2, _ = dns_query(board_ip, "ad.hismarttv.com")
    rc_ad, ips_ad, _ = dns_query(board_ip, "doubleclick.net")
    check(
        "智能电视开机广告与网页广告拦截 (0.0.0.0)",
        ips_tv == ["0.0.0.0"] and ips_tv2 == ["0.0.0.0"] and ips_ad == ["0.0.0.0"],
        f"xiaomi={ips_tv}, hismarttv={ips_tv2}, doubleclick={ips_ad}, {ms_tv:.1f}ms",
    )

    # 5. Concurrent DNS stress test + simultaneous PSRAM A/B dual-buffer hot reload
    domains = [
        "yibao-butie-demo.top",
        "ad.xiaomi.com",
        "ad.hismarttv.com",
        "doubleclick.net",
        "guard.home",
        "kuaidi-lipei-demo.xyz",
    ]
    swap_before = rules["swapCount"]
    reload_res = {}

    def fire_dns(idx: int) -> bool:
        d = domains[idx % len(domains)]
        time.sleep((idx // 6) * 0.11)
        try:
            r, resp_ips, _ = dns_query(board_ip, d, timeout=2.5, txid=0x3000 + idx)
            return r == 0 and len(resp_ips) > 0
        except Exception:
            return False

    def do_reload():
        time.sleep(0.08)
        reload_res["data"] = http_json(board_ip, "/api/rules/reload", method="POST", payload={}, timeout=20.0)

    with concurrent.futures.ThreadPoolExecutor(max_workers=6) as ex:
        f_reload = ex.submit(do_reload)
        futs = [ex.submit(fire_dns, i) for i in range(60)]
        dns_ok = sum(1 for f in futs if f.result())
        f_reload.result()

    rdat = reload_res.get("data", {})
    st_after = http_json(board_ip, "/api/status")
    peak_mb = st_after["memory"]["managedPsramPeak"] / 1048576.0
    check(
        "并发 DNS (60 请求) + PSRAM A/B 零中断热重载",
        dns_ok == 60 and rdat.get("ok") is True and rdat.get("swapCount", 0) > swap_before and peak_mb >= 4.5,
        f"dns_ok={dns_ok}/60, swapCount={rdat.get('swapCount')}, swapMs={rdat.get('lastSwapMs')}ms, peak={peak_mb:.2f}MB",
    )

    # 6. Whitelist add & remove test
    http_json(board_ip, "/api/custom-rules", method="POST", payload={"action": "add", "domain": "demo-scam.test", "category": 0})
    rc_w, ips_w, _ = dns_query(board_ip, "demo-scam.test")
    http_json(board_ip, "/api/custom-rules", method="POST", payload={"action": "remove", "domain": "demo-scam.test"})
    rc_b, ips_b, _ = dns_query(board_ip, "demo-scam.test")
    check(
        "动态白名单放行与移除恢复拦截",
        (board_ip not in ips_w) and (board_ip in ips_b),
        f"whitelisted_ips={ips_w}, restored_block_ips={ips_b}",
    )

    # 7. Online tests (Upstream DNS + Cache + Qwen4 AI live check)
    if dev.get("staConnected"):
        rc_n1, ips_n1, ms_n1 = dns_query(board_ip, "www.baidu.com", timeout=4.0)
        rc_n2, ips_n2, ms_n2 = dns_query(board_ip, "www.baidu.com", timeout=4.0)
        check(
            "公网正常域名上游解析 + PSRAM DNS 缓存加速",
            rc_n1 == 0 and len(ips_n1) > 0 and rc_n2 == 0 and len(ips_n2) > 0,
            f"1st={ips_n1} ({ms_n1:.1f}ms), 2nd={ips_n2} ({ms_n2:.1f}ms)",
        )

        if run_ai:
            ai_scam = http_json(
                board_ip,
                "/api/ai/check",
                method="POST",
                payload={"domain": "yibao-butie-cn.xyz"},
                timeout=25.0,
            )
            v_scam = ai_scam.get("verdict", {})
            rc_ai, ips_ai, _ = dns_query(board_ip, "yibao-butie-cn.xyz")
            check(
                "Qwen4 AI 识别未收录钓鱼域名并自动封禁",
                ai_scam.get("ok") is True and v_scam.get("risk", 0) >= 70 and v_scam.get("autoBlocked") is True and board_ip in ips_ai,
                f"risk={v_scam.get('risk')}, type={v_scam.get('scamType')}, elapsed={ai_scam.get('elapsedMs')}ms, dns_after={ips_ai}",
            )

            ai_safe = http_json(
                board_ip,
                "/api/ai/check",
                method="POST",
                payload={"domain": "www.baidu.com"},
                timeout=25.0,
            )
            v_safe = ai_safe.get("verdict", {})
            check(
                "Qwen4 AI 正常域名对照研判",
                ai_safe.get("ok") is True and v_safe.get("risk", 100) < 40 and v_safe.get("autoBlocked") is False,
                f"risk={v_safe.get('risk')}, type={v_safe.get('scamType')}, elapsed={ai_safe.get('elapsedMs')}ms",
            )
    else:
        print("[SKIP] STA 未联网，跳过上游公网 DNS 与 Qwen4 云端 AI 实测（连入家庭 Wi-Fi 后加 --ai 自动全测）")

    # Final snapshot
    st_final = http_json(board_ip, "/api/status")
    passed = sum(1 for r in results if r["ok"])
    print(f"\n=== Acceptance Summary: {passed}/{len(results)} PASSED ===")

    if report_path:
        report_path.parent.mkdir(parents=True, exist_ok=True)
        report_path.write_text(
            json.dumps({"boardIp": board_ip, "results": results, "finalStatus": st_final}, ensure_ascii=False, indent=2),
            encoding="utf-8",
        )
        print(f"Saved report to {report_path}")

    return 0 if passed == len(results) else 1


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--ip", required=True, help="ESP32-S3 IP address (STA IP or 192.168.4.1)")
    ap.add_argument("--ai", action="store_true", help="Also run live Qwen4 AI semantic checks")
    ap.add_argument("--report", type=Path, default=None, help="Path to write JSON acceptance report")
    args = ap.parse_args()
    sys.exit(run_tests(args.ip, args.ai, args.report))


if __name__ == "__main__":
    main()
