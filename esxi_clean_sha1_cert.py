#!/usr/bin/env python3
"""ESXi TLS 憑證鏈 SHA-1 / AAA Root CA 批次自動化清理與複驗工具 (v2 - 50台規模強化版)

適用情境：
- Sectigo 切換至 R46 (Root) / R36 (Intermediate) 憑證鏈後，批次清理相容性交叉簽署殘留的
  AAA Certificate Services (SHA-1) 憑證，保留乾淨的 Leaf + R36 (+ R46) 信任鏈。

特性：
- 零寫死：支援主機清單、文字檔與 CIDR 網段展開；密碼由終端機安全輸入（支援 SSH Key）。
- 跨環境相容：優先使用系統 openssl，若本機未安裝則自動切換純 Python TLS 檢測。
- 分級併發：預檢預設 20 執行緒（數秒掃完 50 台）；修復預設 3 執行緒，避免觸發 vCenter 斷連風暴。
- 金絲雀 + 熔斷保護：支援 --canary 先修第 1 台驗證通過再放行其餘主機；連續失敗達 --max-fail 自動中止。
- 稽核報表與續跑檔：自動輸出 CSV 報表，若有失敗主機自動產出清單供排除後直接重跑。

使用範例：
  1. 唯讀預檢（20 併發快速掃描）：
     python esxi_clean_sha1_cert-v2.py --hosts-file esxi_hosts.txt

  2. 正式修復（強烈建議搭配 --canary 先驗證 1 台，其餘 3 台併發執行）：
     python esxi_clean_sha1_cert-v2.py --hosts-file esxi_hosts.txt --apply --canary

  3. 失敗主機續跑：
     python esxi_clean_sha1_cert-v2.py --hosts-file failed_hosts_YYYYMMDD_HHMMSS.txt --apply
"""

import argparse
import csv
import getpass
import ipaddress
import os
import re
import shutil
import socket
import ssl
import struct
import subprocess
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Optional, Tuple


PRINT_LOCK = threading.Lock()


def safe_print(msg: str) -> None:
    with PRINT_LOCK:
        print(msg, flush=True)


def find_openssl() -> Optional[str]:
    """跨平台尋找系統可用的 openssl 執行檔"""
    found = shutil.which("openssl")
    if found:
        return found

    candidates = [
        r"C:\Program Files\Git\usr\bin\openssl.exe",
        r"C:\Program Files\Git\mingw64\bin\openssl.exe",
        "/opt/homebrew/bin/openssl",
        "/usr/local/bin/openssl",
        "/usr/bin/openssl",
    ]
    for path in candidates:
        if Path(path).is_file():
            return path
    return None


def is_ip_address(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def expand_targets(raw_items: List[str]) -> List[str]:
    """展開主機名稱、單一 IP 或 CIDR 網段（例如 10.10.20.0/26）並去除重複"""
    expanded: List[str] = []
    for item in raw_items:
        s = item.strip()
        if not s or s.startswith("#"):
            continue
        if "/" in s:
            try:
                net = ipaddress.ip_network(s, strict=False)
                for ip in net.hosts():
                    expanded.append(str(ip))
                continue
            except ValueError:
                pass
        expanded.append(s)
    return list(dict.fromkeys(expanded))


def _recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        part = sock.recv(n - len(buf))
        if not part:
            break
        buf.extend(part)
    return bytes(buf)


def _fetch_cert_chain_raw_tls12(host: str, port: int, timeout: float = 6.0) -> bytes:
    """純 Python 發送 TLS 1.2 ClientHello，取得伺服器回傳的明文 Certificate 封包內容"""
    extensions = b""
    if not is_ip_address(host):
        host_bytes = host.encode("ascii")
        sni_entry = b"\x00" + struct.pack("!H", len(host_bytes)) + host_bytes
        sni_list = struct.pack("!H", len(sni_entry)) + sni_entry
        extensions += struct.pack("!HH", 0x0000, len(sni_list)) + sni_list

    extensions += b"\x00\x0a\x00\x06\x00\x04\x00\x17\x00\x18"
    extensions += b"\x00\x0b\x00\x02\x01\x00"

    ciphers = (
        b"\xc0\x2f\xc0\x30\xc0\x2b\xc0\x2c"
        b"\xc0\x13\xc0\x14\x00\x9c\x00\x9d\x00\x2f\x00\x35"
    )
    body = (
        b"\x03\x03"
        + os.urandom(32)
        + b"\x00"
        + struct.pack("!H", len(ciphers)) + ciphers
        + b"\x01\x00"
        + struct.pack("!H", len(extensions)) + extensions
    )
    handshake = b"\x01" + struct.pack("!I", len(body))[1:] + body
    record = b"\x16\x03\x01" + struct.pack("!H", len(handshake)) + handshake

    raw_data = b""
    with socket.create_connection((host, port), timeout=timeout) as sock:
        sock.settimeout(timeout)
        sock.sendall(record)
        for _ in range(15):
            hdr = _recv_exact(sock, 5)
            if len(hdr) < 5:
                break
            content_type, _, length = struct.unpack("!BHH", hdr)
            chunk = _recv_exact(sock, length)
            if content_type == 0x16:
                raw_data += chunk
                if b"AAA Certificate Services" in raw_data or b"\x0e\x00\x00\x00" in chunk:
                    break
            else:
                break
    return raw_data


def _probe_via_python_ssl(host: str, port: int = 443) -> Dict[str, object]:
    """純 Python Fallback：不依賴外部 openssl 執行檔檢查憑證鏈與驗證狀態"""
    verified_ok = False
    try:
        ctx = ssl.create_default_context()
        sni = None if is_ip_address(host) else host
        with socket.create_connection((host, port), timeout=6) as sock:
            with ctx.wrap_socket(sock, server_hostname=sni) as ssock:
                verified_ok = True
                if hasattr(ssock, "get_unverified_chain"):
                    chain_der = b"".join(ssock.get_unverified_chain() or [])
                    return {
                        "reachable": True,
                        "error": "",
                        "has_aaa": b"AAA Certificate Services" in chain_der,
                        "verified_ok": True,
                    }
    except ssl.SSLCertVerificationError:
        verified_ok = False
    except Exception as e:
        return {"reachable": False, "error": str(e), "has_aaa": False, "verified_ok": False}

    try:
        raw_chain = _fetch_cert_chain_raw_tls12(host, port)
        return {
            "reachable": True,
            "error": "",
            "has_aaa": b"AAA Certificate Services" in raw_chain,
            "verified_ok": verified_ok,
        }
    except Exception as e:
        return {"reachable": False, "error": str(e), "has_aaa": False, "verified_ok": verified_ok}


def probe_external_tls(host: str, port: int = 443, openssl_bin: Optional[str] = None) -> Dict[str, object]:
    """優先使用 openssl s_client，若本機無 openssl 則自動切換純 Python 檢測"""
    if not openssl_bin:
        return _probe_via_python_ssl(host, port)

    cmd = [openssl_bin, "s_client", "-connect", f"{host}:{port}", "-showcerts"]
    if not is_ip_address(host):
        cmd.extend(["-servername", host])

    try:
        out = subprocess.check_output(
            cmd,
            input=b"",
            stderr=subprocess.DEVNULL,
            timeout=8,
        ).decode(errors="replace")
    except Exception as e:
        return {"reachable": False, "error": str(e), "has_aaa": False, "verified_ok": False}

    return {
        "reachable": True,
        "error": "",
        "has_aaa": "AAA Certificate Services" in out,
        "verified_ok": "Verification: OK" in out,
    }


def fix_esxi_host_via_ssh(
    host: str,
    username: str,
    password: str,
    ssh_port: int = 22,
    key_filename: Optional[str] = None,
) -> Tuple[bool, str, str]:
    """透過 Paramiko SSH 連入 ESXi 備份並精準剔除 rui.crt 內之 AAA / SHA-1 憑證，再重載管理服務"""
    try:
        import paramiko
    except ImportError:
        return False, "", "缺少 paramiko 套件，請先安裝：pip install paramiko"

    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    remote_script = f"""set -e
CRT="/etc/vmware/ssl/rui.crt"
BAK="/etc/vmware/ssl/rui.crt.bak.{ts}"
TMPDIR="/tmp/esxi_cert_clean_{ts}"

cp "$CRT" "$BAK"
mkdir -p "$TMPDIR"
awk -v dir="$TMPDIR" '/BEGIN CERTIFICATE/{{i++}} i>0 {{fname=sprintf("%s/c_%04d.pem", dir, i); print > fname}}' "$BAK"

OUT="$TMPDIR/new_rui.crt"
: > "$OUT"
KEPT=0
REMOVED=0

for f in "$TMPDIR"/c_*.pem; do
    [ -f "$f" ] || continue
    INFO=$(openssl x509 -in "$f" -noout -subject -issuer -text 2>/dev/null | grep -E "subject=|issuer=|Signature Algorithm" | head -n 4 || true)
    if echo "$INFO" | grep -qiE "AAA Certificate Services|sha1WithRSAEncryption"; then
        REMOVED=$((REMOVED + 1))
    else
        cat "$f" >> "$OUT"
        KEPT=$((KEPT + 1))
    fi
done

if [ "$KEPT" -lt 1 ]; then
    rm -rf "$TMPDIR"
    echo "ABORT: 安全保護觸發，過濾後剩餘憑證為 0，已保留原檔未變更。"
    exit 2
fi

cp "$OUT" "$CRT"
rm -rf "$TMPDIR"

/etc/init.d/rhttpproxy restart >/dev/null 2>&1
/etc/init.d/hostd restart >/dev/null 2>&1
/etc/init.d/vpxa restart >/dev/null 2>&1 || true

echo "OK: 保留 $KEPT 張、移除 $REMOVED 張，備份檔: $BAK"
"""

    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    try:
        connect_kwargs = {
            "hostname": host,
            "port": ssh_port,
            "username": username,
            "timeout": 10,
            "allow_agent": True,
            "look_for_keys": True,
        }
        if password:
            connect_kwargs["password"] = password
        if key_filename:
            connect_kwargs["key_filename"] = key_filename

        client.connect(**connect_kwargs)

        _, stdout, stderr = client.exec_command(remote_script, timeout=90)
        rc = stdout.channel.recv_exit_status()
        out_txt = stdout.read().decode(errors="replace").strip()
        err_txt = stderr.read().decode(errors="replace").strip()
        if rc != 0:
            return False, "", f"遠端執行失敗 (exit={rc}): {out_txt} {err_txt}".strip()

        bak_match = re.search(r"備份檔:\s*(\S+)", out_txt)
        bak_path = bak_match.group(1) if bak_match else ""
        return True, bak_path, out_txt
    except Exception as e:
        return False, "", f"SSH 連線/執行異常: {e}"
    finally:
        client.close()


def process_single_apply(
    host: str,
    username: str,
    password: str,
    ssh_port: int,
    ssh_key: Optional[str],
    tls_port: int,
    openssl_bin: Optional[str],
) -> Dict[str, object]:
    """執行單台 ESXi 的 SSH 清理與重載後外部複驗"""
    t0 = time.time()
    ok, bak_path, msg = fix_esxi_host_via_ssh(host, username, password, ssh_port, ssh_key)
    if not ok:
        dur = round(time.time() - t0, 1)
        safe_print(f"  ❌ {host:28s} | SSH 失敗 ({dur}s): {msg}")
        return {
            "host": host,
            "ok": False,
            "backup_file": bak_path,
            "post_status": "SSH_FAILED",
            "detail": msg,
            "duration_sec": dur,
        }

    # 等待 rhttpproxy 完成重載後自動遠端複驗（最多重試 4 次）
    post: Dict[str, object] = {}
    for _ in range(4):
        time.sleep(3)
        post = probe_external_tls(host, port=tls_port, openssl_bin=openssl_bin)
        if post.get("reachable") and not post.get("has_aaa") and post.get("verified_ok"):
            break

    dur = round(time.time() - t0, 1)
    if post.get("reachable") and not post.get("has_aaa") and post.get("verified_ok"):
        safe_print(f"  ✅ {host:28s} | 修復並複驗通過 ({dur}s) | {msg}")
        return {
            "host": host,
            "ok": True,
            "backup_file": bak_path,
            "post_status": "VERIFIED_OK",
            "detail": msg,
            "duration_sec": dur,
        }

    detail = (
        f"複驗未完全通過 (reachable={post.get('reachable')}, "
        f"has_aaa={post.get('has_aaa')}, verified_ok={post.get('verified_ok')}) | {msg}"
    )
    safe_print(f"  ⚠️ {host:28s} | {detail} ({dur}s)")
    return {
        "host": host,
        "ok": False,
        "backup_file": bak_path,
        "post_status": "VERIFY_WARN",
        "detail": detail,
        "duration_sec": dur,
    }


def write_reports(records: List[Dict[str, object]], ts_str: str, is_apply: bool) -> Tuple[str, Optional[str]]:
    """輸出稽核用 CSV 報表；若正式修復有失敗主機則額外輸出重跑清單"""
    csv_name = f"esxi_cert_report_{ts_str}.csv"
    fieldnames = ["host", "pre_status", "action", "post_status", "backup_file", "duration_sec", "detail"]
    with open(csv_name, "w", encoding="utf-8-sig", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        for r in records:
            writer.writerow({k: r.get(k, "") for k in fieldnames})

    failed_file: Optional[str] = None
    if is_apply:
        failed_hosts = [
            str(r["host"])
            for r in records
            if r.get("action") in ("APPLY", "SKIPPED_CIRCUIT_BREAKER") and r.get("post_status") != "VERIFIED_OK"
        ]
        if failed_hosts:
            failed_file = f"failed_hosts_{ts_str}.txt"
            Path(failed_file).write_text("\n".join(failed_hosts) + "\n", encoding="utf-8")

    return csv_name, failed_file


def main() -> None:
    parser = argparse.ArgumentParser(description="ESXi TLS 憑證鏈 SHA-1 / AAA Root CA 批次清理與複驗工具 (v2)")
    parser.add_argument("--hosts", nargs="*", default=[], help="目標 ESXi 主機名稱、IP 或 CIDR 清單")
    parser.add_argument("--hosts-file", type=str, default="", help="主機清單文字檔（每行一台或 CIDR，# 為註解）")
    parser.add_argument("--user", type=str, default="root", help="ESXi SSH 帳號（預設 root）")
    parser.add_argument("--ssh-port", type=int, default=22, help="ESXi SSH 連接埠（預設 22）")
    parser.add_argument("--ssh-key", type=str, default=None, help="指定 SSH 私鑰路徑（選填）")
    parser.add_argument("--tls-port", type=int, default=443, help="ESXi HTTPS/TLS 檢查連接埠（預設 443）")
    parser.add_argument("--scan-workers", type=int, default=20, help="唯讀預檢併發數（預設 20）")
    parser.add_argument("--apply-workers", type=int, default=3, help="正式修復併發數（預設 3，避免 vCenter 告警風暴）")
    parser.add_argument("--canary", action="store_true", help="金絲雀模式：先修第 1 台並複驗通過，再執行其餘主機")
    parser.add_argument("--max-fail", type=int, default=3, help="熔斷門檻：修復失敗累計達此數量即中止剩餘任務（預設 3，0 為停用）")
    parser.add_argument("--yes", action="store_true", help="搭配 --canary 時，金絲雀通過後免手動確認直接繼續")
    parser.add_argument("--apply", action="store_true", help="正式執行修復（未加此參數預設為安全唯讀預檢）")
    args = parser.parse_args()

    raw_items: List[str] = list(args.hosts)
    if args.hosts_file:
        p = Path(args.hosts_file)
        if not p.exists():
            print(f"❌ 找不到主機清單檔案: {p}")
            sys.exit(1)
        raw_items.extend(p.read_text(encoding="utf-8").splitlines())

    hosts = expand_targets(raw_items)
    if not hosts:
        print("請使用 --hosts 或 --hosts-file 指定至少一台 ESXi 主機或 CIDR 網段。")
        sys.exit(1)

    openssl_bin = find_openssl()
    probe_engine = f"OpenSSL ({openssl_bin})" if openssl_bin else "純 Python TLS Fallback"
    ts_str = datetime.now().strftime("%Y%m%d_%H%M%S")

    mode_str = "🔥 正式修復模式 (--apply)" if args.apply else "🔍 唯讀預檢模式 (--dry-run)"
    print(f"\n{'='*72}")
    print(f"🛡️ ESXi SHA-1 / AAA Root CA 批次清理工具 v2 | {mode_str}")
    print(f"🔧 檢測引擎: {probe_engine} | 目標總數: {len(hosts)} 台")
    if args.apply:
        print(f"⚙️ 修復併發: {args.apply_workers} | 金絲雀: {'啟用' if args.canary else '停用'} | 熔斷門檻: {args.max_fail}")
    print(f"{'='*72}\n")

    # 階段 1：併發唯讀預檢
    print(f"📡 開始併發預檢（workers={args.scan_workers}）...")
    scan_results: Dict[str, Dict[str, object]] = {}
    with ThreadPoolExecutor(max_workers=max(1, args.scan_workers)) as pool:
        future_map = {
            pool.submit(probe_external_tls, h, args.tls_port, openssl_bin): h
            for h in hosts
        }
        for fut in as_completed(future_map):
            h = future_map[fut]
            res = fut.result()
            scan_results[h] = res
            if not res["reachable"]:
                safe_print(f"  ❌ {h:28s} | 無法連線 {args.tls_port}: {res['error']}")
            elif not res["has_aaa"]:
                safe_print(
                    f"  ✅ {h:28s} | 已乾淨（無 AAA，Verification={'OK' if res['verified_ok'] else 'WARN'}）"
                )
            else:
                safe_print(f"  ⚠️ {h:28s} | 檢出 AAA Certificate Services (SHA-1) — 待修復")

    # 維持原始順序整理紀錄
    records_by_host: Dict[str, Dict[str, object]] = {}
    need_fix: List[str] = []
    for h in hosts:
        res = scan_results[h]
        if not res["reachable"]:
            pre_status = "UNREACHABLE"
            detail = str(res["error"])
        elif not res["has_aaa"]:
            pre_status = "CLEAN_OK" if res["verified_ok"] else "CLEAN_WARN"
            detail = "無 AAA Certificate Services"
        else:
            pre_status = "NEED_FIX"
            detail = "檢出 AAA Certificate Services (SHA-1)"
            need_fix.append(h)

        records_by_host[h] = {
            "host": h,
            "pre_status": pre_status,
            "action": "DRY_RUN",
            "post_status": pre_status,
            "backup_file": "",
            "duration_sec": 0.0,
            "detail": detail,
        }

    if not args.apply:
        csv_name, _ = write_reports(list(records_by_host.values()), ts_str, is_apply=False)
        print(f"\n📋 預檢完成：共掃描 {len(hosts)} 台，其中 {len(need_fix)} 台需要清理。")
        print(f"📄 預檢報表已儲存：{csv_name}")
        if need_fix:
            script_cmd = sys.argv[0]
            print("👉 確認無誤後，建議加上 --apply --canary 執行正式清理：")
            if args.hosts_file:
                print(f"   python {script_cmd} --hosts-file {args.hosts_file} --apply --canary")
            else:
                print(f"   python {script_cmd} --hosts {' '.join(need_fix[:5])} ... --apply --canary")
        return

    if not need_fix:
        csv_name, _ = write_reports(list(records_by_host.values()), ts_str, is_apply=True)
        print(f"\n🎉 所有目標主機皆已乾淨，無需任何變更！報表：{csv_name}")
        return

    pwd = ""
    if not args.ssh_key:
        pwd = getpass.getpass(f"\n🔑 請輸入 ESXi ({args.user}) SSH 密碼（若已配置 SSH Key 直接按 Enter）: ")

    remaining_hosts = list(need_fix)
    fail_count = 0

    # 階段 2A：金絲雀測試（先修第 1 台）
    if args.canary and remaining_hosts:
        canary_host = remaining_hosts.pop(0)
        print(f"\n🐤 [金絲雀模式] 優先處理第 1 台主機：{canary_host}")
        r = process_single_apply(
            canary_host, args.user, pwd, args.ssh_port, args.ssh_key, args.tls_port, openssl_bin
        )
        records_by_host[canary_host].update({
            "action": "APPLY",
            "post_status": r["post_status"],
            "backup_file": r["backup_file"],
            "duration_sec": r["duration_sec"],
            "detail": r["detail"],
        })
        if not r["ok"]:
            print(f"\n🛑 金絲雀主機 {canary_host} 未通過複驗，為確保安全已中止其餘 {len(remaining_hosts)} 台作業！")
            for h in remaining_hosts:
                records_by_host[h].update({
                    "action": "SKIPPED_CIRCUIT_BREAKER",
                    "post_status": "SKIPPED",
                    "detail": "因金絲雀失敗中止",
                })
            csv_name, failed_file = write_reports(list(records_by_host.values()), ts_str, is_apply=True)
            print(f"📄 報表已儲存：{csv_name}")
            if failed_file:
                print(f"🔁 未完成主機清單：{failed_file}")
            sys.exit(2)

        if remaining_hosts and not args.yes:
            ans = input(f"\n✅ 金絲雀主機 {canary_host} 複驗通過！是否繼續修復剩餘 {len(remaining_hosts)} 台？ [y/N]: ").strip().lower()
            if ans not in ("y", "yes"):
                print("⏹️ 已依指示暫停其餘主機。")
                for h in remaining_hosts:
                    records_by_host[h].update({
                        "action": "SKIPPED_USER",
                        "post_status": "SKIPPED",
                        "detail": "使用者於金絲雀確認後取消",
                    })
                csv_name, _ = write_reports(list(records_by_host.values()), ts_str, is_apply=True)
                print(f"📄 報表已儲存：{csv_name}")
                return

    # 階段 2B：限流併發批次修復（含熔斷機制）
    if remaining_hosts:
        print(f"\n🚀 開始批次修復剩餘 {len(remaining_hosts)} 台（apply-workers={args.apply_workers}）...")
        stop_flag = False
        batch_size = max(1, args.apply_workers)

        for i in range(0, len(remaining_hosts), batch_size):
            batch = remaining_hosts[i : i + batch_size]
            if stop_flag:
                for h in batch:
                    records_by_host[h].update({
                        "action": "SKIPPED_CIRCUIT_BREAKER",
                        "post_status": "SKIPPED",
                        "detail": f"失敗累計達熔斷門檻 ({args.max_fail})，自動略過",
                    })
                continue

            with ThreadPoolExecutor(max_workers=batch_size) as pool:
                future_map = {
                    pool.submit(
                        process_single_apply,
                        h,
                        args.user,
                        pwd,
                        args.ssh_port,
                        args.ssh_key,
                        args.tls_port,
                        openssl_bin,
                    ): h
                    for h in batch
                }
                for fut in as_completed(future_map):
                    r = fut.result()
                    h = str(r["host"])
                    records_by_host[h].update({
                        "action": "APPLY",
                        "post_status": r["post_status"],
                        "backup_file": r["backup_file"],
                        "duration_sec": r["duration_sec"],
                        "detail": r["detail"],
                    })
                    if not r["ok"]:
                        fail_count += 1

            if args.max_fail > 0 and fail_count >= args.max_fail:
                safe_print(f"\n🛑 失敗數已達熔斷門檻 ({fail_count}/{args.max_fail})，立即停止派發後續批次！")
                stop_flag = True

    # 階段 3：總結與匯出報表
    all_records = list(records_by_host.values())
    csv_name, failed_file = write_reports(all_records, ts_str, is_apply=True)

    ok_cnt = sum(1 for r in all_records if r["action"] == "APPLY" and r["post_status"] == "VERIFIED_OK")
    fail_cnt = sum(1 for r in all_records if r["action"] == "APPLY" and r["post_status"] != "VERIFIED_OK")
    skip_cnt = sum(1 for r in all_records if str(r["action"]).startswith("SKIPPED"))

    print(f"\n{'='*72}")
    print(f"📊 批次修復總結 | 成功: {ok_cnt} | 失敗: {fail_cnt} | 略過: {skip_cnt} | 原本已乾淨/不可達: {len(hosts) - len(need_fix)}")
    print(f"📄 稽核報表: {csv_name}")
    if failed_file:
        print(f"🔁 失敗/未完成續跑清單: {failed_file}")
    print(f"{'='*72}")


if __name__ == "__main__":
    main()
