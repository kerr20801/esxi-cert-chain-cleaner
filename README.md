🛡️ ESXi TLS Certificate Chain Cleaner (SHA-1 / AAA Root CA)
![Python 3.8+](https://img.shields.io/badge/python-3.8+-blue.svg)
![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)
![VMware ESXi](https://img.shields.io/badge/VMware-ESXi%207%2F8%2F9-orange.svg)
繁體中文 | English
---
<a name="繁體中文"></a>
繁體中文
📖 背景與用途
隨著 Sectigo 全面推行新一代 R46 (Root CA) 與 R36 (Intermediate CA) 憑證階層，許多相容性憑證鏈（Cross-Signed）仍會夾帶舊版 AAA Certificate Services (SHA-1) 根憑證或交叉簽署中繼憑證。
在新版 VMware ESXi（如 ESXi 8/9）與現代 OpenSSL 安全政策下，殘留的 SHA-1 憑證常導致外部掃描告警（如 Weak Signature Algorithm）或 TLS 驗證異常。本工具專為批次維運設計，能安全、精準地清理 ESXi `/etc/vmware/ssl/rui.crt` 中的 AAA / SHA-1 憑證，完整保留乾淨的 Leaf + R36 (+ R46) 信任鏈。
✨ 核心特性
零外部相依預檢：優先使用本機 `openssl`，若環境未安裝則自動切換為純 Python TLS Fallback 檢測引擎。
分級併發控制：唯讀預檢預設 20 執行緒（50 台主機數秒掃完）；正式修復預設 3 執行緒，避免同時重啟管理服務造成 vCenter 斷連告警風暴。
雙階段與防呆保護：
預設為 `--dry-run` 唯讀預檢，加上 `--apply` 才執行變更。
金絲雀模式 (`--canary`)：優先處理第 1 台並通過外部複驗後，再放行其餘主機。
熔斷機制 (`--max-fail`)：失敗累計達門檻自動中止後續派發。
安全底線：遠端逐張檢驗，若過濾後剩餘憑證 `< 1` 自動中止，絕不誤清葉子憑證。
不影響 VM 運作：自動備份原檔並僅重載 `rhttpproxy`、`hostd`、`vpxa` 管理服務。
完整稽核與續跑：支援 CIDR 網段展開，執行完畢自動產出 CSV 報表與失敗主機續跑清單。
🚀 快速開始
安裝相依套件（僅 `--apply` 正式修復需要；唯讀預檢免安裝）：
```bash
   pip install -r requirements.txt
   ```
準備主機清單（例如 `esxi_hosts.txt`，支援 Hostname、IP 與 CIDR 網段）：
```text
   # Production Cluster
   esxi01.example.com
   192.168.10.21
   10.10.20.0/26
   ```
執行唯讀預檢（安全、不修改任何檔案）：
```bash
   python esxi_clean_sha1_cert.py --hosts-file esxi_hosts.txt
   ```
正式修復（強烈建議搭配 `--canary`）：
```bash
   python esxi_clean_sha1_cert.py --hosts-file esxi_hosts.txt --apply --canary
   ```
失敗主機續跑：
```bash
   python esxi_clean_sha1_cert.py --hosts-file failed_hosts_YYYYMMDD_HHMMSS.txt --apply
   ```
⚙️ 常用參數說明
參數	預設值	說明
`--hosts`	`[]`	直接指定目標主機、IP 或 CIDR（空白分隔）
`--hosts-file`	`""`	指定包含主機清單的文字檔（`#` 為註解）
`--user`	`root`	ESXi SSH 登入帳號
`--ssh-port`	`22`	ESXi SSH 連接埠
`--ssh-key`	`None`	指定 SSH 私鑰路徑（未指定則互動輸入密碼或使用 ssh-agent）
`--tls-port`	`443`	ESXi HTTPS/TLS 檢查連接埠
`--scan-workers`	`20`	唯讀預檢併發數
`--apply-workers`	`3`	正式修復併發數
`--canary`	`False`	啟用金絲雀模式（先修第 1 台驗證通過再繼續）
`--max-fail`	`3`	熔斷門檻（失敗累計達此數量即中止，`0` 為停用）
`--apply`	`False`	正式執行修復（未加此參數皆為唯讀預檢）
⏪ 緊急回滾方式
每次變更前，腳本都會在 ESXi 上建立時間戳記備份（路徑記錄於 CSV 報表的 `backup_file` 欄位）。如需還原，SSH 連入該台 ESXi 執行：
```bash
cp /etc/vmware/ssl/rui.crt.bak.YYYYMMDD_HHMMSS /etc/vmware/ssl/rui.crt
/etc/init.d/rhttpproxy restart
/etc/init.d/hostd restart
```
---
<a name="english"></a>
English
📖 Background
Following Sectigo's migration to the modern R46 (Root CA) and R36 (Intermediate CA) hierarchy, cross-signed certificate chains often still include legacy AAA Certificate Services (SHA-1) certificates for backward compatibility.
Under newer VMware ESXi releases (ESXi 8/9) and strict OpenSSL policies, leftover SHA-1 certificates trigger vulnerability scanners (Weak Signature Algorithm) or TLS verification warnings. This tool safely and accurately strips AAA / SHA-1 certificates from `/etc/vmware/ssl/rui.crt` across batches of ESXi hosts while preserving a clean Leaf + R36 (+ R46) chain.
✨ Key Features
Zero-Dependency Dry-Run: Uses local `openssl` if available, and seamlessly falls back to a pure Python TLS probe if OpenSSL is not installed.
Tiered Concurrency: Fast parallel scanning (`--scan-workers 20`) and rate-limited remediation (`--apply-workers 3`) to prevent vCenter disconnect alert storms.
Enterprise Safety Guards:
Read-only `--dry-run` by default; requires `--apply` for any modification.
Canary Deployment (`--canary`): Patches and verifies the first host before proceeding with the rest.
Circuit Breaker (`--max-fail`): Automatically halts remaining batches if failures reach the threshold.
Leaf Protection: Inspects each certificate via `openssl x509` on ESXi and aborts if `< 1` certificate remains.
Zero VM Downtime: Automatically backs up `rui.crt` and only restarts management daemons (`rhttpproxy`, `hostd`, `vpxa`).
Audit & Retry Ready: Supports CIDR expansion, exports CSV audit reports, and generates `failed_hosts_*.txt` for quick retries.
🚀 Quick Start
Install dependencies (only required for `--apply`; dry-run requires standard library only):
```bash
   pip install -r requirements.txt
   ```
Run a read-only pre-check:
```bash
   python esxi_clean_sha1_cert.py --hosts-file esxi_hosts.txt
   ```
Apply fixes with Canary protection:
```bash
   python esxi_clean_sha1_cert.py --hosts-file esxi_hosts.txt --apply --canary
   ```
⏪ Rollback
Every modified host keeps a timestamped backup logged in the generated CSV report:
```bash
cp /etc/vmware/ssl/rui.crt.bak.YYYYMMDD_HHMMSS /etc/vmware/ssl/rui.crt
/etc/init.d/rhttpproxy restart
/etc/init.d/hostd restart
```
