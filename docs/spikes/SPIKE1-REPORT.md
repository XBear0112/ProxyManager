# Spike 1 調研報告：Windows 單進程封包轉發開源元件

- **調研日期**：2026-12-09
- **資料來源**：GitHub REST API（https://api.github.com）與 raw.githubusercontent.com 原始碼讀取
- **查證方式**：以 python（標準庫 urllib）發起真實 HTTP 請求；未使用任何快取或記憶數據
- **本機環境**：Windows 11 Build 26300 x64，非管理員（IS_ADMIN=False）

> **重要更正**：本報告查證過程發現，靈感文檔原本假設「Netch Redirector 是基於 WinDivert 的轉發元件」**與現行原始碼不符**。詳見第 2 節。

---

## 1. basil00/WinDivert

| 項目 | 查證結果 | 依據 |
|---|---|---|
| 倉庫 | https://github.com/basil00/WinDivert | API repos/basil00/WinDivert |
| 是否 Archived | **否**（archived: false） | 同上 |
| 最後推送 | 2026-11-25T03:02:05Z | pushed_at |
| Stars | 3380 | stargazers_count |
| 最新 Release | **v2.2.2**，發佈於 2022-09-21T00:09:43Z | releases?per_page=3 |
| 最新資產 | WinDivert-2.2.2-A.zip | release assets |
| Tags | v2.2.2, v2.2.1, v2.2.0, v2.1.0, v2.0.1-rc | tags |
| License | GitHub 判定為 NOASSERTION（Other）；**原始 LICENSE 檔明確為雙授權**：「WinDivert is dual-licensed under your choice of the GNU Lesser General Public License (LGPL) Version 3 or the GNU General Public License (GPL) Version 2.」 | raw.../basil00/WinDivert/master/LICENSE |

**解讀**：

- 授權上是「使用者可自行選擇 LGPLv3 或 GPLv2」，對閉源主程式而言 **LGPLv3 分支是可行選項**（以動態連結 DLL 的方式使用，不修改 WinDivert 原始碼）。
- 專案**未 archived 且 2026-11 仍有推送**，但**最新正式 Release 停在 2022 年的 v2.2.2**——代表維護以 patch 為主、無新版本號。
- **已驗證**：版本、授權、維護狀態、資產名稱。
- **待用戶提權實測**：WinDivert-2.2.2-A.zip 內的 WinDivert64.sys 是否為官方預簽名（EV/WHQL）驅動，以及在 Windows 11 Build 26300 上能否成功載入與穩定轉發。本報告**未取得**可驗證的官方簽章說明原文（README.md 於 master 分支回傳 HTTP 404），故不對簽章狀態下結論。

---

## 2. netchx/netch 及其 Redirector（**關鍵發現**）

| 項目 | 查證結果 | 依據 |
|---|---|---|
| 倉庫 | https://github.com/netchx/netch | API |
| 預設分支 | **v2** | default_branch |
| 是否 Archived | 否 | archived: false |
| 最後推送 | 2026-12-09T08:02:21Z（**極度活躍**） | pushed_at |
| Stars | 17983 | stargazers_count |
| 最新 Release | **2.1.5**，發佈於 2026-12-08T17:09:01Z | releases |
| Release 資產 | Netch-2.1.5-winui-x64-framework-dependent.7z、-self-contained.7z | assets |
| License | **GPL-3.0**（GNU General Public License v3.0） | license.spdx_id |
| 技術棧 | .NET（Netch.App/、Netch.Core/、Netch.sln、global.json、Directory.Build.props），GUI 為 **WinUI** | contents?ref=v2 |

### 2.1 Redirector 的實際產物形態（**並非 .exe，也不使用 WinDivert**）

Redirector/Redirector.vcxproj 的真實內容：

- ConfigurationType = **DynamicLibrary** → **是 DLL，不是獨立 .exe**
- TargetExt = **.bin**、OutDir = bin\$(Configuration)\ → 產物名為 **Redirector.bin**
- AdditionalDependencies = **nfapi.lib;ws2_32.lib** → **連結的是 nfapi.lib（Windows Packet Filter / NDISAPI），不是 WinDivert**；專案內無任何 WinDivert 依賴項

### 2.2 實際導出函式（取自 Redirector/README.md 原文）

```cpp
__declspec(dllexport) BOOL    __cdecl aio_register(LPWSTR value);
__declspec(dllexport) BOOL    __cdecl aio_unregister(LPWSTR value);
__declspec(dllexport) BOOL    __cdecl aio_dial(int name, LPWSTR value);
__declspec(dllexport) BOOL    __cdecl aio_init();
__declspec(dllexport) void    __cdecl aio_free();
__declspec(dllexport) ULONG64 __cdecl aio_getUP();
__declspec(dllexport) ULONG64 __cdecl aio_getDL();
```

控制代碼枚舉（AIO_TYPE）：AIO_FILTERLOOPBACK、AIO_FILTERINTRANET、AIO_FILTERPARENT、AIO_FILTERICMP、AIO_FILTERTCP、AIO_FILTERUDP、AIO_FILTERDNS、AIO_ICMPING、AIO_DNSONLY、AIO_DNSPROX、AIO_DNSHOST、AIO_DNSPORT、AIO_TGTHOST、AIO_TGTPORT、AIO_TGTUSER、AIO_TGTPASS、AIO_CLRNAME、AIO_ADDNAME、AIO_BYPNAME。

**調用模型**：宿主以 LoadLibrary 載入 Redirector.bin，aio_init() 啟動過濾、aio_dial(AIO_ADDNAME, L"target.exe") 加入目標、aio_dial(AIO_TGTHOST/AIO_TGTPORT, ...) 指定上游 SOCKS5、aio_getUP()/aio_getDL() 取流量統計、aio_free() 收尾。原始 README 亦提供 C# DllImport("Redirector.bin", CallingConvention = Cdecl) 的對應宣告，可直接對照。

**TCP/UDP 支援**：原始碼同時存在 TCPHandler.cpp、UDP 處理邏輯（EventHandler.cpp、ConnectionTracker.cpp、SocksHelper.cpp、DNSHandler.cpp）與 AIO_FILTERTCP / AIO_FILTERUDP / AIO_FILTERDNS 旗標 → **TCP 與 UDP 皆支援，且含 DNS 處理**。

### 2.3 對本專案的影響（**必須回寫靈感文檔**）

1. **靈感文檔「L3 = WinDivert」的預設前提需要修正**：Netch v2 的 Redirector 走的是 **NDISAPI（Windows Packet Filter，nfapi.lib）**，屬於 NDIS 層輕量過濾驅動，與 WinDivert（WFP callout）是**不同的技術路線**。
2. **授權是硬性障礙**：Netch 為 GPL-3.0，Redirector.bin 為同一倉庫產物。若主程式以 LoadLibrary **同進程**載入 Redirector.bin，會構成 GPLv3 的衍生作品連結，閉源主程式**不可行**。可行路徑是**隔離為獨立子進程、以 IPC（Named Pipe）調用**，且該子進程需依 GPLv3 開源。
3. **介面是 DLL 而非 CLI**，代表需要自寫宿主或直接使用 Netch 的 .NET 宿主；Go 需透過 golang.org/x/sys/windows 的 LoadLibrary / NewLazyDLL 呼叫 aio_* 導出。

- **已驗證**：產物形態（.bin DLL）、導出函式清單、依賴（nfapi.lib）、授權（GPL-3.0）、維護活躍度、TCP/UDP 能力。
- **待用戶提權實測**：Redirector.bin 在 Windows 11 Build 26300 上能否載入 NDISAPI 驅動並完成單進程 TCP+UDP 轉發。

---

## 3. wiresock/proxifyre

| 項目 | 查證結果 | 依據 |
|---|---|---|
| 倉庫 | https://github.com/wiresock/proxifyre | API |
| 是否 Archived | 否 | archived: false |
| 最後推送 | 2026-12-09T14:01:09Z（**當日仍有推送**） | pushed_at |
| Stars | 1718 | stargazers_count |
| 最新 Release | **v2.9.0**，發佈於 2026-12-04T15:38:07Z | releases |
| 資產 | ProxiFyre-2.9.0-win-{x86,x64,arm64}-setup.exe、.msi、ProxiFyre-v2.9.0-{x64,ARM64}.zip（皆附 .sha256） | assets |
| License | **AGPL-3.0**（GNU Affero General Public License v3.0） | license.spdx_id |
| 底層驅動 | **NDISAPI / Windows Packet Filter**（README：「It builds on the Windows Packet Filter socksify demo」；倉庫含 ndisapi.lib/、external/、socksify/） | README + contents/ |
| TCP/UDP | **兩者皆支援**，並支援 IPv4 + IPv6、QUIC | README Highlights |
| 設定檔 | app-config.sample.json：proxies[].appNames（如 chrome、firefox）、socks5ProxyEndpoint、socks5Transport（TCP/TLS）、supportedProtocols: ["TCP","UDP"]、supportedAddressFamilies、excludes、bypassLan、dns.mode | raw.../app-config.sample.json |

**優勢**：

- 設定檔即為**現成的 per-app 規則模型**（appNames + excludes + 多組有序 proxy），可直接作為本專案 Profile 資料結構的參考甚至相容格式。
- 支援 **DNS 洩漏防護**（把 port 53 導向指定 proxy）、**LAN bypass**、**SOCKS5-over-TLS**，功能面比 Netch Redirector 更貼近本專案需求。
- 發佈節奏密集（v2.7.0 → v2.8.0 → v2.9.0 皆在 2026-11~12），且提供 x86/x64/arm64 完整矩陣與校驗和。

**限制**：

- **AGPL-3.0 是最強的 copyleft**：任何與其連結或構成衍生作品的程式都必須以 AGPLv3 開源；**僅能以「獨立子進程 + IPC」方式隔離使用**。
- 為 .NET（Directory.Build.props、ProxiFyre.sln 體系）專案，Go 無法直接連結，需以子進程或重新實作。
- 它是**完整的 proxifier 產品**（含 GUI ProxiFyreUI/、Windows Service ProxiFyreService），不是可嵌入的單一元件；複用等於把 L3 整層外包。

- **已驗證**：版本、授權、底層驅動型別、TCP/UDP/IPv6 支援、設定檔結構、維護活躍度。
- **待用戶提權實測**：NDISAPI 驅動於 Build 26300 的載入穩定度，以及與遊戲反作弊的相容性。

---

## 4. L3 候選對比與首選建議

| 維度 | basil00/WinDivert | Netch v2 Redirector | wiresock/proxifyre |
|---|---|---|---|
| 底層技術 | WFP callout 封包轉向（WinDivert64.sys） | **NDISAPI**（nfapi.lib） | **NDISAPI**（Windows Packet Filter） |
| 授權 | **LGPLv3 / GPLv2 雙授權（可選）** | GPL-3.0 | AGPL-3.0 |
| 產物形態 | WinDivert.dll + WinDivert64.sys | **Redirector.bin（DLL）** | 完整 .NET 應用 + Service |
| 對外介面 | C ABI 導出函式 | C ABI aio_* 導出函式 | JSON 設定檔 + CLI/Service |
| TCP | 支援 | 支援 | 支援 |
| UDP | 支援 | 支援 | 支援 |
| DNS 處理 | 需自行實作 | 內建 DNSHandler | 內建（dns.mode） |
| 維護狀態 | 未 archived，2026-11 有推送，但最新 Release 為 2022 v2.2.2 | 極活躍（2026-12-09 推送、2.1.5） | 極活躍（2026-12-09 推送、v2.9.0） |
| 閉源主程式可直接連結 | **可以（選 LGPLv3）** | 不可（同進程即 GPL 衍生） | 不可 |
| Go 整合難度 | 低（C ABI 直接 LoadLibrary） | 中（需 GPL 隔離為子進程 + IPC） | 高（需子進程 + IPC，且是完整產品） |

### 首選建議

**首選：basil00/WinDivert（LGPLv3 分支），由自寫的 Go L3 Helper 以 LoadLibrary 同進程呼叫。**

理由：

1. **授權是唯一能讓閉源／自用 Go 主程式同進程連結的選項**（LGPLv3 + 動態連結 WinDivert.dll、不修改其原始碼）。Netch（GPL-3.0）與 ProxiFyre（AGPL-3.0）都會強制主程式開源，除非付出「獨立子進程 + IPC」的架構成本與額外開源義務。
2. **與靈感文檔的 L3 權限分離架構天然契合**：helper.exe 以管理員權限載入 WinDivert64.sys，主 GUI 永遠普通權限。
3. **Go 整合成本最低**：golang.org/x/sys/windows 直接 LoadLibrary("WinDivert.dll") 呼叫 WinDivertOpen / WinDivertRecv / WinDivertSend / WinDivertShutdown / WinDivertClose，無需跨語言 IPC。

**次選／對照組：wiresock/proxifyre 作為功能標竿（DNS 防漏、LAN bypass、per-app 規則模型），但僅能以獨立子進程 + IPC 隔離使用，且需接受 AGPL-3.0 的開源義務。**

**明確不建議**：把 Netch Redirector.bin 當成 WinDivert 元件使用——它既不是 WinDivert 也不是獨立 .exe，且 GPL-3.0 授權會污染主程式。

### 授權合規提醒

- **WinDivert（LGPLv3 分支）**：主程式需以動態連結方式使用，不得修改 WinDivert 原始碼；分發時須附帶 LGPLv3 授權文本並允許使用者替換 WinDivert.dll。
- **Netch（GPL-3.0）/ ProxiFyre（AGPL-3.0）**：若以子進程 + IPC 隔離，須確保**不共用地址空間、不交換內部資料結構**（僅傳遞命令與狀態），並由法律專業人士確認是否構成衍生作品；保守做法是將該子進程獨立開源。
- **本報告不構成法律意見**；正式分發前建議諮詢授權專業人士。

---

## 5. 已驗證 / 待用戶提權實測 對照

### 已驗證（本報告查證，來源為真實 GitHub API 與原始碼）

- [x] basil00/WinDivert：未 archived、最新 Release v2.2.2（2022-09-21）、雙授權 LGPLv3/GPLv2、資產 WinDivert-2.2.2-A.zip
- [x] netchx/netch：GPL-3.0、預設分支 v2、最新 Release 2.1.5（2026-12-08）
- [x] Redirector 為 DynamicLibrary、產物 Redirector.bin、依賴 nfapi.lib（NDISAPI，非 WinDivert）
- [x] Redirector 導出函式清單 aio_register / aio_unregister / aio_dial / aio_init / aio_free / aio_getUP / aio_getDL
- [x] wiresock/proxifyre：AGPL-3.0、最新 Release v2.9.0（2026-12-04）、底層為 NDISAPI、TCP+UDP+IPv6、app-config.sample.json 設定結構
- [x] 三者的維護活躍度與授權對比結論

### 待用戶提權實測（本機為非管理員會話，無法載入內核驅動）

- [ ] WinDivert64.sys（v2.2.2）是否為官方預簽名驅動、能否在 Windows 11 Build 26300 成功載入
- [ ] 單一目標 .exe 的 TCP 轉發是否穩定
- [ ] 單一目標 .exe 的 UDP 轉發是否穩定
- [ ] 非目標軟體（瀏覽器／內網）是否零影響
- [ ] 強制關閉後網路是否即時恢復、無殘留 Handle／驅動
- [ ] 上游 SOCKS5 代理的 UDP Associate 是否可用
- [ ] 與遊戲內核級反作弊的相容性

### 執行方式

1. 免管理員前置檢查（本機已可執行）：

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\run-spike1-admin.ps1 -DryRun -SocksHost 127.0.0.1 -SocksPort 7897
```

2. 管理員實測：右鍵 PowerShell →「以系統管理員身分執行」，再執行同一腳本並帶入 -RedirectorPath 與 -TargetExe，依腳本輸出的 6 步檢查表逐項確認。

---

## 6. 相關檔案

- 驗證腳本：[run-spike1-admin.ps1](./run-spike1-admin.ps1)
- Spike 2 探針原型：[../spike2-l1-probe/l1_probe.py](../spike2-l1-probe/l1_probe.py)
- Spike 2 測試：[../spike2-l1-probe/test_l1_probe.py](../spike2-l1-probe/test_l1_probe.py)
- 靈感文檔：[../../../ideas/2026-12-09-per-app-proxy-manager.md](../../../ideas/2026-12-09-per-app-proxy-manager.md)
