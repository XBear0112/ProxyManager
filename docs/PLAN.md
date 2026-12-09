---
id: 2026-12-09-per-app-proxy-manager-plan
title: "單軟體分級代理管理器（Per-App Proxy Manager）執行計劃"
source_idea: "../ideas/2026-12-09-per-app-proxy-manager.md"
created: 2026-12-09
updated: 2026-12-09
status: draft # draft | active | paused | completed | dropped
---

# 單軟體分級代理管理器（Per-App Proxy Manager）執行計劃

> 來源靈感：[2026-12-09-per-app-proxy-manager.md](../ideas/2026-12-09-per-app-proxy-manager.md) ｜ 協作與枚舉規範：[WORKFLOW.md](../WORKFLOW.md)

## 1. 目標與成功標準

- **一句話目標**：為 Windows 個人自用打造一款基於 `Go + Wails` 的輕量桌面 GUI 單軟體代理管理器，在不開啟全域 TUN、不干擾其他軟體的前提下，先免權限動態探測目標程式（含子進程）是否繞過代理，再按需施加「L1 環境／參數啟動管理」或「L3 外掛 `ProxiFyre` 單進程 TCP/UDP 轉發」，取代零散手寫腳本。
- **驗收指標**（可量化、可觀測）：
  1. **免權限日常運作**：GUI 啟動、Profile 管理、L1 啟動器與動態繞過探針全程無需管理員權限，冷啟動後單檔／輕量執行且不改寫 Windows 全域系統代理或路由表。
  2. **繞過探針準確度**：Go 移植版探針在離線接縫測試中 100% 通過 `NO_NETWORK` / `PROXIED_ONLY` / `DIRECT_BYPASS`（TCP+UDP）/ `MIXED_BYPASS`（揪出孫進程繞過）與 `LISTEN` 過濾，且 `Job Object` 關閉後零殘留子進程。
  3. **L1 覆蓋開發工具**：支援針對單一軟體自訂上游代理、環境變數（`HTTP_PROXY` / `HTTPS_PROXY` / `ALL_PROXY` / `NO_PROXY`）與啟動參數（如 `--proxy-server`），一鍵啟動生效。
  4. **L3 覆蓋原生軟體與遊戲**：透過 `L3Backend` 介面與 `ProxiFyreAdapter`（JSON 配置 + 獨立外掛調度），單一目標 `.exe` 的 TCP + UDP 流量經指定 SOCKS5 代理出口；非目標程式（瀏覽器、區網、VPN/WSL）完全不受影響；啟動 L3 前自動完成上游 SOCKS5 TCP + UDP Associate 自檢。
  5. **異常安全退場**：關閉管理器或異常終止時，自動還原外掛配置與停止本次拉起的 L3 會話，不遺留孤兒進程或斷網殘留。

## 2. 範圍邊界

- **本期必做（In Scope）**：
  - 目標平台：Windows 11 x64（個人自用）。
  - 桌面 GUI：`Go + Wails`（複用系統 WebView2），含軟體清單、代理節點 Profile、一鍵探測報告頁、L1/L3 策略切換與系統托盤。
  - L1 核心：Windows `Job Object` 啟動包裝器（環境變數 + CLI 參數注入）、免權限本地 HTTP/CONNECT 探針代理、`GetExtendedTcpTable` / `GetExtendedUdpTable` 進程樹繞過檢測。
  - 上游代理自檢：SOCKS5 TCP 握手 + `UDP ASSOCIATE` 可用性檢測。
  - L3 引擎層：定義 `L3Backend` 抽象介面，首版實作 `ProxiFyreAdapter`（偵測本機外掛與 NDISAPI 驅動、生成獨立 JSON 規則檔、支援進程名／目錄白名單、啟停控制與設定備份還原）。
  - 本機資料持久化：JSON 格式儲存軟體 Profile、代理設定與探測歷史紀錄。
- **明確不做（Out of Scope）**：
  - **L2 用戶態 DLL Hook**：因遊戲反作弊封號風險高、殺軟高頻誤報且不支援 UDP，正式排除。
  - **自研 WinDivert 封包轉發協議棧**：v1 不手寫 Raw Packet TCP/UDP NAT 轉發；僅以 `L3Backend` 預留日後擴充 `WinDivertAdapter` 的接缝。
  - **內建代理協議核心**：不取代 Clash / Sing-box / v2rayN，只將流量導向用戶現有的本地 HTTP/SOCKS5 代理埠。
  - **macOS / Linux 實作**：v1 只做 Windows，僅透過 OS Adapter 隔離上層邏輯方便未來擴展。
  - **對外商業分發與代碼簽名**：定位為個人自用工具，不處理 EV 代碼簽名與自動更新伺服器。

## 3. 選定方案與關鍵取捨

- **採用方案**：**`Go + Wails` 輕量桌面中控台 + 雙層策略（L1 免權限環境／參數與動態探針 + L3 `L3Backend` 外掛 `ProxiFyre`）**。
- **放棄其他備選的理由**：
  1. **放棄三層架構中的 L2（DLL Hook）**：開發工具 85–90% 可由 L1 免權限解決，其餘原生直連與所有遊戲皆是 L2 失效或觸發反作弊禁區；砍掉 L2 直接消除最大穩定性與誤報風險。
  2. **v1 放棄自寫 `WinDivert` 轉發器（路線 2）改採外掛 `ProxiFyre`（路線 1）**：Spike 1 查證顯示 Netch `Redirector` 實為 GPL-3.0 的 NDISAPI DLL 而非 WinDivert `.exe`，而 `WinDivert` 僅提供 L3 原始封包 API，自寫穩定 TCP/UDP/DNS 協議棧會佔去 70% 以上開發精力。本專案定位為個人自用，透過 `L3Backend` 鬆耦合調用高頻維護的 `ProxiFyre`（`v2.9.0`，NDISAPI，原生支援 TCP/UDP/IPv6/QUIC/DNS 與 JSON 規則）可最快跑通完整價值，且日後隨時可無痛替換後端。
  3. **放棄 Tauri / C# WPF / Electron**：Go 在本地代理探針併發、Win32 API（`golang.org/x/sys/windows`）與快速測試迭代上綜合最優；WPF 綁死 Windows 不利日後擴平台；Electron 過重且 Python 打包易被 Defender 誤報。

## 4. 分階段里程碑與驗證點

| 階段 | 交付物 | 驗證方式 | 預計投入／時程 |
|---|---|---|---|
| **M0：環境前置與驗證收尾** | 獨立專案倉庫骨架；安裝本機 Go 與 Wails CLI；待手邊有實測目標時補完 Spike 1（L3 實機驅動載入）與 Spike 3（純 Go 雙進程 Watchdog） | `go version`、`wails doctor` 正常通過；`run-spike1-admin.ps1 -DryRun` 驗證本機上游 SOCKS5；Watchdog 強殺主進程後 Helper 3 秒內自動退出 | 0.5–1 小時（主要為工具鏈安裝） |
| **M1：Go 核心引擎（L1 啟動 + 繞過探針 + 上游自檢）** | 將已驗證的 [l1_probe.py](../spikes/2026-12-09-per-app-proxy-manager/spike2-l1-probe/l1_probe.py) 移植為 Go 模組（`probe`、`jobrunner`、`nettable`、`socksprobe`、`profile` 持久化） | `go test ./...` 離線接縫測試全過（覆蓋 `NO_NETWORK` / `PROXIED_ONLY` / `DIRECT_BYPASS` / `MIXED_BYPASS` 孫進程歸因 / `LISTEN` 過濾 / Job 零殘留）＋ `curl.exe` 實機冒煙 | 1–2 次專注開發會話 |
| **M2：Wails 輕量桌面 GUI（v0.1 純 L1 可用版）** | 桌面介面：軟體清單管理、代理 Profile CRUD、一鍵「探測繞過」即時顯示結果與建議層級（L1/L3）、L1 啟動參數編輯與一鍵啟動、系統托盤 | 手動實機測 2–3 個本地開發工具／CLI，確認免權限可完整管理與探測，打包單檔體積與常駐記憶體達標 | 1–2 次專注開發會話 |
| **M3：`L3Backend` 接缝 + `ProxiFyreAdapter`（v1.0 完整版）** | `L3Backend` 介面、外掛存在與驅動檢查、JSON 規則檔生成／備份還原、單軟體 L3 啟停、上游 UDP Associate 強制前置檢查、進程名＋目錄白名單配置 | Mock Adapter 單元測試全過；實機（管理員權限）搭配 1 個原生軟體或遊戲驗證 TCP+UDP 走代理、非目標軟體零影響、退出後配置完整還原 | 1–2 次專注開發會話 |
| **M4：穩定性加固與收尾** | 常用預設範本（Electron / CLI / 遊戲啟動器）、異常崩潰清理流程、使用說明文件、完成雙軸 `code-review` | 強殺主進程測試零殘留；全量 `go test` + 前端建置通過；`code-review` 無未閉環嚴重缺陷 | 1 次收尾會話 |

## 5. 關鍵風險、依賴與緩解措施

| 風險／依賴 | 影響程度 | 緩解或回退方案 |
|---|---|---|
| `ProxiFyre` 依賴 Windows Packet Filter（NDISAPI）驅動，且可能與本機既有 ProxiFyre 設定衝突 | 高 | GUI 內建前置檢查與安裝引導；Adapter 啟動前自動備份原有設定、優先使用隔離配置路徑，關閉或異常退出時自動還原 |
| 遊戲啟動器透過服務或提權拉起本體，導致脫離 L1 `Job Object` 追蹤 | 中 | L3 規則採「進程名 + 目錄路徑白名單」雙匹配，不單純依賴 `Job Object` PID 列表 |
| 上游代理節點未開啟 UDP Relay，導致遊戲走 L3 時無法連線被誤判成工具故障 | 中 | 啟動 L3 前強制執行 SOCKS5 `UDP ASSOCIATE` 自檢，不支援時在 GUI 明確提示「節點不支援 UDP」 |
| 極少數嚴苛內核反作弊（如 Riot Vanguard）可能排斥 NDISAPI 驅動 | 中 | 在 L3 啟用頁明確標註反作弊相容性提醒，提供一鍵停用 L3 恢復原生狀態，不嘗試任何繞過反作弊手段 |
| 免管理員 50ms 輪詢可能漏捕極短命連線（<50ms），且 Windows UDP 表不含遠端 IP | 低 | 探測頁引導用戶在探測視窗內觸發一次實際操作（如刷新／登入），UDP 以「活躍 UDP Socket」作為判定訊號並支援調整輪詢間隔 |
| 未來想脫離外部 `ProxiFyre`、追求純綠色單檔或非 AGPL 對外發布 | 低 | 所有 L3 調用收斂在 `L3Backend` 介面後方；屆時僅需新增 `WinDivertAdapter`（LGPLv3），上層 GUI、Profile 與探針零重寫 |

## 6. 立即行動清單（Next Actions）

- [ ] 確認新專案程式碼存放位置（建議在 `d:\Desktop\WorkSpace\` 下建立獨立專案目錄，例如 `PerAppProxyManager/`，保持本 `Brainstorming` 工作區純粹存放靈感、Spike 與計劃）
- [ ] 安裝本機 Go 工具鏈與 Wails CLI（`winget install GoLang.Go` 後安裝 Wails 並執行 `wails doctor` 驗證）
- [ ] 在新專案初始化 `AGENTS.md`（可複用本工作區的 Project Agent Kit 規範）並啟動 **M1（Go 版 L1 探針＋啟動器＋接縫測試）**
- [ ] 下載並安裝 `ProxiFyre`（v2.9.0+）與 NDISAPI 驅動，搭配 [run-spike1-admin.ps1](../spikes/2026-12-09-per-app-proxy-manager/spike1-windivert/run-spike1-admin.ps1) 完成一次上游 SOCKS5 TCP/UDP 驗證，為 **M3** 鋪路
- [ ] 開始實際寫碼時，確認是否按里程碑逐階段交由 MiniMax 執行並由 Antigravity 獨立審查
