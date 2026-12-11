# GLOSSARY.md — ProxyManager 領域詞彙表

> 本文件**只定義領域術語與概念關係**，不寫實現細節、不做需求規格或臨時草稿。程式命名、介面文案與文件應與本表一致。

## 核心術語

**L1（免權限參數／環境變數代理）**：以啟動參數（如 `--proxy-server={{PROXY_URL}}`）與環境變數（`HTTP_PROXY` / `HTTPS_PROXY` / `ALL_PROXY` / `NO_PROXY`）注入代理設定的運行模式，全程免管理員權限。適用於只讀參數或環境變數的軟體（Electron / Chromium、curl / git / npm）。

**原生啟動（SYSTEM）**：不注入任何代理設定直接啟動目標，讓它原生跟隨 Windows 系統代理——系統代理開啟就走代理、關閉就直連。免管理員權限。

**L3（封包級透明代理）**：以 NDISAPI 驅動級封包轉發同時處理 TCP 與 UDP 的模式，需管理員權限；所有外部實作收斂在 `L3Backend` 介面之後（v1 為 ProxiFyre）。

**僅規則（RuleOnly）**：L3 專屬啟動方式——只套用轉發規則、不由本工具啟動軟體；規則常駐生效直到使用者手動停止。

**繞過探測（Bypass Probe）**：在隔離的 Job Object 中啟動目標並觀察其網路行為，產出 `PROXIED_ONLY` / `SYSTEM_PROXY_ONLY` / `DIRECT_BYPASS` / `MIXED_BYPASS` / `NO_NETWORK` 五種判決的機制。

**智慧逐級（`auto`）**：繞過探測的預設注入模式——第 1 輪先測環境變數／系統代理，必要時自動遞增第 2 輪並加上 `--proxy-server={{PROXY_URL}}`，避免只讀啟動參數的軟體被誤判為直連。

**L3 看門狗（`--l3-watchdog`）**：L3 啟動時額外拉起的獨立行程；主程式被異常強殺時自動還原 `app-config.json` 並移除 `.state.json` / `.bak` 殘留檔。

**孤立備份（Orphan Backup）**：行程樹被中斷或斷電而未能還原的 ProxiFyre 設定備份；下次啟動時會被自動偵測並嘗試還原。

## 概念關係

- 一個**軟體 Profile** 在任一時刻只處於一種運行模式：L1、原生（SYSTEM）或 L3；L3 另可選擇以「僅規則」啟動。
- **繞過探測**的**智慧逐級**結果決定建議模式：`PROXIED_ONLY` → L1、`SYSTEM_PROXY_ONLY` → 原生、`DIRECT_BYPASS` / `MIXED_BYPASS` → L3。
- **L3** 啟動前必須通過上游 SOCKS5 TCP + UDP Associate 自檢，未通過即拒絕啟動。
- **L3 看門狗**負責異常退場清理；仍失敗時留下**孤立備份**，由啟動自動恢復與全域橫幅接手。

## 已消解的歧義

- 「代理模式」曾同時泛指 L1 與 L3；現一律稱**運行模式**，並明確區分 **L1**（參數／環境變數注入）與 **L3**（封包級轉發）。
- 「L2」在一般分級架構中指 DLL Hook；本專案因反作弊封號與殺軟誤報風險**明確排除**，不列為運行模式。
