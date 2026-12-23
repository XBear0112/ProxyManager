# LESSONS.md — 项目教训库

> 由 Agent 维护。每次踩坑都要留下「现象 → 根因 → 修复 → 预防」四要素，让同一个坑不再被踩第二次。

## 检索约定

- 每个新任务**开始前**先检索本文件（按模块名 / 关键字），命中项的「预防」直接进入本次检查清单。
- 「影响范围」字段用于按模块定位，是检索的主要维度。
- 条目只增不删；问题真正解决后将「状态」标为 `已闭环`。
- 同一根因出现**第 2 次**，必须升级为自动化防线（测试 / 断言 / Linter / Hook / 脚本），并在条目中注明自动化防线位置。

## 条目模板

每条独立成节，按下列格式填写：

```markdown
### [YYYY-MM-DD] 简短标题

- **状态**：待闭环 | 已闭环
- **现象**：客观描述观察到的错误、触发方式与影响范围
- **根因**：第一性原理层面的因果链——为什么必然错（不写「忘了」「手滑」）
- **修复**：本次采取的具体动作，标注 `文件:行`
- **预防**：可复用的规则或自动化防线，能被下次直接执行
- **影响范围**：涉及的模块、命令、场景关键字
```

---

<!-- 在此下方按时间顺序追加条目 -->

### [2026-12-09] Go 合并 Windows 大小写不敏感环境变量时的 map 迭代顺序竞争

- **状态**：已闭环
- **现象**：`jobrunner.Start` 将 `ProxyURL` 默认键（`HTTP_PROXY`）与调用方 `cfg.Env`（可能为 `http_proxy`）写入同一个 `map[string]string` 后再交由 `MergeEnv` 迭代；单次 `go test` 偶发通过，但 `go test -count=20 -run TestMergeEnv_EnvBeatsProxyDefaults` 稳定复现约 50% 失败（`HTTP_PROXY` 覆盖了 `http_proxy`）。
- **根因**：Go 每次迭代 `map` 顺序随机化，两个仅大小写不同的键落在同一个 map 内做 `strings.ToUpper` 归一化写入时，后写入者不确定，必然产生随机覆盖。
- **修复**：`internal/jobrunner/env.go:21-49` 将 `MergeEnv` 改为有序多层 `layers ...map[string]string` 且每层先对键排序再写入；`internal/jobrunner/jobrunner_windows.go:167-177` 分两层传入 `proxyDefaults` 与 `cfg.Env`；新增 200 次循环回归测试 `TestMergeEnv_LaterLayerAlwaysWins` 与 `TestMergeEnv_SingleLayerIsDeterministic`（`internal/jobrunner/jobrunner_test.go:49-85`）。
- **预防**：凡在 Go 中对 map 做大小写折叠／归一化合并，一律按层传入并对层内键显式排序；验证涉及 map 合并的测试时追加 `-count=50`。
- **影响范围**：`internal/jobrunner`、Windows 环境变量注入、Go `map` 确定性测试

### [2026-12-09] Win32 `OpenProcess` 缺 `SYNCHRONIZE` 导致进程存活误判 & 非 cmd 下 `%TEMP%` 建置残留

- **状态**：已闭环
- **现象**：(1) 测试中仅以 `PROCESS_QUERY_LIMITED_INFORMATION` 打开进程句柄再调 `WaitForSingleObject`，因缺权限返回 `ERROR_ACCESS_DENIED`，被误判为「Job 关闭后进程仍存活」；(2) 构建命令误用 `-o %TEMP%\l1probe.exe`，在非 `cmd.exe` 环境下未展开变量，于仓库根目录留下字面 `%TEMP%\l1probe.exe` 且被 `.gitignore` 的 `*.exe` 隐藏。
- **根因**：(1) Win32 `WaitForSingleObject` 要求句柄具备 `SYNCHRONIZE`（`0x00100000`）访问权限，且 `KILL_ON_JOB_CLOSE` 终止子进程是异步完成的；(2) PowerShell / bash 均不展开 `%VAR%` 语法，`git status` 又会忽略匹配的 `.gitignore` 产物。
- **修复**：`internal/jobrunner/jobrunner_test.go:110-125` 与 `internal/probe/probe_test.go:210-229` 为 `OpenProcess` 补上 `SYNCHRONIZE` 并使用有界轮询；删除仓库内字面 `%TEMP%` 目录，统一改用 `$env:TEMP`。
- **预防**：Windows 句柄等待一律显式附带 `SYNCHRONIZE`；PowerShell 临时输出路径一律使用 `$env:TEMP`，审查结束时用 `Get-ChildItem -Recurse -File -Filter '*.exe'` 核对无被 `.gitignore` 遮蔽的二进制残留。
- **影响范围**：`internal/jobrunner`、`internal/probe`、`cmd/l1probe`、Windows 进程生命周期测试与构建卫生

### [2026-12-10] L3 狀態發布與設定檔備份還原的競態與清理順序

- **状态**：已闭环
- **现象**：(1) `ProxiFyreAdapter` 背景 watcher 偵測子進程意外退出時，若先將 `running` 置為 `false` 再呼叫 `RestoreBackup`，`go test -count=50 ./internal/l3` 偶發觀測到「已停止但 `app-config.json` 尚未還原」；(2) 熱更新 `Apply` 把「讀取 `a.running`」與 `detach()` 拆成兩次鎖獲取，若 watcher 搶先完成還原並刪除 `.state.json`，`Apply` 仍走熱更新分支會在無備份下覆寫使用者原始設定；(3) `RestoreBackup` 若先刪 `.bak` 再刪 `.state.json`，中途中斷會留下指向缺失 `.bak` 的壞狀態檔。
- **根因**：對外可見的「已停止／設定已還原」狀態不變量與磁碟副作用未原子化——狀態先翻轉再做磁碟還原、Check-Then-Act 橫跨兩次臨界區、以及備份清理順序先刪資料檔再刪狀態指標，必然在併發排程或中斷時暴露髒狀態。
- **修复**：`internal/l3/proxifyre.go:211-228`、`248-262` 新增單一臨界區原子方法 `detachIfRunning()` 合併判斷與 detach；`internal/l3/proxifyre.go:369-391` 在持鎖下先關閉句柄並完成 `RestoreBackup` 後才發布 `a.running = false`；`internal/l3/backup.go:92-106`、`141-146` 修正為設定寫回後先刪 `.state.json` 再刪 `.bak`，並在 `BeginBackup` 失敗時清理孤立 `.bak`。
- **预防**：狀態轉換伴隨檔案還原或外部資源釋放時，一律先完成清理再對外發布「已停止」狀態，條件判斷與切換須在同一臨界區；備份還原嚴格遵守「還原主檔 → 刪狀態標記 → 刪備份檔」順序。自動化防線：`internal/l3/l3_test.go`（`TestUnexpectedExitRestoresBackup`、`TestConcurrentHotUpdateAndCrashKeepsOriginal`、`TestBackupLifecycle`）搭配 `go test -count=50 ./internal/l3`。
- **影响范围**：`internal/l3`、L3 配置備份還原、併發狀態機測試

### [2026-12-11] 併發互斥測試缺同步屏障導致自鎖掛起

- **状态**：已闭环
- **现象**：`TestInstallL3ConcurrentBusyProtection` 在背景 goroutine 啟動阻塞中的 `InstallL3` 後，主測試 goroutine 未等背景 goroutine 進入臨界區就直接迴圈呼叫 `InstallL3`，搶先取得鎖並自我阻塞在 `<-block`，導致 `close(block)` 永不執行、`go test` 掛起到超時。
- **根因**：依賴排程運氣或忙等輪詢代替顯式同步屏障（channel handshake），且在主 goroutine 直接呼叫會阻塞同一 channel 的被測方法，必然在搶先調度下構成自鎖。
- **修复**：`internal/app/service_test.go` 為 `fakeInstaller` 新增 `entered chan struct{}` + `enterOnce sync.Once`，在 `<-block` 之前先 `close(entered)`；`TestInstallL3ConcurrentBusyProtection` 與 `TestGetL3InstallStateForwardsBusy` 一律先 `<-entered` 再斷言 `ErrInstallBusy` 與 `Busy == true`，最後 `close(block)`。
- **预防**：凡測試併發互斥／忙碌保護，假物件必須提供 `entered` channel 同步點（在阻塞點前關閉），主測試先等 `<-entered` 再發起第二個呼叫；所有 `go test` 命令加上有界 `-timeout 30s`（或 `60s`）避免無界掛起。自動化防線：`go test -timeout 30s -count=5 ./internal/app`。
- **影响范围**：`internal/app`、`internal/l3`、Go 併發接縫測試

### [2026-12-11] Windows Driver Store（`pnputil`）驅動卸載盲區、全形冒號位元組切片與輪詢重繪跳頂

- **状态**：已闭环
- **现象**：(1) 實機執行一鍵卸載僅移除了 ProxiFyre 本體，介面仍顯示「NDISAPI 驅動已安裝未運行」；(2) 解析 `pnputil /enum-drivers` 中文輸出時若對 `strings.IndexAny(line, ":：")` 直接做 `line[idx+1:]`，因全形「：」佔 3 位元組而切壞 UTF-8 導致解析不到 `oemXX.inf`；(3) L3 引擎頁面下滑後每 10 秒自動跳回頂部。
- **根因**：(1) `ProxiFyre-*-setup.exe` 將 NDIS LWF 驅動直接裝進 Windows Driver Store（`ndisrd_lwf.inf` → `oemXX.inf`）而非 `HKLM\...\Uninstall` 獨立套件，且 `defaultDriverStatus()` 把無服務註冊的殘留 `ndisrd.sys` 檔案誤判為已安裝；(2) Go `strings.IndexAny` 回傳位元組索引，步進量必須對應命中字元的 UTF-8 寬度而非寫死 `+1`；(3) `refreshSessions()` 在資料未變時無條件呼叫 `render()`，`clear(root)` 重建 `.main` 直接將 `scrollTop` 歸零。
- **修复**：`internal/l3/preflight_windows.go:50-55` 改為僅依 SCM 服務／註冊表鍵判為已安裝、殘留 `ndisrd.sys` 改報未安裝；`internal/l3/installer.go:205-256,661-715` 新增語系無關 `parsePnputilNdisrdDrivers`（依 `len("：")` 正確步進）與單次 UAC `sc.exe stop/delete ndisrd` → `pnputil /delete-driver oemXX.inf /uninstall /force` → 刪除殘留 `ndisrd.sys`；`frontend/src/main.ts:132-150,1611-1647` 加入狀態比對跳過無謂重繪與同分頁 `scrollTop` 保存還原。
- **预防**：Windows 驅動安裝／卸載需同時考量 `Uninstall` 登錄檔、SCM 服務與 `pnputil` Driver Store 三層；對包含非 ASCII 符號呼叫 `strings.IndexAny` 必須用 `utf8.DecodeRuneInString` 或實際 `len(sep)` 切片並以全形字元寫測試；任何定時輪詢重繪須先比對狀態並保留容器捲動位置。自動化防線：`internal/l3/installer_test.go`（`TestParsePnputilNdisrdDrivers`、`TestInspectAndUninstallDriverStoreOnly`、`TestUninstallProxiFyrePlusDriverStoreOrder`）。
- **影响范围**：`internal/l3`、`frontend/src/main.ts`、Windows 驅動卸載、UTF-8 解析、前端捲動體驗

### [2026-12-11] `signal.NotifyContext` 正常退出誤觸發收尾 & `WaitForSingleObject(INFINITE)` 句柄洩漏

- **状态**：已闭环
- **现象**：(1) `main.go` 使用 `signal.NotifyContext` 搭配 `defer stopSignals()` 監聽 `SIGINT`/`SIGTERM`，正常退出 `wails.Run` 時 `stopSignals()` 也會取消 `sigCtx`，喚醒背景 goroutine 誤觸發 `quitFunc` 或併發 `Shutdown`；(2) `l3.RunWatchdog` 在背景 goroutine 呼叫 `WaitForSingleObject(h, INFINITE)`，正常收到 `CANCEL` 早退時該 goroutine 永久阻塞並洩漏 Win32 行程句柄。
- **根因**：(1) Go 標準庫 `signal.NotifyContext` 的 `stop()` 不僅註銷訊號投遞，還會主動取消回傳的 `ctx`，無法區分「收到訊號」與「正常結束」；(2) 無取消事件的無限期 Win32 阻塞等待在呼叫端早退時無法喚醒釋放資源。
- **修复**：`main.go:104-120,220-231,292` 改為 `signal.Notify` + 獨立 `done` channel 的 `startSignalWatcher`，正常結束僅 `signal.Stop` 並關閉 `done` 而不觸發回呼；`internal/l3/watchdog_windows.go:197-237` 改用 `windows.CreateEvent` + `WaitForMultipleObjects([]Handle{procHandle, stopEvt})` 並於 `defer` 喚醒收斂且關閉所有句柄。
- **预防**：凡需區分「OS 訊號觸發」與「主流程正常結束」，一律使用 `signal.Notify` + 獨立 `done` channel 而非 `signal.NotifyContext`；凡於 goroutine 中對 Win32 句柄做長期等待，一律搭配停止事件與 `WaitForMultipleObjects` 並於返回前收斂。自動化防線：`main_test.go`（`TestStartSignalWatcherDoesNotFireOnNormalStop`）與 `internal/l3/watchdog_test.go`（`TestRunWatchdogNormalCancelConvergesWithoutLeak`）。
- **影响范围**：`main.go`、`internal/l3/watchdog_windows.go`、Windows 生命週期與句柄收斂

### [2026-12-11] Win32 `CREATE_NEW_PROCESS_GROUP` 預設禁用 `Ctrl+C` 且缺 `CREATE_NO_WINDOW` 導致背景引擎彈黑框

- **状态**：已闭环
- **现象**：GUI 啟動 L3 時彈出可見的 `ProxiFyre.exe` 黑色主控台視窗（畫面印著「Press Ctrl+C to stop」），但使用者按下 `Ctrl+C` 完全無反應；且目標單體軟體關閉後 L3 會話未隨之結束。
- **根因**：(1) Win32 `CreateProcess` 指定 `CREATE_NEW_PROCESS_GROUP`（`0x00000200`）時，核心會對新進程自動呼叫 `SetConsoleCtrlHandler(NULL, TRUE)` 而**停用 `Ctrl+C`**；GUI 子系統進程又未附帶 `CREATE_NO_WINDOW`（`0x08000000`），導致系統為背景引擎配置了可見卻無法以 `Ctrl+C` 關閉的黑框；(2) `watchL3` 原本在目標退出後僅釋放句柄而未撤銷規則。
- **修复**：`internal/jobrunner/jobrunner_windows.go:73-87` 新增 `LaunchConfig.HideWindow`（啟用 `CREATE_NO_WINDOW`）；`internal/l3/proxifyre.go:346` 啟動 `ProxiFyre.exe` 時指定 `HideWindow: true` 靜默運行；`internal/app/service.go:1017-1075` 改寫 `watchL3` 於目標 Job 行程樹全部清空後自動撤銷 L3 規則（單規則停止並還原設定、多規則熱更新），「僅規則」維持常駐。
- **预防**：凡從 GUI 啟動內部背景 CLI 引擎（如 `ProxiFyre.exe`、`--l3-watchdog`）一律加上 `CREATE_NO_WINDOW` 靜默啟動，避免向使用者暴露 `CREATE_NEW_PROCESS_GROUP` 禁用 `Ctrl+C` 的殘缺主控台。自動化防線：`internal/jobrunner/jobrunner_test.go`（`TestCreationFlags_HideWindowTogglesCreateNoWindow`）、`internal/l3/l3_test.go`（`TestApplyStartsProxiFyreHidden`）、`internal/app/service_test.go`（`TestLaunchAppL3HappyPathAndAutoStopOnExit`、`TestLaunchAppL3WaitsForJobTreeBeforeAutoStop`）。
- **影响范围**：`internal/jobrunner`、`internal/l3`、`internal/app`、Windows `CreateProcess` 視窗與訊號旗標

### [2026-12-23] 啟動器外殼提早退出致 L1 `KILL_ON_JOB_CLOSE` 誤殺子進程，以及冷啟動 3 秒＋僅 IPv4 探測盲區

- **状态**：已闭环
- **现象**：(1) 以 L1 啟動帶啟動器外殼的桌面應用（如 `Gemini.exe` 419 KB `Gemini Launcher` 拉起 `app-1.29.2\Gemini.exe` 後立刻退出）時，程式隨即被自動結束；(2) 對 Gemini 執行 3 秒冷啟動繞過探測顯示 `SYSTEM_PROXY_ONLY`，但實際點擊登入走 OAuth 換 token 時底層原生 `libcurl` 模組直連逾時。
- **根因**：(1) `Service.watch` 僅等待根行程句柄退出（`WaitExit`），根啟動器一結束便呼叫 `markExited` 關閉 Windows Job Object 句柄，觸發 `KILL_ON_JOB_CLOSE` 把同 Job 內仍在運行的真正子進程整棵殺掉（`watchL3` 已透過 `ListPIDs()` 等整棵樹歸零，但 L1 / SYSTEM 的 `watch` 遺漏了同一邏輯）；(2) `nettable_windows.go` 硬編碼僅查 `AF_INET`（IPv4）而漏掉所有 `AF_INET6`（IPv6）TCP/UDP 連線，且 3 秒冷啟動探測未覆蓋需人工點擊的登入／OAuth 互動流量。
- **修复**：`internal/app/service.go:589-595,1004-1067` 抽取共用 `waitForProcessTree` 讓 L1 / SYSTEM / L3 皆等待 Job Object 進程樹歸零才釋放句柄；`internal/nettable/nettable_windows.go:19-218` 與 `internal/nettable/nettable.go:128` 補齊 `AF_INET6` TCP/UDP 讀取與 `::`:0 過濾；`internal/probe/probe.go`、`internal/probe/recommend.go`、`internal/app/types.go`、`frontend/src/main.ts` 新增「互動探測（手動停止）」模式與 `SYSTEM_PROXY_ONLY` 單一事實來源警示。
- **预防**：凡以 `KILL_ON_JOB_CLOSE` Job Object 管理目標應用生命週期，所有監看路徑必須共用 `waitForProcessTree`（等根行程退出且 `ListPIDs()` 歸零）；Windows 連線表監控須同時查詢 `AF_INET` 與 `AF_INET6`；涉及登入／認證等延後觸發網路動作的應用須以互動探測驗證。自動化防線：`internal/app/service_test.go`（`TestLaunchAppL1WaitsForJobTreeBeforeClosing`、`TestLaunchAppSystemWaitsForJobTreeAndStopSessionCloses`、`TestRunBypassProbeForwardsManualStopAndCancelsCleanly`）、`internal/app/service_windows_test.go`（`TestLaunchAppL1RealLauncherStubSurvivesRootExit`）、`internal/nettable/nettable_test.go`（`TestWin32TableReader_RealTables/IPv6`、`TestPollOnce_FiltersUnspecifiedIPv6AndKeepsIPv6Bypass`）、`internal/probe/probe_test.go`（`TestRun_ManualStopWaitsUntilCancelAndReturnsReport`、`TestRun_ManualStopAutoPreservesPlaceholderArgs`、`TestClassify_IPv6DirectBypassAndLoopback`）。
- **影响范围**：`internal/app`、`internal/nettable`、`internal/probe`、`frontend/src/main.ts`、L1 Job 進程樹生命週期、IPv6 繞過探測、互動探測

