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
