# Project Agent Kit — 通用项目级 AI Agent 规范模板套件

本套件用于为任意新项目快速搭建「**薄常驻约束 + 按需渐进披露 + 全局 Skill 协同**」的 Agent 协作环境。

## 分层架构

```text
全局层（~/.gemini/config/skills/ — 所有项目共享，按触发加载）
├── diagnosing-bugs/   硬 Bug 排错闭环（紧反馈回路 -> 最小化 -> 证因 -> 回归锁死）
├── code-review/       双轴独立子 Agent 审查（Standards + Spec 隔离报告）
└── retro/             会话环境复盘（将摩擦分流至自动化检查 / 规范 / 导航指针）

项目层（复制到新项目根目录 — 随仓库版本控制）
├── AGENTS.md            [常驻] 第一性原理底线 + 导航指针 + 环境隐性约定（建议 <= 60 行）
├── LESSONS.md           [按需] 踩坑教训库（同一根因第 2 次必须升级为自动化防线）
├── CODING_STANDARDS.md  [仅审查期] 判断型工程品味标准（不占实现阶段上下文）
└── GLOSSARY.md          [可选/延迟创建] 领域共享词汇表（业务名词变复杂后再启用）
```

## 新项目 3 分钟接入步骤

1. **复制必需文件**：将本目录下的 `AGENTS.md`、`LESSONS.md`、`CODING_STANDARDS.md` 复制到新项目根目录。
2. **填写第 5 节导航**：编辑项目根目录的 `AGENTS.md` 第 5 节，只填：
   - 核心模块/目录入口指针
   - **配置文件里看不出来的隐性环境约束**（如特殊 OS/Shell 限制、服务启停要求、数据保护边界）
   - 不要把 `package.json` / `Makefile` / `pyproject.toml` 里的常规命令整段抄进去，避免日后变成过期缓存。
3. **补充栈相关品味规则（可选）**：在 `CODING_STANDARDS.md` 的「技术栈补充」一节加入该项目特有的判断型规范（机械性规则请直接配进 Linter / Formatter / CI）。
4. **按需启用 `GLOSSARY.md`**：初期项目不必急着填满词汇表；当团队或 Agent 开始对同一业务词产生歧义时，再复制 `GLOSSARY.md` 并于 `AGENTS.md` 第 5 节加一行指针。

## 规则分流决策表（防 `AGENTS.md` 膨胀）

每次发现 Agent 犯错或会话不顺畅时，按此表决定改动落到哪一层：

| 问题类型 | 正确归宿 | 原因 |
| :--- | :--- | :--- |
| 语法、格式、禁用 API、导入边界、缺测试门禁等**机械性错误** | **自动化检查**（Linter / Hook / CI / 脚本） | 确定性工具 100% 拦住，不消耗上下文注意力 |
| 命名清晰度、模块深度、接缝位置、跨文件一致性等**判断型问题** | `CODING_STANDARDS.md` | 仅在审查阶段由低压力子 Agent 读取 |
| 某次具体故障的因果链与预防清单 | `LESSONS.md` | 留痕可检索；同一根因第 2 次强制转自动化防线 |
| Agent 找不到文件、不知道隐藏环境约束 | `AGENTS.md` 第 5 节（加 1 行指针） | 极小成本换取后续每轮精准导航 |
| 跨项目通用的多步 SOP | 全局 Skill（`~/.gemini/config/skills/`） | 渐进披露，一次维护全项目复用 |

## 维护节奏

- **日常**：任务开始前检索 `LESSONS.md`；中大型改完收尾跑 `code-review`；硬 Bug 跑 `diagnosing-bugs`。
- **定期 / 踩大坑后**：运行全局 `retro` Skill，清理 `AGENTS.md` 中的过期缓存与无效果（No-op）条款，保持 `AGENTS.md` 长期在 60 行以内。
