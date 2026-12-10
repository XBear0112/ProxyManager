import "./style.css";
import * as Service from "../wailsjs/go/app/Service";
import { app, probe, profile, socksprobe } from "../wailsjs/go/models";
import { clear, confirmDialog, el, errText, field, fmtTime, input, openModal, select, table, textarea, toast } from "./dom";

type View = "apps" | "proxies" | "probe" | "sessions";

const state = {
  view: "apps" as View,
  info: null as app.AppInfo | null,
  apps: [] as profile.AppProfile[],
  proxies: [] as profile.ProxyProfile[],
  sessions: [] as app.RunningSession[],
  history: [] as profile.ProbeHistoryEntry[],
  historyFilter: "",
  probeRunning: false,
  report: null as probe.Report | null,
  sysProxy: null as probe.SystemProxyStatus | null,
  // The probe form lives in state so re-rendering (view switch, probe start,
  // background poll) never resets what the user already typed.
  probeForm: { appId: "", cmd: "", dur: "3", poll: "50", loopback: false, injectionMode: "env_only", extraArgs: "" },
};

const root = document.getElementById("app") as HTMLElement;
let pollTimer = 0;

const NAV: Array<[View, string]> = [
  ["apps", "軟體清單"],
  ["proxies", "代理節點"],
  ["probe", "繞過探測"],
  ["sessions", "運行會話"],
];

function verdictClass(v: string): string {
  if (v === "PROXIED_ONLY") return "ok";
  if (v === "SYSTEM_PROXY_ONLY") return "sys";
  if (v === "DIRECT_BYPASS") return "bad";
  if (v === "MIXED_BYPASS") return "warn";
  return "muted";
}

function levelTag(level: string): HTMLElement {
  if (level === "SYSTEM_PROXY") return el("span", { class: "tag sys" }, "跟隨系統代理（免改動）");
  const cls = level === "L1" ? "tag l1" : level === "L3" ? "tag l3" : "tag muted";
  return el("span", { class: cls }, level || "UNKNOWN");
}

function mechanismLabel(m: string): string {
  switch (m) {
    case "env":
      return "認環境變數";
    case "arg":
      return "認啟動參數";
    case "env_or_arg":
      return "認環境變數／參數";
    case "system_proxy":
      return "默認走系統代理";
    case "bypass":
      return "硬繞過";
    case "none":
      return "無網路活動";
    default:
      return m || "-";
  }
}

function verdictToastKind(v: string): "ok" | "err" | "info" {
  if (v === "PROXIED_ONLY") return "ok";
  if (v === "SYSTEM_PROXY_ONLY") return "info";
  return "err";
}

function verdictTag(v: string): HTMLElement {
  return el("span", { class: "tag " + verdictClass(v) }, v || "-");
}

async function refreshAll(): Promise<void> {
  const [info, apps, proxies, sessions, sysProxy] = await Promise.all([
    Service.GetAppInfo(),
    Service.ListApps(),
    Service.ListProxies(),
    Service.ListSessions(),
    Service.GetSystemProxy(),
  ]);
  state.info = info;
  state.apps = apps;
  state.proxies = proxies;
  state.sessions = sessions;
  state.sysProxy = sysProxy;
}

// Read-only re-read of the Windows system proxy; never writes the registry.
async function refreshSysProxy(): Promise<void> {
  try {
    state.sysProxy = await Service.GetSystemProxy();
  } catch (e) {
    toast("讀取系統代理失敗：" + errText(e), "err");
  }
}

async function refreshSessions(): Promise<void> {
  try {
    state.sessions = await Service.ListSessions();
    // Only the sessions page shows session rows; other views just need the
    // nav badge refreshed, so never re-render (and reset) the apps page.
    if (state.view === "sessions") render();
    else renderNav();
  } catch (e) {
    toast("讀取會話失敗：" + errText(e), "err");
  }
}

async function refreshHistory(): Promise<void> {
  try {
    state.history = await Service.ListHistory(state.historyFilter);
  } catch (e) {
    toast("讀取歷史失敗：" + errText(e), "err");
  }
}

function schedulePoll(): void {
  window.clearInterval(pollTimer);
  const active = state.sessions.some((s) => s.running);
  const interval = state.view === "sessions" && active ? 2000 : 10000;
  pollTimer = window.setInterval(() => {
    void refreshSessions();
  }, interval);
}

// ------------------------------------------------------------------ 導覽

let navHost: HTMLElement | null = null;

function renderNav(): void {
  if (!navHost) return;
  clear(navHost);
  const active = state.sessions.filter((s) => s.running).length;
  for (const [key, label] of NAV) {
    const btn = el("button", { class: "nav-btn" + (state.view === key ? " active" : "") }, el("span", null, label));
    if (key === "sessions") {
      btn.append(el("span", { class: "badge" + (active ? "" : " zero") }, String(active)));
    }
    btn.addEventListener("click", () => {
      state.view = key;
      void onViewChanged();
    });
    navHost.append(btn);
  }
}

async function onViewChanged(): Promise<void> {
  if (state.view === "probe") await refreshHistory();
  render();
}

// ------------------------------------------------------------------ 共用元件

function pageHead(title: string, desc: string, ...actions: HTMLElement[]): HTMLElement {
  return el(
    "div",
    { class: "page-head" },
    el("div", null, el("h1", null, title), el("p", null, desc)),
    el("div", { class: "inline" }, ...actions),
  );
}

function card(title: string, body: HTMLElement): HTMLElement {
  return el("div", { class: "card" }, el("h2", null, title), body);
}

// ------------------------------------------------------------------ 軟體清單

function parseEnv(text: string): Record<string, string> {
  const out: Record<string, string> = {};
  for (const line of text.split("\n")) {
    const t = line.trim();
    if (!t) continue;
    const i = t.indexOf("=");
    if (i <= 0) continue;
    out[t.slice(0, i).trim()] = t.slice(i + 1);
  }
  return out;
}

function envToText(env?: Record<string, string>): string {
  if (!env) return "";
  return Object.entries(env).map(([k, v]) => k + "=" + v).join("\n");
}

function openAppModal(existing: profile.AppProfile | null): void {
  const isEdit = existing !== null;
  const name = input("text", existing?.name ?? "", "例如：Chrome");
  const exe = input("text", existing?.exe_path ?? "", "C:\\Program Files\\app\\app.exe");
  const browse = el("button", { class: "btn" }, "瀏覽 .exe");
  browse.addEventListener("click", async () => {
    try {
      const picked = await Service.PickExecutable();
      if (picked) exe.value = picked;
    } catch (e) {
      toast("選檔失敗：" + errText(e), "err");
    }
  });
  const args = textarea((existing?.args ?? []).join("\n"), "每行一個參數");
  const workDir = input("text", existing?.work_dir ?? "", "留空則使用預設工作目錄");
  const proxySel = select(
    [["", "（未綁定）"], ...state.proxies.map((p) => [p.id, p.name + " (" + p.protocol + "://" + p.host + ":" + p.port + ")"] as [string, string])],
    existing?.proxy_id ?? "",
  );
  const modeSel = select(
    [
      ["L1", "L1（免管理員，參數＋環境變數）"],
      ["SYSTEM", "原生啟動（跟隨 Windows 系統代理）"],
      ["L3", "L3（將於 M3 啟用）"],
    ],
    existing?.mode ?? "L1",
  );
  const noProxy = input("text", existing?.no_proxy ?? "", "localhost,127.0.0.1");
  const extraEnv = textarea(envToText(existing?.extra_env), "KEY=VALUE，每行一組");

  const body = el(
    "div",
    { class: "modal-body-inner" },
    field("名稱", name),
    field("可執行檔路徑", el("div", { class: "inline" }, exe, browse)),
    field("啟動參數", args, "每行一個參數；支援 {{PROXY_URL}} 佔位符，啟動時會替換成實際代理 URL"),
    field("工作目錄", workDir),
    field(
      "綁定代理節點",
      proxySel,
      "原生啟動無需在 ProxyManager 綁定節點，將直接跟隨 Windows 系統代理（系統代理開啟就走系統代理，關閉就直連）；L1 則強制透過所選代理節點獨立運作。",
    ),
    field(
      "運行模式",
      modeSel,
      "L1 強制透過所選代理節點獨立運作；原生啟動無需在 ProxyManager 綁定節點，將直接跟隨 Windows 系統代理（系統代理開啟就走系統代理，關閉就直連）；L3 將於 M3 啟用。",
    ),
    field("NO_PROXY", noProxy),
    field("額外環境變數", extraEnv, "KEY=VALUE，每行一組"),
  );

  const cancel = el("button", { class: "btn" }, "取消");
  const save = el("button", { class: "btn primary" }, isEdit ? "儲存變更" : "新增");
  const close = openModal(isEdit ? "編輯軟體" : "新增軟體", body, cancel, save);
  cancel.addEventListener("click", close);
  save.addEventListener("click", async () => {
    const argList = args.value.split("\n").map((s) => s.trim()).filter((s) => s.length > 0);
    const payload = new profile.AppProfile({
      id: existing?.id ?? "",
      name: name.value.trim(),
      exe_path: exe.value.trim(),
      args: argList,
      work_dir: workDir.value.trim(),
      proxy_id: proxySel.value,
      mode: modeSel.value,
      no_proxy: noProxy.value.trim(),
      extra_env: parseEnv(extraEnv.value),
      l3_dir_whitelist: existing?.l3_dir_whitelist ?? [],
      last_verdict: existing?.last_verdict ?? "",
    });
    try {
      await Service.SaveApp(payload);
      close();
      toast(isEdit ? "已更新軟體設定" : "已新增軟體", "ok");
      await refreshAll();
      render();
    } catch (e) {
      toast("儲存失敗：" + errText(e), "err");
    }
  });
}

// updateAppInline 從軟體清單就地改寫單一欄位：保留該軟體所有既有欄位，
// 僅套用 patch，成功後重新拉取並重繪，失敗則重繪還原下拉選單原值。
async function updateAppInline(
  a: profile.AppProfile,
  patch: Partial<{ mode: string; proxy_id: string }>,
  okMsg: string,
): Promise<void> {
  const payload = new profile.AppProfile({
    id: a.id,
    name: a.name,
    exe_path: a.exe_path,
    args: a.args ?? [],
    work_dir: a.work_dir ?? "",
    proxy_id: a.proxy_id ?? "",
    mode: a.mode ?? "",
    no_proxy: a.no_proxy ?? "",
    extra_env: a.extra_env ?? {},
    l3_dir_whitelist: a.l3_dir_whitelist ?? [],
    last_verdict: a.last_verdict ?? "",
    ...patch,
  });
  try {
    await Service.SaveApp(payload);
    toast(okMsg, "ok");
    await refreshAll();
    render();
  } catch (e) {
    toast("更新失敗：" + errText(e), "err");
    render();
  }
}

// recommendedMode 把上次繞過探測判決映射成建議啟動模式；無法判斷時回傳 null。
function recommendedMode(verdict: string): { mode: string; label: string } | null {
  if (verdict === "PROXIED_ONLY") return { mode: "L1", label: "建議：L1" };
  if (verdict === "SYSTEM_PROXY_ONLY") return { mode: "SYSTEM", label: "建議：原生" };
  if (verdict === "DIRECT_BYPASS" || verdict === "MIXED_BYPASS") return { mode: "L3", label: "建議：L3" };
  return null;
}

function renderApps(host: HTMLElement): void {
  const add = el("button", { class: "btn primary" }, "＋ 新增軟體");
  add.addEventListener("click", () => openAppModal(null));
  host.append(pageHead("軟體清單", "管理要套用代理的軟體，並一鍵以 L1 免管理員模式啟動。", add));

  const { root: t, body } = table(["軟體", "模式", "代理節點", "上次判決", "操作"], "apps-table");
  if (state.apps.length === 0) {
    body.append(el("tr", null, el("td", { class: "empty", colspan: "5" }, "尚未建立任何軟體，點右上角新增。")));
  }
  for (const a of state.apps) {
    const proxy = state.proxies.find((p) => p.id === a.proxy_id);
    const isSystem = a.mode === "SYSTEM";
    const isL3 = a.mode === "L3";
    const launch = el("button", { class: "btn primary" }, isSystem ? "原生啟動" : isL3 ? "L3（M3）" : "L1 啟動");
    if (isL3) launch.disabled = true;
    const probeBtn = el("button", { class: "btn", title: "探測繞過" }, "探測");
    const edit = el("button", { class: "btn" }, "編輯");
    const del = el("button", { class: "btn danger" }, "刪除");

    launch.addEventListener("click", async () => {
      try {
        const sess = await Service.LaunchApp(a.id);
        toast("已啟動 " + sess.app_name + "（PID " + sess.root_pid + "）", "ok");
        await refreshAll();
        render();
      } catch (e) {
        toast("啟動失敗：" + errText(e), "err");
      }
    });
    probeBtn.addEventListener("click", async () => {
      // One click: prefill a clean probe form for this app and start probing.
      const appHasPlaceholder = (a.args ?? []).some((x) => x.includes("{{PROXY_URL}}"));
      state.probeForm.appId = a.id;
      state.probeForm.extraArgs = "";
      state.probeForm.injectionMode = appHasPlaceholder ? "env_and_arg" : "env_only";
      state.view = "probe";
      await refreshHistory();
      render();
      if (state.probeRunning) {
        toast("已有探測進行中，請等待完成或先取消", "info");
        return;
      }
      toast("開始探測 " + a.name + "…", "info");
      await runProbe();
    });
    edit.addEventListener("click", () => openAppModal(a));
    del.addEventListener("click", () => {
      confirmDialog("確定要刪除「" + a.name + "」嗎？此操作無法復原。", async () => {
        try {
          await Service.DeleteApp(a.id);
          toast("已刪除 " + a.name, "ok");
          await refreshAll();
          render();
        } catch (e) {
          toast("刪除失敗：" + errText(e), "err");
        }
      });
    });

    // 代理節點欄：原生啟動不綁定節點，直接顯示跟隨系統代理的標籤。
    let proxyCell: HTMLElement;
    if (isSystem) {
      proxyCell = el(
        "span",
        { class: "tag sys proxy-pill", title: "系統代理開啟就走系統代理，關閉就直連" },
        "跟隨系統代理",
      );
    } else {
      const proxySel = select(
        [["", "（未綁定）"], ...state.proxies.map((p) => [p.id, p.name] as [string, string])],
        a.proxy_id ?? "",
      );
      proxySel.className = "inline-select";
      proxySel.title = proxy ? proxy.name + " (" + proxy.protocol + "://" + proxy.host + ":" + proxy.port + ")" : "選擇此軟體要綁定的代理節點";
      proxySel.addEventListener("change", () => {
        proxySel.disabled = true;
        void updateAppInline(a, { proxy_id: proxySel.value }, "已更新「" + a.name + "」的代理節點");
      });
      proxyCell = proxySel;
    }

    // 模式欄：行內下拉，選完即時儲存；AUTO 非本階段選項但既有資料不可悄悄遺失。
    const modeOptions: Array<[string, string]> = [
      ["L1", "L1 代理"],
      ["SYSTEM", "原生 · 系統代理"],
      ["L3", "L3（M3）"],
    ];
    if (a.mode === "AUTO") modeOptions.push(["AUTO", "AUTO（舊設定）"]);
    const modeSel = select(modeOptions, a.mode);
    modeSel.className = "inline-select";
    modeSel.title = "切換啟動模式：L1 強制走所選代理節點；原生啟動跟隨 Windows 系統代理；L3 將於 M3 啟用";
    modeSel.addEventListener("change", () => {
      modeSel.disabled = true;
      const next = modeSel.value;
      const msg = next === "SYSTEM" ? "已將「" + a.name + "」設為原生啟動（跟隨 Windows 系統代理）" : "已將「" + a.name + "」設為 " + next;
      void updateAppInline(a, { mode: next }, msg);
    });

    // 上次判決欄：顯示判決，並在與建議模式不一致時提供一鍵套用。
    const verdictCell = el("div", { class: "verdict-cell" }, a.last_verdict ? verdictTag(a.last_verdict) : el("span", { class: "tag muted" }, "未探測"));
    const rec = recommendedMode(a.last_verdict ?? "");
    if (rec !== null && rec.mode !== a.mode) {
      const applyText = rec.mode === "SYSTEM" ? "套用：原生" : rec.mode === "L1" ? "套用：L1" : "設為 L3（M3）";
      const applyBtn = el("button", { class: "btn tiny suggest", title: rec.label }, applyText);
      applyBtn.addEventListener("click", () => {
        applyBtn.disabled = true;
        const msg = rec.mode === "SYSTEM" ? "已依探測建議將「" + a.name + "」設為原生啟動" : "已依探測建議將「" + a.name + "」設為 " + rec.mode;
        void updateAppInline(a, { mode: rec.mode }, msg);
      });
      verdictCell.append(applyBtn);
    }

    // 名稱與完整路徑合併為單一「軟體」欄的垂直兩行；路徑以 title 保留全文供懸停檢視，
    // 讓下拉切換模式／節點時列高與欄寬都不再變動。
    body.append(
      el(
        "tr",
        null,
        el(
          "td",
          null,
          el(
            "div",
            { class: "app-cell" },
            el("div", { class: "app-name", title: a.name }, a.name),
            el("div", { class: "app-path", title: a.exe_path }, a.exe_path),
          ),
        ),
        el("td", null, modeSel),
        el("td", null, proxyCell),
        el("td", null, verdictCell),
        el("td", { class: "actions" }, el("div", { class: "row-actions" }, launch, probeBtn, edit, del)),
      ),
    );
  }
  host.append(card("軟體", t));
}

// ------------------------------------------------------------------ 代理節點

function openProxyModal(existing: profile.ProxyProfile | null): void {
  const isEdit = existing !== null;
  const name = input("text", existing?.name ?? "", "例如：本機 Clash");
  const proto = select(
    [
      ["socks5", "socks5"],
      ["http", "http"],
    ],
    existing?.protocol ?? "socks5",
  );
  const hostIn = input("text", existing?.host ?? "", "127.0.0.1");
  const portIn = input("number", String(existing?.port ?? 1080));
  const user = input("text", existing?.username ?? "", "選填");
  const pass = input("password", existing?.password ?? "", "選填");

  const body = el(
    "div",
    null,
    field("名稱", name),
    field("協定", proto, "僅 socks5 節點支援 UDP Associate 自檢"),
    el(
      "div",
      { class: "row" },
      field("Host", hostIn),
      field("Port", portIn),
    ),
    el(
      "div",
      { class: "row" },
      field("帳號", user),
      field("密碼", pass, "列表永不顯示密碼明文"),
    ),
  );

  const cancel = el("button", { class: "btn" }, "取消");
  const save = el("button", { class: "btn primary" }, isEdit ? "儲存變更" : "新增");
  const close = openModal(isEdit ? "編輯代理節點" : "新增代理節點", body, cancel, save);
  cancel.addEventListener("click", close);
  save.addEventListener("click", async () => {
    // A UDP Associate result only describes the exact endpoint that was
    // tested; changing protocol/host/port invalidates it, so drop the stale
    // flag and let the node read as "not tested" again.
    const nextHost = hostIn.value.trim();
    const nextPort = Number(portIn.value) || 0;
    const endpointChanged =
      existing !== null &&
      (proto.value !== existing.protocol || nextHost !== existing.host || nextPort !== existing.port);
    const payload = new profile.ProxyProfile({
      id: existing?.id ?? "",
      name: name.value.trim(),
      protocol: proto.value,
      host: nextHost,
      port: nextPort,
      username: user.value,
      password: pass.value,
      udp_supported: endpointChanged ? undefined : existing?.udp_supported,
    });
    try {
      await Service.SaveProxy(payload);
      close();
      toast(isEdit ? "已更新代理節點" : "已新增代理節點", "ok");
      await refreshAll();
      render();
    } catch (e) {
      toast("儲存失敗：" + errText(e), "err");
    }
  });
}

function showSocksResult(name: string, res: socksprobe.Result): void {
  const body = el(
    "div",
    { class: "kv" },
    el("div", { class: "k" }, "節點"),
    el("div", { class: "v" }, name),
    el("div", { class: "k" }, "TCP 握手"),
    el("div", { class: "v" }, res.tcp_ok ? "成功" : "失敗"),
    el("div", { class: "k" }, "認證方式"),
    el("div", { class: "v" }, res.auth_method || "-"),
    el("div", { class: "k" }, "UDP Associate"),
    el("div", { class: "v" }, res.udp_associate ? "可用" : "不可用"),
    el("div", { class: "k" }, "Relay 位址"),
    el("div", { class: "v" }, res.relay_addr || "-"),
    el("div", { class: "k" }, "延遲"),
    el("div", { class: "v" }, res.latency_ms + " ms"),
    el("div", { class: "k" }, "回覆碼"),
    el("div", { class: "v" }, String(res.reply_code)),
    el("div", { class: "k" }, "診斷"),
    el("div", { class: "v" }, res.detail || "-"),
  );
  const ok = el("button", { class: "btn primary" }, "關閉");
  const close = openModal("SOCKS5 自檢結果", body, ok);
  ok.addEventListener("click", close);
}

function renderProxies(host: HTMLElement): void {
  const add = el("button", { class: "btn primary" }, "＋ 新增節點");
  add.addEventListener("click", () => openProxyModal(null));
  host.append(pageHead("代理節點", "管理上游代理；SOCKS5 節點可一鍵自檢 TCP 握手與 UDP Associate。", add));

  const { root: t, body } = table(["名稱", "協定", "位址", "帳號", "UDP", "操作"]);
  if (state.proxies.length === 0) {
    body.append(el("tr", null, el("td", { class: "empty", colspan: "6" }, "尚未建立任何代理節點。")));
  }
  for (const p of state.proxies) {
    const test = el("button", { class: "btn" }, "自檢 TCP+UDP");
    if (p.protocol !== "socks5") test.disabled = true;
    const edit = el("button", { class: "btn" }, "編輯");
    const del = el("button", { class: "btn danger" }, "刪除");

    test.addEventListener("click", async () => {
      test.disabled = true;
      try {
        const res = await Service.TestProxySOCKS5(p.id);
        showSocksResult(p.name, res);
        await refreshAll();
        render();
      } catch (e) {
        toast("自檢失敗：" + errText(e), "err");
      } finally {
        test.disabled = false;
      }
    });
    edit.addEventListener("click", () => openProxyModal(p));
    del.addEventListener("click", () => {
      confirmDialog("確定要刪除代理節點「" + p.name + "」嗎？", async () => {
        try {
          await Service.DeleteProxy(p.id);
          toast("已刪除 " + p.name, "ok");
          await refreshAll();
          render();
        } catch (e) {
          toast("刪除失敗：" + errText(e), "err");
        }
      });
    });

    const udpCell =
      p.udp_supported === undefined || p.udp_supported === null
        ? el("span", { class: "tag muted" }, "未知")
        : el("span", { class: "tag " + (p.udp_supported ? "ok" : "bad") }, p.udp_supported ? "支援" : "不支援");

    body.append(
      el(
        "tr",
        null,
        el("td", null, p.name),
        el("td", null, el("span", { class: "tag " + (p.protocol === "socks5" ? "ok" : "muted") }, p.protocol)),
        el("td", { class: "mono" }, p.host + ":" + p.port),
        el("td", null, p.username ? p.username : el("span", { class: "tag muted" }, "無")),
        el("td", null, udpCell),
        el("td", { class: "actions" }, test, edit, del),
      ),
    );
  }
  host.append(card("節點", t));
}

// ------------------------------------------------------------------ 繞過探測

// splitArgs splits a command line on whitespace while honouring single and
// double quotes, so Windows paths containing spaces ("C:\Program Files\a.exe")
// and quoted values (--flag="a b") survive intact.
function splitArgs(raw: string): string[] {
  const out: string[] = [];
  let cur = "";
  let started = false;
  let quote: string | null = null;
  for (const ch of raw) {
    if (quote !== null) {
      if (ch === quote) quote = null;
      else cur += ch;
      continue;
    }
    if (ch === '"' || ch === "'") {
      quote = ch;
      started = true;
      continue;
    }
    if (/\s/.test(ch)) {
      if (started) {
        out.push(cur);
        cur = "";
        started = false;
      }
      continue;
    }
    cur += ch;
    started = true;
  }
  if (started) out.push(cur);
  return out;
}

// runProbe runs one bypass probe from the current form state; it is shared by
// the form's start button and by the one-click "探測繞過" action.
async function runProbe(): Promise<void> {
  if (state.probeRunning) return;
  const pf = state.probeForm;
  const command = pf.cmd.trim() ? splitArgs(pf.cmd) : [];
  const req = new app.ProbeRequest({
    app_id: pf.appId,
    command: command,
    duration_sec: Number(pf.dur) || 0,
    poll_ms: Number(pf.poll) || 0,
    include_loopback_bypass: pf.loopback,
    injection_mode: pf.injectionMode,
    extra_args: splitArgs(pf.extraArgs).filter((s) => s.length > 0),
  });
  state.probeRunning = true;
  render();
  try {
    state.report = await Service.RunBypassProbe(req);
    toast("探測完成：" + state.report.verdict, verdictToastKind(state.report.verdict));
  } catch (e) {
    toast("探測失敗：" + errText(e), "err");
  } finally {
    state.probeRunning = false;
    await refreshAll();
    await refreshHistory();
    render();
  }
}

function renderProbe(host: HTMLElement): void {
  host.append(pageHead("繞過探測", "在隔離的 Job Object 中啟動目標並觀察其網路行為，判斷是否繞過代理。"));

  // Read-only Windows system proxy status bar.
  const sp = state.sysProxy;
  const rescan = el("button", { class: "btn" }, "重新偵測");
  rescan.disabled = state.probeRunning;
  rescan.addEventListener("click", async () => {
    rescan.disabled = true;
    await refreshSysProxy();
    render();
  });
  const endpointText = (sp?.endpoints ?? []).map((e) => e.host + ":" + e.port).join(", ");
  const barText =
    sp === null
      ? "Windows 系統代理：讀取中…"
      : sp.enabled
        ? "Windows 系統代理：已啟用（" + endpointText + "）— 可自動辨識「默認走系統代理」"
        : "Windows 系統代理：未啟用 — 僅吃系統代理的程式在此狀態下會呈現直連（DIRECT_BYPASS）";
  host.append(el("div", { class: "sysbar " + (sp?.enabled ? "on" : "off") }, el("div", { class: "sysbar-text" }, barText), rescan));

  const pf = state.probeForm;
  const appSel = select(
    [["", "（自訂命令）"], ...state.apps.map((a) => [a.id, a.name] as [string, string])],
    pf.appId,
  );
  const cmd = input("text", pf.cmd, "curl.exe -sS https://example.com");
  const dur = input("number", pf.dur);
  const poll = input("number", pf.poll);
  const injectSel = select(
    [
      ["env_only", "僅環境變數（測 HTTP_PROXY / HTTPS_PROXY）"],
      ["arg_only", "僅啟動參數（測 --proxy-server={{PROXY_URL}}）"],
      ["env_and_arg", "環境變數＋啟動參數"],
    ],
    pf.injectionMode,
  );
  const extra = input("text", pf.extraArgs, "--proxy-server={{PROXY_URL}}");
  const loop = el("input", { type: "checkbox" });
  loop.checked = pf.loopback;
  const start = el("button", { class: "btn primary" }, state.probeRunning ? "探測中…" : "開始探測");
  const cancel = el("button", { class: "btn" }, "取消");
  start.disabled = state.probeRunning;
  cancel.disabled = !state.probeRunning;

  const sync = (): void => {
    pf.appId = appSel.value;
    pf.cmd = cmd.value;
    pf.dur = dur.value;
    pf.poll = poll.value;
    pf.loopback = loop.checked;
    pf.injectionMode = injectSel.value;
    pf.extraArgs = extra.value;
  };
  for (const c of [appSel, cmd, dur, poll]) {
    c.addEventListener("input", sync);
    c.addEventListener("change", sync);
    c.disabled = state.probeRunning;
  }
  injectSel.addEventListener("input", sync);
  injectSel.addEventListener("change", sync);
  injectSel.disabled = state.probeRunning;
  extra.addEventListener("input", sync);
  extra.addEventListener("change", sync);
  extra.disabled = state.probeRunning;
  loop.addEventListener("change", sync);
  loop.disabled = state.probeRunning;

  // Convenience: an arg_only probe needs {{PROXY_URL}} somewhere, so prefill it
  // when neither the extra args nor the selected app already carry it.
  injectSel.addEventListener("change", () => {
    sync();
    if (pf.injectionMode !== "arg_only" || pf.extraArgs.trim() !== "") return;
    if (pf.cmd.includes("{{PROXY_URL}}")) return;
    const selected = state.apps.find((a) => a.id === pf.appId);
    const appHasPlaceholder = (selected?.args ?? []).some((a) => a.includes("{{PROXY_URL}}"));
    if (appHasPlaceholder) return;
    pf.extraArgs = "--proxy-server={{PROXY_URL}}";
    render();
  });

  const form = el(
    "div",
    { class: "card-body" },
    el(
      "div",
      { class: "row" },
      field("選擇既有軟體", appSel),
      field("自訂命令", cmd, "以空白分隔；選擇軟體時此欄位會被忽略"),
    ),
    el(
      "div",
      { class: "row" },
      field("探測秒數", dur, "0 = 預設 3 秒，上限 60"),
      field("輪詢間隔 (ms)", poll, "0 = 預設 50ms，範圍 10–1000"),
      field("　", el("label", { class: "check" }, loop, "將非探測的 loopback 連線視為繞過")),
    ),
    el(
      "div",
      { class: "row" },
      field("注入模式", injectSel, "決定探測代理只透過環境變數、只透過啟動參數，或兩者皆提供"),
      field("額外探測參數", extra, "空白分隔，僅本次探測附加，不修改軟體設定"),
    ),
    el("div", { class: "inline" }, start, cancel),
  );

  start.addEventListener("click", () => {
    sync();
    void runProbe();
  });

  cancel.addEventListener("click", async () => {
    try {
      const cancelled = await Service.CancelBypassProbe();
      toast(cancelled ? "已送出取消要求" : "目前沒有進行中的探測", cancelled ? "ok" : "info");
    } catch (e) {
      toast("取消失敗：" + errText(e), "err");
    }
  });

  host.append(card("探測設定", form));

  const r = state.report;
  if (r) {
    const bannerParts: HTMLElement[] = [
      el("div", { class: "v-title" }, r.verdict),
      el("div", { class: "v-sub" }, "建議層級：" + r.recommended_level + "　·　Root PID " + r.root_pid + "　·　探測埠 " + r.probe_port),
      el("div", { class: "inline" }, levelTag(r.recommended_level), el("span", { class: "tag sys" }, mechanismLabel(r.proxy_mechanism))),
    ];
    if (r.verdict === "SYSTEM_PROXY_ONLY") {
      bannerParts.push(
        el(
          "div",
          { class: "v-hint" },
          "目標默認跟隨 Windows 系統代理，且未偵測到直連或 UDP 繞過；若本機維持系統代理開啟，無需修改環境變數或啟動參數（可在軟體清單設為「原生啟動」）。僅在你想關閉系統代理，或為此軟體單獨指定不同代理節點時，才需測試 --proxy-server={{PROXY_URL}} 或升級 L3。",
        ),
      );
    }
    host.append(el("div", { class: "verdict " + verdictClass(r.verdict) }, ...bannerParts));

    // A null array (empty JSON array deserialised as null) must never throw.
    const hitDetails = r.probe_hit_details ?? [];
    const bypassRows = r.bypass_tcp ?? [];
    const udpRows = r.udp_sockets ?? [];

    const hits = table(["方法", "目標", "來源埠"]);
    if (hitDetails.length === 0) {
      hits.body.append(el("tr", null, el("td", { class: "empty", colspan: "3" }, "沒有任何流量經過探測代理。")));
    }
    for (const h of hitDetails) {
      hits.body.append(
        el("tr", null, el("td", { class: "mono" }, h.method), el("td", { class: "mono" }, h.target_host + ":" + h.target_port), el("td", { class: "mono" }, String(h.client_port))),
      );
    }
    host.append(card("Proxy Hits（" + r.probe_hits + "）", hits.root));

    const sysRows = r.system_proxy_tcp ?? [];
    if (sysRows.length > 0) {
      const sys = table(["PID", "程序", "本地", "遠端"]);
      for (const e of sysRows) {
        sys.body.append(
          el(
            "tr",
            null,
            el("td", { class: "mono" }, String(e.pid)),
            el("td", { class: "mono" }, e.image || "-"),
            el("td", { class: "mono" }, e.local_addr + ":" + e.local_port),
            el("td", { class: "mono" }, e.remote_addr + ":" + e.remote_port),
          ),
        );
      }
      host.append(card("System Proxy TCP（" + sysRows.length + "）", sys.root));
    }

    const byp = table(["PID", "程序", "本地", "遠端"]);
    if (bypassRows.length === 0) {
      byp.body.append(el("tr", null, el("td", { class: "empty", colspan: "4" }, "沒有觀察到繞過代理的 TCP 連線。")));
    }
    for (const e of bypassRows) {
      byp.body.append(
        el(
          "tr",
          null,
          el("td", { class: "mono" }, String(e.pid)),
          el("td", { class: "mono" }, e.image || "-"),
          el("td", { class: "mono" }, e.local_addr + ":" + e.local_port),
          el("td", { class: "mono" }, e.remote_addr + ":" + e.remote_port),
        ),
      );
    }
    host.append(card("Bypass TCP Offenders（" + bypassRows.length + "）", byp.root));

    const udp = table(["PID", "程序", "本地"]);
    if (udpRows.length === 0) {
      udp.body.append(el("tr", null, el("td", { class: "empty", colspan: "3" }, "沒有觀察到 UDP 活動。")));
    }
    for (const u of udpRows) {
      udp.body.append(
        el("tr", null, el("td", { class: "mono" }, String(u.pid)), el("td", { class: "mono" }, u.image || "-"), el("td", { class: "mono" }, u.local_addr + ":" + u.local_port)),
      );
    }
    host.append(card("UDP Sockets（" + udpRows.length + "）", udp.root));
  }

  const filterSel = select(
    [["", "全部"], ...state.apps.map((a) => [a.id, a.name] as [string, string])],
    state.historyFilter,
  );
  filterSel.addEventListener("change", async () => {
    state.historyFilter = filterSel.value;
    await refreshHistory();
    render();
  });
  const hist = table(["時間", "軟體", "命令", "判決", "建議", "Hits", "繞過 TCP", "UDP"]);
  if (state.history.length === 0) {
    hist.body.append(el("tr", null, el("td", { class: "empty", colspan: "8" }, "尚無探測歷史。")));
  }
  for (const h of state.history) {
    const appName = state.apps.find((a) => a.id === h.app_id)?.name ?? "（自訂命令）";
    hist.body.append(
      el(
        "tr",
        null,
        el("td", { class: "mono" }, fmtTime(h.timestamp)),
        el("td", null, appName),
        el("td", { class: "mono" }, (h.command ?? []).join(" ")),
        el("td", null, verdictTag(h.verdict)),
        el("td", null, levelTag(h.recommended_level)),
        el("td", { class: "mono" }, String(h.probe_hits)),
        el("td", { class: "mono" }, String(h.bypass_tcp_count)),
        el("td", { class: "mono" }, String(h.udp_socket_count)),
      ),
    );
  }
  host.append(
    card(
      "探測歷史",
      el("div", null, el("div", { class: "card-body" }, field("依軟體過濾", filterSel)), hist.root),
    ),
  );
}

// ------------------------------------------------------------------ 運行會話

function renderSessions(host: HTMLElement): void {
  const clearBtn = el("button", { class: "btn" }, "清除已結束");
  clearBtn.addEventListener("click", async () => {
    try {
      const n = await Service.ClearExitedSessions();
      toast("已清除 " + n + " 筆已結束的會話", "ok");
      await refreshSessions();
      render();
    } catch (e) {
      toast("清除失敗：" + errText(e), "err");
    }
  });
  host.append(pageHead("運行會話", "每 2 秒自動刷新；停止會關閉整個行程樹（Job Object KILL_ON_JOB_CLOSE）。", clearBtn));

  const { root: t, body } = table(["軟體", "代理", "Root PID", "啟動時間", "結束時間", "狀態", "操作"]);
  if (state.sessions.length === 0) {
    body.append(el("tr", null, el("td", { class: "empty", colspan: "7" }, "目前沒有任何會話。")));
  }
  for (const s of state.sessions) {
    const stop = el("button", { class: "btn danger" }, "停止進程樹");
    stop.disabled = !s.running;
    stop.addEventListener("click", async () => {
      try {
        await Service.StopSession(s.id);
        toast("已停止 " + s.app_name, "ok");
        await refreshSessions();
        render();
      } catch (e) {
        toast("停止失敗：" + errText(e), "err");
      }
    });
    body.append(
      el(
        "tr",
        null,
        el("td", null, s.app_name),
        el("td", { class: "mono" }, s.proxy_display),
        el("td", { class: "mono" }, String(s.root_pid)),
        el("td", { class: "mono" }, fmtTime(s.started_at)),
        el("td", { class: "mono" }, s.exited_at ? fmtTime(s.exited_at) : "-"),
        el("td", null, s.running ? el("span", { class: "tag ok" }, "運行中") : el("span", { class: "tag muted" }, "已結束")),
        el("td", { class: "actions" }, stop),
      ),
    );
  }
  host.append(card("會話", t));
}

// ------------------------------------------------------------------ 主框架

function render(): void {
  clear(root);
  const nav = el("div", { class: "nav" });
  navHost = nav;
  const quitBtn = el("button", { class: "btn quit" }, "退出程式");
  quitBtn.addEventListener("click", () => {
    confirmDialog("確定要退出 ProxyManager 嗎？退出會關閉所有由本工具拉起的會話（整個行程樹）。", async () => {
      try {
        await Service.RequestQuit();
      } catch (e) {
        toast("退出失敗：" + errText(e), "err");
      }
    });
  });
  const foot = el(
    "div",
    { class: "sidebar-foot" },
    el("div", { class: "ver" }, "v" + (state.info?.version ?? "0.1.0") + " · 免管理員 L1 · 關閉縮至托盤"),
    el("div", null, state.info?.data_path ?? ""),
    quitBtn,
  );
  const main = el("div", { class: "main" });
  root.append(el("div", { class: "layout" }, el("div", { class: "sidebar" }, el("div", { class: "brand" }, "Proxy", el("span", null, "Manager")), nav, foot), main));
  renderNav();
  if (state.view === "apps") renderApps(main);
  else if (state.view === "proxies") renderProxies(main);
  else if (state.view === "probe") renderProbe(main);
  else renderSessions(main);
  schedulePoll();
}

async function boot(): Promise<void> {
  try {
    await refreshAll();
    await refreshHistory();
  } catch (e) {
    toast("初始化失敗：" + errText(e), "err");
  }
  render();
}

void boot();
