import "./style.css";
import * as Service from "../wailsjs/go/app/Service";
import { app, l3, probe, profile, socksprobe } from "../wailsjs/go/models";
import { clear, confirmDialog, el, errText, field, fmtTime, input, openModal, select, table, textarea, toast } from "./dom";

type View = "apps" | "proxies" | "l3" | "probe" | "sessions";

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
  l3Settings: null as profile.L3Settings | null,
  l3Preflight: null as l3.PreflightReport | null,
  l3Status: null as l3.Status | null,
  l3Install: null as l3.InstallState | null,
  // 常用預設範本（新增軟體彈窗的一鍵套用來源）與啟動崩潰恢復報告。
  presets: [] as profile.AppPreset[],
  crashRecovery: null as app.CrashRecoveryReport | null,
  crashNoticeDismissed: false,
  // l3OpBusy 是前端操作鎖；實際禁用條件與後端回報的 l3Install.busy 取聯集，避免重複連點。
  l3OpBusy: false,
  // L3 form mirrors l3Settings but is never overwritten while dirty, so a
  // background poll can never clobber unsaved user input.
  l3Form: { path: "", bypassLan: true, logLevel: "Error", dirty: false },
  // The probe form lives in state so re-rendering (view switch, probe start,
  // background poll) never resets what the user already typed.
  probeForm: { appId: "", cmd: "", dur: "3", poll: "50", loopback: false, manualStop: false, injectionMode: "auto", extraArgs: "" },
  // lastProbedAppId 記錄最近一次成功探測所對應的已儲存軟體（自訂命令探測為空字串），
  // 供探測結果頁的「當前設定檢查」與一鍵套用使用。
  lastProbedAppId: "",
};

const root = document.getElementById("app") as HTMLElement;
let pollTimer = 0;
// lastRenderedView 記錄上次整頁渲染的分頁，用來判斷 render() 是否為同分頁重繪。
let lastRenderedView: View | null = null;

const NAV: Array<[View, string]> = [
  ["apps", "軟體清單"],
  ["proxies", "代理節點"],
  ["l3", "L3 引擎"],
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

// syncL3Form copies persisted L3 settings into the editable form, but only
// when the user has no unsaved edits (dirty === false).
function syncL3Form(): void {
  if (state.l3Form.dirty) return;
  const s = state.l3Settings;
  state.l3Form.path = s?.proxifyre_path ?? "";
  state.l3Form.bypassLan = s?.bypass_lan == null ? true : s.bypass_lan;
  state.l3Form.logLevel = s?.log_level ?? "Error";
}

async function refreshAll(): Promise<void> {
  const [info, apps, proxies, sessions, sysProxy, l3Settings, l3Preflight, l3Status, l3Install, presets, crashRecovery] = await Promise.all([
    Service.GetAppInfo(),
    Service.ListApps(),
    Service.ListProxies(),
    Service.ListSessions(),
    Service.GetSystemProxy(),
    Service.GetL3Settings(),
    Service.GetL3Preflight(),
    Service.GetL3Status(),
    Service.GetL3InstallState(),
    Service.ListAppPresets(),
    Service.GetCrashRecovery(),
  ]);
  state.info = info;
  state.presets = presets ?? [];
  state.crashRecovery = crashRecovery ?? null;
  state.apps = apps;
  state.proxies = proxies;
  state.sessions = sessions;
  state.sysProxy = sysProxy;
  state.l3Settings = l3Settings;
  state.l3Preflight = l3Preflight;
  state.l3Status = l3Status;
  state.l3Install = l3Install;
  syncL3Form();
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
    const prevSessions = JSON.stringify(state.sessions);
    const prevStatus = JSON.stringify(state.l3Status);
    const [sessions, l3Status] = await Promise.all([Service.ListSessions(), Service.GetL3Status()]);
    // 背景輪詢在資料毫無變化時直接跳過：整頁重繪會清空 DOM、搶走焦點並把捲動位置帶回頂部。
    if (prevSessions === JSON.stringify(sessions) && prevStatus === JSON.stringify(l3Status)) return;
    state.sessions = sessions;
    state.l3Status = l3Status;
    // Only the sessions page shows session rows; the L3 page may re-render only
    // while its form is pristine. Other views just need the nav badge refreshed,
    // so never re-render (and reset) the apps page.
    if (state.view === "sessions") render();
    else if (state.view === "l3" && !state.l3Form.dirty) render();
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
    if (key === "l3") {
      if (state.l3Status?.running) {
        const n = (state.l3Status.active_rules ?? []).length;
        btn.append(el("span", { class: "badge l3-on" }, n > 0 ? String(n) : "ON"));
      } else if (state.l3Preflight?.has_orphan_backup) {
        btn.append(el("span", { class: "badge warn" }, "!"));
      }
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
  // 切到 L3 頁時即時重讀前置檢查與後端狀態，避免顯示上一輪的過期診斷。
  if (state.view === "l3") {
    try {
      const [preflight, status, installState] = await Promise.all([
        Service.GetL3Preflight(),
        Service.GetL3Status(),
        Service.GetL3InstallState(),
      ]);
      state.l3Preflight = preflight;
      state.l3Status = status;
      state.l3Install = installState;
    } catch (e) {
      toast("讀取 L3 狀態失敗：" + errText(e), "err");
    }
  }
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
      ["L3", "L3（ProxiFyre 封包轉發 TCP+UDP，需管理員與 SOCKS5）"],
    ],
    existing?.mode ?? "L1",
  );
  const noProxy = input("text", existing?.no_proxy ?? "", "localhost,127.0.0.1");
  const extraEnv = textarea(envToText(existing?.extra_env), "KEY=VALUE，每行一組");
  const l3Dirs = textarea((existing?.l3_dir_whitelist ?? []).join("\n"), "例如：C:\\Games\\MyGame（每行一個目錄）");

  // 常用預設範本：僅「新增軟體」顯示；套用時絕不覆寫使用者已輸入的名稱與已挑選的執行檔路徑。
  const presetSection = el("div", { class: "preset-section" });
  if (!isEdit && state.presets.length > 0) {
    const presetDesc = el(
      "div",
      { class: "preset-desc" },
      "點選任一範本即可一鍵帶入運行模式、啟動參數與環境變數；已輸入的軟體名稱與已挑選的可執行檔不會被覆寫。",
    );
    const grid = el("div", { class: "preset-grid" });
    const buttons: Array<[HTMLButtonElement, profile.AppPreset]> = [];
    for (const p of state.presets) {
      const modeCls = p.mode === "L3" ? "l3" : p.mode === "SYSTEM" ? "sys" : "l1";
      const modeLabel = p.mode === "L3" ? "L3" : p.mode === "SYSTEM" ? "原生" : "L1";
      const btn = el(
        "button",
        { class: "preset-btn" },
        el("span", { class: "preset-name" }, p.name),
        el("span", { class: "tag " + modeCls }, modeLabel),
      );
      buttons.push([btn, p]);
      grid.append(btn);
    }
    for (const [btn, p] of buttons) {
      btn.addEventListener("click", () => {
        for (const [other] of buttons) other.classList.remove("active");
        btn.classList.add("active");
        presetDesc.textContent = p.description || "";
        modeSel.value = p.mode;
        args.value = (p.args ?? []).join("\n");
        noProxy.value = p.no_proxy ?? "";
        extraEnv.value = envToText(p.extra_env);
        exe.placeholder = p.exe_placeholder || "C:\\Program Files\\app\\app.exe";
        if (p.l3_dir_hint) l3Dirs.placeholder = "例如：" + p.l3_dir_hint + "（每行一個目錄）";
        // 僅在名稱為空時填入預設名稱，絕不覆寫使用者已輸入的軟體名稱。
        if (name.value.trim() === "") name.value = p.default_name ?? "";
      });
    }
    presetSection.append(el("div", { class: "preset-title" }, "常用預設範本（一鍵套用）"), grid, presetDesc);
  }

  const body = el(
    "div",
    { class: "modal-body-inner" },
    ...(isEdit || state.presets.length === 0 ? [] : [presetSection]),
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
      "L1 強制透過所選代理節點獨立運作；原生啟動無需在 ProxyManager 綁定節點，將直接跟隨 Windows 系統代理（系統代理開啟就走系統代理，關閉就直連）；L3 透過 ProxiFyre 封包轉發 TCP+UDP，需管理員權限與支援 UDP Associate 的 SOCKS5 節點。",
    ),
    field("L3 目錄白名單", l3Dirs, "僅 L3 模式生效；進程名＋目錄白名單雙匹配，可涵蓋遊戲啟動器拉起的同目錄子程式。"),
    field("NO_PROXY", noProxy, "僅 L1 模式生效：設定不經代理、直接連線的位址或網域（逗號分隔，例：localhost,127.0.0.1,::1,.local）；留空則不額外覆寫。L3 模式改由「L3 引擎」頁的 Bypass LAN 控制。"),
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
      l3_dir_whitelist: l3Dirs.value.split("\n").map((s) => s.trim()).filter((s) => s.length > 0),
      last_verdict: existing?.last_verdict ?? "",
      last_mechanism: existing?.last_mechanism ?? "",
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
    last_mechanism: a.last_mechanism ?? "",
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
  host.append(pageHead("軟體清單", "管理要套用代理的軟體，支援 L1 免管理員、原生系統代理與 L3 封包轉發啟動。", add));

  const { root: t, body } = table(["軟體", "模式", "代理節點", "上次判決", "操作"], "apps-table");
  if (state.apps.length === 0) {
    body.append(el("tr", null, el("td", { class: "empty", colspan: "5" }, "尚未建立任何軟體，點右上角新增。")));
  }
  for (const a of state.apps) {
    const proxy = state.proxies.find((p) => p.id === a.proxy_id);
    const isSystem = a.mode === "SYSTEM";
    const isL3 = a.mode === "L3";
    const launch = el(
      "button",
      {
        class: "btn primary",
        title: isL3
          ? "套用 L3 規則並由本工具啟動軟體；目標行程樹全部關閉後會自動停用該 L3 規則並還原設定（ProxiFyre 背景靜默運行，不彈出黑框）"
          : "",
      },
      isSystem ? "原生啟動" : isL3 ? "L3 啟動" : "L1 啟動",
    );
    const ruleBtn = isL3
      ? el("button", { class: "btn", title: "只套用 L3 轉發規則、不由本工具啟動軟體；規則常駐生效直到你手動停止，適合已啟動或由外部啟動器拉起的遊戲／軟體（ProxiFyre 背景靜默運行，不彈出黑框）" }, "僅規則")
      : null;
    const probeBtn = el("button", { class: "btn", title: "探測繞過" }, "探測");
    const edit = el("button", { class: "btn" }, "編輯");
    const del = el("button", { class: "btn danger" }, "刪除");

    launch.addEventListener("click", async () => {
      launch.disabled = true;
      try {
        const sess = await Service.LaunchApp(a.id);
        const l3Note = isL3 && sess.l3_pid ? "，L3 PID " + sess.l3_pid : "";
        toast("已啟動 " + sess.app_name + "（目標 PID " + sess.root_pid + l3Note + "）", "ok");
        await refreshAll();
        render();
      } catch (e) {
        toast("啟動失敗：" + errText(e), "err");
      } finally {
        launch.disabled = false;
      }
    });
    if (ruleBtn) {
      ruleBtn.addEventListener("click", async () => {
        ruleBtn.disabled = true;
        try {
          const sess = await Service.StartL3Rule(a.id);
          toast("已為 " + sess.app_name + " 套用 L3 規則（僅規則，不啟動軟體）", "ok");
          await refreshAll();
          render();
        } catch (e) {
          toast("套用 L3 規則失敗：" + errText(e), "err");
          render();
        }
      });
    }
    probeBtn.addEventListener("click", async () => {
      if (state.probeRunning) {
        state.view = "probe";
        await refreshHistory();
        render();
        toast("已有探測進行中，請等待完成或先停止", "info");
        return;
      }
      // One click: prefill a clean probe form for this app and start probing.
      state.probeForm.appId = a.id;
      state.probeForm.extraArgs = "";
      state.probeForm.manualStop = false;
      // 一鍵探測一律走自動逐級探測：先測環境變數／系統代理，必要時自動遞增 --proxy-server，
      // 避免「只讀啟動參數的軟體」被單輪 env_only 誤判為直連。
      state.probeForm.injectionMode = "auto";
      state.view = "probe";
      await refreshHistory();
      render();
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
      ["L3", "L3 封包代理"],
    ];
    if (a.mode === "AUTO") modeOptions.push(["AUTO", "AUTO（舊設定）"]);
    const modeSel = select(modeOptions, a.mode);
    modeSel.className = "inline-select";
    modeSel.title = "切換啟動模式：L1 強制走所選代理節點；原生啟動跟隨 Windows 系統代理；L3 以 ProxiFyre 封包轉發 TCP+UDP（需管理員）";
    modeSel.addEventListener("change", () => {
      modeSel.disabled = true;
      const next = modeSel.value;
      const msg = next === "SYSTEM" ? "已將「" + a.name + "」設為原生啟動（跟隨 Windows 系統代理）" : "已將「" + a.name + "」設為 " + next;
      void updateAppInline(a, { mode: next }, msg);
    });

    // 上次判決欄：顯示判決，並在與建議模式不一致時提供一鍵套用。
    const verdictCell = el("div", { class: "verdict-cell" }, a.last_verdict ? verdictTag(a.last_verdict) : el("span", { class: "tag muted" }, "未探測"));
    const rec = recommendedMode(a.last_verdict ?? "");
    // 讀啟動參數的軟體（arg / env_or_arg）即使模式已是 L1，仍可能缺少 {{PROXY_URL}} 參數，
    // 這種情況同樣提供一鍵套用，讓軟體清單與探測結果頁的套用行為完全一致。
    const appArgs = a.args ?? [];
    const needsArg =
      rec !== null &&
      rec.mode === "L1" &&
      (a.last_mechanism === "arg" || a.last_mechanism === "env_or_arg") &&
      !appArgs.some((x) => x.includes("{{PROXY_URL}}"));
    if (rec !== null && (rec.mode !== a.mode || needsArg)) {
      const modeDiffers = rec.mode !== a.mode;
      const applyText =
        rec.mode === "SYSTEM"
          ? "套用：原生"
          : rec.mode === "L1"
            ? needsArg
              ? modeDiffers
                ? "套用：L1+參數"
                : "套用：補參數"
              : "套用：L1"
            : "套用：L3";
      const applyBtn = el("button", { class: "btn tiny suggest", title: rec.label }, applyText);
      applyBtn.addEventListener("click", async () => {
        applyBtn.disabled = true;
        try {
          const payload = new probe.Recommendation({
            mode: rec.mode,
            recommended_args: needsArg ? ["--proxy-server={{PROXY_URL}}"] : [],
            suggest_l3_dir_whitelist: rec.mode === "L3",
          });
          await Service.ApplyProbeRecommendation(a.id, payload);
          const msg =
            rec.mode === "SYSTEM"
              ? "已依探測建議將「" + a.name + "」設為原生啟動"
              : needsArg
                ? "已依探測建議將「" + a.name + "」設為 " + rec.mode + " 並補上代理啟動參數"
                : "已依探測建議將「" + a.name + "」設為 " + rec.mode;
          toast(msg, "ok");
          await refreshAll();
          render();
        } catch (e) {
          toast("套用失敗：" + errText(e), "err");
          applyBtn.disabled = false;
          render();
        }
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
        el("td", { class: "actions" }, el("div", { class: "row-actions" }, launch, ruleBtn, probeBtn, edit, del)),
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
    duration_sec: pf.manualStop ? 0 : Number(pf.dur) || 0,
    poll_ms: Number(pf.poll) || 0,
    include_loopback_bypass: pf.loopback,
    manual_stop: pf.manualStop,
    injection_mode: pf.injectionMode,
    extra_args: splitArgs(pf.extraArgs).filter((s) => s.length > 0),
  });
  state.probeRunning = true;
  render();
  try {
    state.report = await Service.RunBypassProbe(req);
    // 只有成功取得報告才記錄對應軟體，失敗時保留上一筆供既有結果頁繼續顯示。
    state.lastProbedAppId = pf.appId;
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

// recModeLabel 把推薦模式代碼轉成人類可讀的結論。
function recModeLabel(mode: string): string {
  switch (mode) {
    case "L1":
      return "L1（免管理員）";
    case "SYSTEM":
      return "原生啟動（SYSTEM，跟隨 Windows 系統代理）";
    case "L3":
      return "L3（ProxiFyre 封包轉發 TCP+UDP，需管理員）";
    default:
      return "暫無法判定";
  }
}

// kvPair 產出一組 .kv 的 k/v 節點（.kv 為扁平兩欄結構，必須成對 append）。
function kvPair(k: string, ...v: Array<HTMLElement | string>): HTMLElement[] {
  return [el("div", { class: "k" }, k), el("div", { class: "v" }, ...v)];
}

function recCheckRow(ok: boolean, text: string): HTMLElement {
  return el("li", { class: "rec-check " + (ok ? "ok" : "warn") }, (ok ? "✔ " : "⚠ ") + text);
}

// renderRecommendationCard 呈現「最佳推薦配置 & 當前設定檢查」；
// 報告沒有 recommendation 時回傳 null，由呼叫端決定是否渲染。
function renderRecommendationCard(r: probe.Report): HTMLElement | null {
  const rec = r.recommendation;
  if (!rec) return null;

  const recMode = rec.mode ?? "";
  const envVars = rec.auto_injected_env ?? [];
  const recArgs = rec.recommended_args ?? [];
  const proto = rec.required_proxy_protocol ?? "";

  const rows: HTMLElement[] = [];
  rows.push(...kvPair("配置結論", rec.summary ?? ""));
  rows.push(...kvPair("推薦模式", recModeLabel(recMode)));
  if (envVars.length > 0) {
    rows.push(
      ...kvPair(
        "環境變數",
        el("span", { class: "tag ok" }, "L1 啟動時自動注入（免手填）"),
        el("span", { class: "mono" }, envVars.join(" / ")),
      ),
    );
  } else {
    rows.push(...kvPair("環境變數", "無需注入環境變數"));
  }
  if (recArgs.length > 0) {
    rows.push(...kvPair("啟動參數", el("span", { class: "mono" }, recArgs.join(" "))));
  } else {
    rows.push(...kvPair("啟動參數", "無需額外代理參數"));
  }
  rows.push(
    ...kvPair(
      "代理節點需求",
      proto === "socks5"
        ? "SOCKS5 節點（須支援 UDP Associate）"
        : proto === "any"
          ? "任意代理節點（HTTP 或 SOCKS5）"
          : "無需綁定節點",
    ),
  );
  if (rec.suggest_l3_dir_whitelist) {
    rows.push(
      ...kvPair("L3 目錄白名單", "建議將程式目錄加入白名單以涵蓋子進程（一鍵套用時若目前為空會自動帶入執行檔目錄）"),
    );
  }

  const body = el("div", { class: "card-body" }, el("div", { class: "kv" }, ...rows));

  const notes = rec.notes ?? [];
  if (notes.length > 0) {
    body.append(el("ul", { class: "rec-notes" }, ...notes.map((n) => el("li", null, n))));
  }

  const probedApp = state.lastProbedAppId ? (state.apps.find((a) => a.id === state.lastProbedAppId) ?? null) : null;
  if (probedApp) {
    const checks: HTMLElement[] = [];
    // recMode 為空（例：NO_NETWORK 暫無法判定）時不建立模式核對列，
    // 否則會出現「建議改為 暫無法判定」這種沒有意義的警告。
    if (recMode !== "") {
      const modeOk = probedApp.mode === recMode;
      checks.push(
        recCheckRow(
          modeOk,
          modeOk
            ? "運行模式已是 " + recModeLabel(recMode)
            : "運行模式目前為 " + (probedApp.mode || "未設定") + "，建議改為 " + recModeLabel(recMode),
        ),
      );
    }

    if (recArgs.some((x) => x.includes("{{PROXY_URL}}"))) {
      const hasArg = (probedApp.args ?? []).some((x) => x.includes("{{PROXY_URL}}"));
      checks.push(
        recCheckRow(
          hasArg,
          hasArg ? "啟動參數已含 {{PROXY_URL}} 佔位符" : "缺少 --proxy-server={{PROXY_URL}}，點下方一鍵套用會自動補上",
        ),
      );
    }

    const bound = state.proxies.find((p) => p.id === probedApp.proxy_id) ?? null;
    if (proto === "any") {
      checks.push(
        recCheckRow(
          bound !== null,
          bound !== null ? "已綁定代理節點：" + bound.name : "尚未綁定代理節點，請編輯軟體或在軟體清單下拉綁定",
        ),
      );
    } else if (proto === "socks5") {
      if (!bound || bound.protocol !== "socks5") {
        checks.push(
          recCheckRow(
            false,
            bound
              ? "已綁定節點「" + bound.name + "」但協定為 " + bound.protocol + "，L3 需要 SOCKS5 節點"
              : "尚未綁定代理節點，L3 需要支援 UDP Associate 的 SOCKS5 節點",
          ),
        );
      } else if (bound.udp_supported === false) {
        checks.push(recCheckRow(false, "此節點上次自檢不支援 UDP Associate"));
      } else {
        checks.push(recCheckRow(true, "已綁定 SOCKS5 節點：" + bound.name));
      }
    }

    if (rec.suggest_l3_dir_whitelist && (probedApp.l3_dir_whitelist ?? []).length === 0) {
      checks.push(recCheckRow(false, "尚未填寫目錄白名單，一鍵套用將自動帶入執行檔目錄"));
    }

    // 無任何可核對項目時（暫無法判定）不渲染檢查標題與清單，避免出現空白區塊；
    // 下方的「編輯此軟體設定」按鈕仍保留，讓使用者可自行調整。
    if (checks.length > 0) {
      body.append(el("div", { class: "rec-checks-title" }, "當前軟體設定檢查：「" + probedApp.name + "」"));
      body.append(el("ul", { class: "rec-checks" }, ...checks));
    }

    const actions = el("div", { class: "rec-actions" });
    if (recMode === "L1" || recMode === "SYSTEM" || recMode === "L3") {
      const applyBtn = el("button", { class: "btn primary" }, "一鍵套用推薦配置到「" + probedApp.name + "」");
      applyBtn.addEventListener("click", async () => {
        applyBtn.disabled = true;
        try {
          const saved = await Service.ApplyProbeRecommendation(probedApp.id, rec);
          await refreshAll();
          const parts: string[] = ["已套用推薦配置到「" + probedApp.name + "」（模式 " + saved.mode + "）"];
          if (recArgs.length > 0 && (saved.args ?? []).some((x) => x.includes("{{PROXY_URL}}"))) {
            parts.push("已補上代理啟動參數");
          }
          if (rec.suggest_l3_dir_whitelist && (saved.l3_dir_whitelist ?? []).length > 0) {
            parts.push("已帶入 L3 目錄白名單");
          }
          const proxy = state.proxies.find((p) => p.id === saved.proxy_id) ?? null;
          const nodeMissing =
            proto === "any" ? proxy === null : proto === "socks5" ? proxy === null || proxy.protocol !== "socks5" : false;
          if (nodeMissing) parts.push("請再綁定合適的代理節點");
          toast(parts.join("，"), "ok");
          render();
        } catch (e) {
          toast("套用推薦配置失敗：" + errText(e), "err");
          applyBtn.disabled = false;
        }
      });
      actions.append(applyBtn);
    }
    const editBtn = el("button", { class: "btn" }, "編輯此軟體設定");
    editBtn.addEventListener("click", () => openAppModal(probedApp));
    actions.append(editBtn);
    body.append(actions);
  }

  return card("最佳推薦配置 & 當前設定檢查", body);
}

// renderStepsCard 呈現逐級探測的每一輪時間線；沒有步驟時回傳 null。
function renderStepsCard(r: probe.Report): HTMLElement | null {
  const steps = r.steps ?? [];
  if (steps.length === 0) return null;
  const st = table(["階段", "模式", "附加參數", "判決", "機制", "Proxy Hits", "系統代理 TCP", "繞過 TCP", "UDP"]);
  for (const s of steps) {
    st.body.append(
      el(
        "tr",
        null,
        el("td", null, s.label || s.stage),
        el("td", { class: "mono" }, s.stage),
        el("td", { class: "mono" }, s.added_arg ? s.added_arg : "—"),
        el("td", null, verdictTag(s.verdict)),
        el("td", null, mechanismLabel(s.proxy_mechanism)),
        el("td", { class: "mono" }, String(s.probe_hits)),
        el("td", { class: "mono" }, String(s.system_proxy_count)),
        el("td", { class: "mono" }, String(s.bypass_tcp_count)),
        el("td", { class: "mono" }, String(s.udp_socket_count)),
      ),
    );
  }
  return card("逐級探測步驟（" + steps.length + " 輪）", st.root);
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
      ["auto", "自動逐級探測（推薦：先測環境變數／系統代理，必要時遞增 --proxy-server）"],
      ["env_only", "僅環境變數（測 HTTP_PROXY / HTTPS_PROXY）"],
      ["arg_only", "僅啟動參數（測 --proxy-server={{PROXY_URL}}）"],
      ["env_and_arg", "環境變數＋啟動參數"],
    ],
    pf.injectionMode,
  );
  const extra = input("text", pf.extraArgs, "--proxy-server={{PROXY_URL}}");
  const loop = el("input", { type: "checkbox" });
  loop.checked = pf.loopback;
  const manualStopCb = el("input", { type: "checkbox" });
  manualStopCb.checked = pf.manualStop;
  const start = el("button", { class: "btn primary" }, state.probeRunning ? (pf.manualStop ? "互動探測中…" : "探測中…") : "開始探測");
  const stopBtn = el(
    "button",
    { class: state.probeRunning && pf.manualStop ? "btn primary" : "btn" },
    state.probeRunning && pf.manualStop ? "停止並產出報告" : "取消",
  );
  start.disabled = state.probeRunning;
  stopBtn.disabled = !state.probeRunning;

  const sync = (): void => {
    pf.appId = appSel.value;
    pf.cmd = cmd.value;
    pf.dur = dur.value;
    pf.poll = poll.value;
    pf.loopback = loop.checked;
    pf.manualStop = manualStopCb.checked;
    pf.injectionMode = injectSel.value;
    pf.extraArgs = extra.value;
    dur.disabled = state.probeRunning || pf.manualStop;
  };
  for (const c of [appSel, cmd, dur, poll]) {
    c.addEventListener("input", sync);
    c.addEventListener("change", sync);
    c.disabled = state.probeRunning;
  }
  dur.disabled = state.probeRunning || pf.manualStop;
  injectSel.addEventListener("input", sync);
  injectSel.addEventListener("change", sync);
  injectSel.disabled = state.probeRunning;
  extra.addEventListener("input", sync);
  extra.addEventListener("change", sync);
  extra.disabled = state.probeRunning;
  loop.addEventListener("change", sync);
  loop.disabled = state.probeRunning;
  manualStopCb.addEventListener("change", sync);
  manualStopCb.disabled = state.probeRunning;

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
      field("探測秒數", dur, "0 = 預設 3 秒，上限 60（勾選互動探測時停用）"),
      field("輪詢間隔 (ms)", poll, "0 = 預設 50ms，範圍 10–1000"),
      field("　", el("label", { class: "check" }, loop, "將非探測的 loopback 連線視為繞過")),
    ),
    el(
      "div",
      { class: "row" },
      field(
        "互動探測",
        el("label", { class: "check" }, manualStopCb, "不限秒數，於目標內完成登入／操作後再點「停止並產出報告」"),
        "互動模式單輪執行（保留既有 {{PROXY_URL}} 參數；無參數時測環境變數與系統代理），並同時監控 IPv4 與 IPv6 繞過",
      ),
    ),
    el(
      "div",
      { class: "row" },
      field("注入模式", injectSel, "決定探測代理只透過環境變數、只透過啟動參數，或兩者皆提供"),
      field("額外探測參數", extra, "空白分隔，僅本次探測附加，不修改軟體設定"),
    ),
    el("div", { class: "inline" }, start, stopBtn),
  );

  start.addEventListener("click", () => {
    sync();
    void runProbe();
  });

  stopBtn.addEventListener("click", async () => {
    try {
      const cancelled = await Service.CancelBypassProbe();
      toast(
        cancelled
          ? pf.manualStop
            ? "已結束互動探測，正在產出報告…"
            : "已送出取消要求"
          : "目前沒有進行中的探測",
        cancelled ? "ok" : "info",
      );
    } catch (e) {
      toast((pf.manualStop ? "停止互動探測失敗：" : "取消失敗：") + errText(e), "err");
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
    host.append(el("div", { class: "verdict " + verdictClass(r.verdict) }, ...bannerParts));

    // 推薦配置卡片與逐級步驟時間線：插在判決橫幅之後、Proxy Hits 之前。
    const recCard = renderRecommendationCard(r);
    if (recCard) host.append(recCard);
    const stepsCard = renderStepsCard(r);
    if (stepsCard) host.append(stepsCard);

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
  // 清空探測歷史：目前看「全部」時提供清空全部；篩選單一軟體時額外提供僅清空該軟體。
  const runClearHistory = async (appId: string): Promise<void> => {
    try {
      const n = await Service.ClearHistory(appId);
      toast("已清空 " + n + " 筆探測歷史", n > 0 ? "ok" : "info");
      await refreshHistory();
      render();
    } catch (e) {
      toast("清空歷史失敗：" + errText(e), "err");
    }
  };
  const clearActions: HTMLElement[] = [];
  if (state.historyFilter === "") {
    const clearAll = el("button", { class: "btn danger" }, "清空全部歷史");
    clearAll.disabled = state.history.length === 0;
    clearAll.addEventListener("click", () => {
      confirmDialog("確定要清空全部探測歷史（共 " + state.history.length + " 筆）嗎？此操作無法復原。", () => {
        void runClearHistory("");
      });
    });
    clearActions.push(clearAll);
  } else {
    const filteredName = state.apps.find((a) => a.id === state.historyFilter)?.name ?? state.historyFilter;
    const clearThis = el("button", { class: "btn danger" }, "清空此軟體歷史");
    clearThis.disabled = state.history.length === 0;
    clearThis.addEventListener("click", () => {
      confirmDialog("確定要清空「" + filteredName + "」的探測歷史（共 " + state.history.length + " 筆）嗎？此操作無法復原。", () => {
        void runClearHistory(state.historyFilter);
      });
    });
    // 其他軟體可能仍有歷史紀錄，因此「清空全部歷史」在此狀態下保持可點擊。
    const clearAll = el("button", { class: "btn danger" }, "清空全部歷史");
    clearAll.addEventListener("click", () => {
      confirmDialog("確定要清空全部探測歷史嗎？此操作無法復原。", () => {
        void runClearHistory("");
      });
    });
    clearActions.push(clearThis, clearAll);
  }

  host.append(
    card(
      "探測歷史",
      el(
        "div",
        null,
        el(
          "div",
          { class: "card-body" },
          el(
            "div",
            { class: "row" },
            field("依軟體過濾", filterSel),
            field("清空歷史", el("div", { class: "inline" }, ...clearActions)),
          ),
        ),
        hist.root,
      ),
    ),
  );
}

// ------------------------------------------------------------------ 運行會話

// confirmStopAllL3 是「一鍵停用 L3」的唯一處理器，renderSessions 與 renderL3 共用，
// 避免兩處 confirmDialog 流程各自漂移。
function confirmStopAllL3(): void {
  confirmDialog("確定要停用所有 L3 引擎並還原為原生狀態嗎？", async () => {
    try {
      const n = await Service.StopAllL3();
      toast("已停用 " + n + " 個 L3 會話並恢復原生狀態", "ok");
      await refreshAll();
      render();
    } catch (e) {
      toast("停用 L3 失敗：" + errText(e), "err");
    }
  });
}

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
  const hasL3 = state.l3Status?.running === true || state.sessions.some((s) => s.running && s.mode === "L3");
  const stopL3 = el("button", { class: "btn danger" }, "一鍵停用 L3");
  stopL3.addEventListener("click", confirmStopAllL3);
  host.append(
    pageHead(
      "運行會話",
      "每 2 秒自動刷新；停止會關閉整個行程樹（Job Object KILL_ON_JOB_CLOSE）。「L3 啟動」會在目標行程樹結束後自動停用該 L3 規則並還原設定；「僅規則」常駐生效直到你手動停止。ProxiFyre 以背景靜默方式運行，不彈出黑框。",
      clearBtn,
      ...(hasL3 ? [stopL3] : []),
    ),
  );

  const { root: t, body } = table(["軟體", "模式", "代理", "PID", "啟動時間", "結束時間", "狀態", "操作"]);
  if (state.sessions.length === 0) {
    body.append(el("tr", null, el("td", { class: "empty", colspan: "8" }, "目前沒有任何會話。")));
  }
  for (const s of state.sessions) {
    const isL3 = s.mode === "L3";
    const stop = el("button", { class: "btn danger" }, isL3 ? "停止 L3" : "停止進程樹");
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
    // 模式欄：L1 / 原生 / L3 色標；L3 僅規則會話再加掛「僅規則」標籤。
    const modeTags: HTMLElement[] = [];
    if (isL3) {
      modeTags.push(el("span", { class: "tag l3" }, "L3"));
      if (s.rule_only) modeTags.push(el("span", { class: "tag muted" }, "僅規則"));
    } else if (s.mode === "SYSTEM") {
      modeTags.push(el("span", { class: "tag sys" }, "原生"));
    } else {
      modeTags.push(el("span", { class: "tag l1" }, "L1"));
    }
    const pidText = isL3
      ? s.rule_only
        ? "L3:" + (s.l3_pid ?? 0)
        : s.root_pid + " (L3:" + (s.l3_pid ?? 0) + ")"
      : String(s.root_pid);
    body.append(
      el(
        "tr",
        null,
        el("td", null, s.app_name),
        el("td", null, el("div", { class: "inline" }, ...modeTags)),
        el("td", { class: "mono" }, s.proxy_display),
        el("td", { class: "mono" }, pidText),
        el("td", { class: "mono" }, fmtTime(s.started_at)),
        el("td", { class: "mono" }, s.exited_at ? fmtTime(s.exited_at) : "-"),
        el("td", null, s.running ? el("span", { class: "tag ok" }, "運行中") : el("span", { class: "tag muted" }, "已結束")),
        el("td", { class: "actions" }, stop),
      ),
    );
  }
  host.append(card("會話", t));
}

// ------------------------------------------------------------------ L3 引擎

// recoverL3BackupButton 是「還原 L3 設定備份」的唯一按鈕處理器：renderL3 的殘留備份提醒條
// 與全域崩潰恢復橫幅共用同一份禁用／toast／refreshAll／render 邏輯，避免兩處各自漂移。
function recoverL3BackupButton(label: string): HTMLButtonElement {
  const btn = el("button", { class: "btn danger" }, label);
  btn.addEventListener("click", async () => {
    btn.disabled = true;
    try {
      await Service.RecoverL3Backup();
      toast("已還原 L3 設定備份", "ok");
      await refreshAll();
      render();
    } catch (e) {
      toast("還原備份失敗：" + errText(e), "err");
      btn.disabled = false;
      render();
    }
  });
  return btn;
}

// ------------------------------------------------------------------ L3 安裝／卸載／提權

// restartAsAdminFlow 是「以管理員身分重啟」的唯一處理器：有運行中會話時先確認，
// 避免使用者不知情下被關掉工作階段。
function restartAsAdminFlow(): void {
  const go = async (): Promise<void> => {
    try {
      await Service.RestartAsAdmin("l3");
      toast("正在以系統管理員身分重啟 ProxyManager…", "info");
    } catch (e) {
      const msg = errText(e);
      // 使用者在 UAC 視窗按「否」時後端回傳含 cancelled 的錯誤，屬正常取消而非失敗。
      if (msg.toLowerCase().includes("cancelled") || msg.includes("取消")) {
        toast("已取消管理員提權重啟", "info");
      } else {
        toast("以管理員身分重啟失敗：" + msg, "err");
      }
    }
  };
  if (state.sessions.some((s) => s.running)) {
    confirmDialog("以系統管理員身分重啟將關閉目前執行中的工作階段，確定要繼續嗎？", () => {
      void go();
    });
    return;
  }
  void go();
}

function openInstallModal(): void {
  const isAdmin = state.l3Preflight?.is_admin === true;

  const sourceSel = select(
    [
      ["github", "線上官方下載（GitHub Releases + 強制 SHA-256 校驗，會一併安裝 NDISAPI 驅動）"],
      ["local", "使用已下載的本地安裝檔（.exe / .msi）"],
    ],
    "github",
  );
  // 代理節點清單只顯示名稱與端點，絕不顯示密碼明文。
  const proxySel = select(
    [
      ["", "（系統直連／環境代理）"],
      ...state.proxies.map((p) => [p.id, p.name + " (" + p.protocol + "://" + p.host + ":" + p.port + ")"] as [string, string]),
    ],
    "",
  );
  const localIn = input("text", "", "例如：C:\\Downloads\\ProxiFyre-Setup.exe");
  const browse = el("button", { class: "btn" }, "瀏覽 .exe / .msi");
  browse.addEventListener("click", async () => {
    try {
      const picked = await Service.PickInstallerFile();
      if (picked) localIn.value = picked;
    } catch (e) {
      toast("選檔失敗：" + errText(e), "err");
    }
  });

  const githubBlock = field(
    "下載使用代理節點",
    proxySel,
    "若無法直連 GitHub 可選擇既有代理節點；清單絕不顯示密碼明文",
  );
  const localBlock = field(
    "本地安裝檔路徑",
    el("div", { class: "inline" }, localIn, browse),
    "支援 .exe 與 .msi 安裝檔；安裝時會以管理員權限啟動安裝程式",
  );
  const syncSource = (): void => {
    const isGithub = sourceSel.value === "github";
    githubBlock.style.display = isGithub ? "" : "none";
    localBlock.style.display = isGithub ? "none" : "";
  };
  sourceSel.addEventListener("change", syncSource);

  const autoElevate = el("input", { type: "checkbox" });
  autoElevate.checked = !isAdmin;
  autoElevate.disabled = isAdmin;
  const elevateBlock = isAdmin
    ? field("安裝後主動提權", el("div", { class: "hint" }, "目前已為系統管理員，安裝完成後無需重啟"))
    : field(
        "安裝後主動提權",
        el("label", { class: "check" }, autoElevate, "安裝完成後自動以系統管理員身分重啟 ProxyManager"),
        "啟用 L3 需要管理員權限；若目前有執行中會話，重啟前將一併關閉",
      );

  const body = el(
    "div",
    { class: "modal-body-inner" },
    field("安裝來源", sourceSel),
    githubBlock,
    localBlock,
    elevateBlock,
  );
  const cancel = el("button", { class: "btn" }, "取消");
  const start = el("button", { class: "btn primary" }, "開始安裝");
  const close = openModal("安裝 L3 引擎（ProxiFyre + NDISAPI 驅動）", body, cancel, start);
  cancel.addEventListener("click", close);
  syncSource();

  start.addEventListener("click", async () => {
    const source = sourceSel.value;
    const localPath = source === "local" ? localIn.value.trim() : "";
    if (source === "local" && localPath === "") {
      toast("請先選擇本地安裝檔（.exe / .msi）", "err");
      return;
    }
    start.disabled = true;
    cancel.disabled = true;
    start.textContent = "下載／安裝中（請留意 UAC 視窗）…";
    state.l3OpBusy = true;
    try {
      const req = new app.L3InstallRequest({
        source,
        local_path: localPath,
        proxy_id: source === "github" ? proxySel.value : "",
        auto_elevate: isAdmin ? false : autoElevate.checked,
      });
      const resp = await Service.InstallL3(req);
      close();
      if (resp.restarting_as_admin === true) {
        toast("L3 引擎安裝完成，正在以系統管理員身分重啟 ProxyManager…", "ok");
      } else if (resp.elevate_error) {
        await refreshAll();
        toast("L3 引擎安裝完成，但自動提權未完成：" + resp.elevate_error, "info");
      } else {
        await refreshAll();
        toast("L3 引擎安裝完成" + (resp.result?.detail ? "（" + resp.result.detail + "）" : ""), "ok");
      }
    } catch (e) {
      // 失敗時解除鎖定，讓使用者修正欄位或取消，不把彈窗鎖死。
      start.disabled = false;
      cancel.disabled = false;
      start.textContent = "開始安裝";
      toast("安裝失敗：" + errText(e), "err");
    } finally {
      state.l3OpBusy = false;
      render();
    }
  });
}

function openUninstallModal(): void {
  const pkg = state.l3Install?.driver_package_present === true;
  const includeDriver = el("input", { type: "checkbox" });
  includeDriver.checked = pkg;
  includeDriver.disabled = !pkg;

  const body = el(
    "div",
    { class: "modal-body-inner" },
    el(
      "div",
      { class: "notice warn" },
      el(
        "div",
        { class: "notice-text" },
        "卸載前將自動停止所有運行中的 L3 會話、還原 app-config.json，並停止背景服務 ProxiFyreService。",
      ),
    ),
    field(
      "一併移除驅動",
      el("label", { class: "check" }, includeDriver, "一併卸載 Windows Packet Filter（ndisrd）驅動"),
      pkg
        ? "若本機另有 WireSock VPN 等共用 NDISAPI 驅動的軟體，可取消勾選以保留驅動"
        : "系統未偵測到 Windows Packet Filter 安裝套件",
    ),
  );
  const cancel = el("button", { class: "btn" }, "取消");
  const confirm = el("button", { class: "btn danger" }, "確認卸載");
  const close = openModal("卸載 L3 引擎", body, cancel, confirm);
  cancel.addEventListener("click", close);

  confirm.addEventListener("click", async () => {
    confirm.disabled = true;
    cancel.disabled = true;
    confirm.textContent = "卸載中（請留意 UAC 視窗）…";
    state.l3OpBusy = true;
    try {
      const res = await Service.UninstallL3(includeDriver.checked);
      close();
      await refreshAll();
      const removed: string[] = [];
      if (res.proxifyre_removed) removed.push("ProxiFyre");
      if (res.driver_removed) removed.push("Windows Packet Filter 驅動");
      const head = removed.length > 0 ? "已卸載 " + removed.join("、") : "卸載完成（未移除任何安裝套件）";
      toast(head + (res.detail ? "：" + res.detail : ""), "ok");
    } catch (e) {
      confirm.disabled = false;
      cancel.disabled = false;
      confirm.textContent = "確認卸載";
      toast("卸載失敗：" + errText(e), "err");
    } finally {
      state.l3OpBusy = false;
      render();
    }
  });
}

function renderL3(host: HTMLElement): void {
  const pf = state.l3Preflight;
  const st = state.l3Status;
  const f = state.l3Form;
  const running = st?.running === true;

  const recheck = el("button", { class: "btn" }, "重新檢查");
  recheck.addEventListener("click", async () => {
    recheck.disabled = true;
    try {
      const [preflight, status, installState] = await Promise.all([
        Service.GetL3Preflight(),
        Service.GetL3Status(),
        Service.GetL3InstallState(),
      ]);
      state.l3Preflight = preflight;
      state.l3Status = status;
      state.l3Install = installState;
      render();
    } catch (e) {
      toast("重新檢查失敗：" + errText(e), "err");
      recheck.disabled = false;
    }
  });
  const killL3 = el("button", { class: "btn danger" }, "一鍵停用 L3 恢復原生狀態");
  killL3.addEventListener("click", confirmStopAllL3);

  // 未提權時才提供「以管理員身分重啟」；已提權時重啟沒有意義，直接隱藏。
  const headActions: HTMLElement[] = [recheck];
  if (!pf?.is_admin) {
    const elevate = el("button", { class: "btn primary" }, "以管理員身分重啟");
    elevate.disabled = state.l3OpBusy || state.l3Install?.busy === true;
    elevate.addEventListener("click", restartAsAdminFlow);
    headActions.push(elevate);
  }
  headActions.push(killL3);

  host.append(
    pageHead(
      "L3 引擎（ProxiFyre）",
      "透過獨立子進程調用外掛（AGPL-3.0 隔離）；啟動前強制執行上游 SOCKS5 TCP + UDP Associate 自檢。",
      ...headActions,
    ),
  );

  // 反作弊相容性提醒：常駐顯示，對應 PLAN.md §5。
  host.append(
    el(
      "div",
      { class: "notice warn" },
      el(
        "div",
        { class: "notice-text" },
        "反作弊相容性提醒：L3 依賴 Windows Packet Filter（NDISAPI / ndisrd）驅動，極少數嚴苛內核反作弊（如 Riot Vanguard）可能排斥此驅動。本工具絕不嘗試繞過反作弊；若遇衝突，可隨時點右上角「一鍵停用 L3 恢復原生狀態」。",
      ),
    ),
  );

  // 去重：若上方全域橫幅已顯示未解決的崩潰恢復提示，這裡不再重複渲染同一條殘留備份提醒。
  const globalCrashUnresolved = state.crashRecovery?.detected === true && state.crashRecovery.resolved !== true;
  if (pf?.has_orphan_backup && !globalCrashUnresolved) {
    const recover = recoverL3BackupButton("一鍵還原備份");
    host.append(
      el(
        "div",
        { class: "notice bad" },
        el(
          "div",
          { class: "notice-text" },
          "偵測到未還原的 ProxiFyre 設定備份（可能為前次異常中斷所致）。啟動 L3 前必須先還原備份，否則會拒絕啟動。",
        ),
        recover,
      ),
    );
  }

  // ---- 卡片 1：前置環境檢查（唯讀診斷）
  const issues = pf?.issues ?? [];
  const preBody = el(
    "div",
    { class: "card-body" },
    el(
      "div",
      { class: "kv" },
      el("div", { class: "k" }, "整體狀態"),
      el("div", { class: "v" }, pf === null ? "讀取中…" : pf.ready ? el("span", { class: "tag ok" }, "就緒") : el("span", { class: "tag bad" }, "未就緒")),
      el("div", { class: "k" }, "管理員權限"),
      el("div", { class: "v" }, pf?.is_admin ? "已提權" : "未提權（L3 啟動需管理員）"),
      el("div", { class: "k" }, "ProxiFyre 執行檔"),
      el("div", { class: "v" }, (pf?.exe_path || "（未設定）") + (pf?.exe_found ? "（存在）" : "（不存在）")),
      el("div", { class: "k" }, "NDISAPI 驅動"),
      el("div", { class: "v" }, (pf?.driver_installed ? "已安裝" : "未安裝") + " · " + (pf?.driver_running ? "運行中" : "未運行") + " · " + (pf?.driver_detail || "-")),
      el("div", { class: "k" }, "背景服務衝突"),
      el("div", { class: "v" }, pf?.service_conflict ? "ProxiFyreService 執行中（衝突）" : "無"),
      el("div", { class: "k" }, "規則檔路徑"),
      el("div", { class: "v" }, pf?.config_path || "-"),
      el("div", { class: "k" }, "備份狀態"),
      el("div", { class: "v" }, pf?.has_orphan_backup ? "有未還原的殘留備份" : "正常"),
    ),
  );
  if (issues.length > 0) {
    preBody.append(el("ul", { class: "issue-list" }, ...issues.map((i) => el("li", null, i))));
  }
  // 未就緒時提供可執行的前置安裝與排障指引（純文字節點，絕不使用 innerHTML）。
  if (!pf?.ready) {
    preBody.append(
      el(
        "div",
        { class: "l3-guide" },
        el("div", { class: "l3-guide-title" }, "前置安裝與排障指引"),
        el(
          "ol",
          { class: "l3-guide-steps" },
          el(
            "li",
            null,
            "安裝 Windows Packet Filter（NDISAPI / ndisrd）驅動，並下載 ProxiFyre v2.9.0 以上版本：https://github.com/wiresock/proxifyre/releases ，完成後於下方「ProxiFyre 外掛設定」指定 ProxiFyre.exe 路徑。",
          ),
          el(
            "li",
            null,
            "若背景服務衝突（ProxiFyreService 執行中），請於系統管理員 PowerShell 執行 Stop-Service ProxiFyreService。",
          ),
          el(
            "li",
            null,
            "啟動 L3 需以「系統管理員身分」執行 ProxyManager；日常 L1 啟動與繞過探測無需管理員權限。",
          ),
          el(
            "li",
            null,
            "亦可直接點上方『一鍵安裝 L3 引擎』與『以管理員身分重啟』完成前置準備。",
          ),
        ),
      ),
    );
  }
  // ---- 卡片 0：一鍵安裝與卸載（置於前置檢查之前，一進頁就看得到入口）
  const inst = state.l3Install;
  const busy = state.l3OpBusy || inst?.busy === true;

  const installBtn = el("button", { class: "btn primary" }, "一鍵安裝 L3 引擎");
  installBtn.disabled = busy;
  installBtn.addEventListener("click", () => openInstallModal());

  const uninstallBtn = el("button", { class: "btn danger" }, "一鍵卸載 L3 引擎");
  const uninstallDisabled = busy || inst?.can_uninstall !== true;
  uninstallBtn.disabled = uninstallDisabled;
  if (uninstallDisabled) {
    uninstallBtn.title =
      "系統已安裝程式清單中未偵測到可卸載的 ProxiFyre 或 Windows Packet Filter 套件（綠色解壓版請手動刪除資料夾）";
  }
  uninstallBtn.addEventListener("click", () => openUninstallModal());

  const installKv = el(
    "div",
    { class: "kv" },
    el("div", { class: "k" }, "ProxiFyre 套件"),
    el(
      "div",
      { class: "v" },
      inst?.proxifyre_installed
        ? "已安裝" + (inst.proxifyre_version ? "（" + inst.proxifyre_version + "）" : "")
        : "未偵測到安裝套件",
    ),
    el("div", { class: "k" }, "Windows Packet Filter（ndisrd）驅動"),
    el(
      "div",
      { class: "v" },
      inst?.driver_package_present
        ? "已安裝" + (inst.driver_version ? "（" + inst.driver_version + "）" : "")
        : inst?.driver_installed
          ? "驅動已註冊（非安裝套件）"
          : "未安裝",
    ),
    el("div", { class: "k" }, "目前權限"),
    el(
      "div",
      { class: "v" },
      pf?.is_admin ? "系統管理員（可直接啟動 L3）" : "標準使用者（安裝完成後將主動提示以管理員重啟）",
    ),
  );

  host.append(
    card(
      "一鍵安裝與卸載（ProxiFyre + NDISAPI 驅動）",
      el("div", { class: "card-body" }, installKv, el("div", { class: "inline install-actions" }, installBtn, uninstallBtn)),
    ),
  );

  host.append(card("前置環境檢查", preBody));

  // ---- 卡片 2：ProxiFyre 外掛設定
  const pathIn = input("text", f.path, "C:\\Program Files\\ProxiFyre\\ProxiFyre.exe");
  const browse = el("button", { class: "btn" }, "瀏覽 .exe");
  pathIn.disabled = running;
  browse.disabled = running;
  const logSel = select(
    [
      ["None", "None"],
      ["Error", "Error"],
      ["Info", "Info"],
      ["Debug", "Debug"],
      ["All", "All"],
    ],
    f.logLevel,
  );
  const lan = el("input", { type: "checkbox" });
  lan.checked = f.bypassLan;
  const markDirty = (): void => {
    f.path = pathIn.value;
    f.logLevel = logSel.value;
    f.bypassLan = lan.checked;
    f.dirty = true;
  };
  pathIn.addEventListener("input", markDirty);
  logSel.addEventListener("change", markDirty);
  lan.addEventListener("change", markDirty);
  browse.addEventListener("click", async () => {
    try {
      const picked = await Service.PickExecutable();
      if (picked) {
        pathIn.value = picked;
        markDirty();
      }
    } catch (e) {
      toast("選檔失敗：" + errText(e), "err");
    }
  });
  const save = el("button", { class: "btn primary" }, "儲存設定");
  save.addEventListener("click", async () => {
    save.disabled = true;
    try {
      const cfg = new profile.L3Settings({
        backend: "proxifyre",
        proxifyre_path: pathIn.value.trim(),
        bypass_lan: lan.checked,
        log_level: logSel.value,
      });
      await Service.SaveL3Settings(cfg);
      f.dirty = false;
      toast("已儲存 L3 設定", "ok");
      await refreshAll();
      render();
    } catch (e) {
      toast("儲存 L3 設定失敗：" + errText(e), "err");
      save.disabled = false;
    }
  });

  host.append(
    card(
      "ProxiFyre 外掛設定",
      el(
        "div",
        { class: "card-body" },
        field(
          "ProxiFyre.exe 路徑",
          el("div", { class: "inline" }, pathIn, browse),
          running ? "L3 運行中不可更改路徑，請先停用 L3" : "留空則依預設搜尋路徑自動尋找 ProxiFyre.exe",
        ),
        field("日誌等級", logSel, "寫入 ProxiFyre 設定檔的日誌等級"),
        field("　", el("label", { class: "check" }, lan, "繞過區域網路（Bypass LAN）"), "建議保持開啟，確保區網、VPN 與 WSL 不受影響"),
        el("div", { class: "inline" }, save),
      ),
    ),
  );

  // ---- 卡片 3：運行狀態與生效規則
  const statusKv = el(
    "div",
    { class: "kv" },
    el("div", { class: "k" }, "後端名稱"),
    el("div", { class: "v" }, st?.backend || pf?.backend || "proxifyre"),
    el("div", { class: "k" }, "運行狀態"),
    el("div", { class: "v" }, running ? "運行中 · PID " + (st?.pid ?? 0) : "未啟動"),
    el("div", { class: "k" }, "設定檔路徑"),
    el("div", { class: "v" }, st?.config_path || pf?.config_path || "-"),
    el("div", { class: "k" }, "備份保護"),
    el("div", { class: "v" }, st?.backup_active ? "已建立備份（停止時自動還原）" : "無"),
    el("div", { class: "k" }, "啟動時間"),
    el("div", { class: "v" }, st?.started_at ? fmtTime(st.started_at) : "-"),
  );
  if (st?.last_error) {
    statusKv.append(el("div", { class: "k" }, "最後錯誤"), el("div", { class: "v err-text" }, st.last_error));
  }
  const rules = table(["軟體", "匹配規則（進程名／目錄白名單）", "上游 SOCKS5"]);
  const list = st?.active_rules ?? [];
  if (list.length === 0) {
    rules.body.append(el("tr", null, el("td", { class: "empty", colspan: "3" }, "目前沒有生效中的 L3 規則。")));
  }
  for (const r of list) {
    rules.body.append(
      el(
        "tr",
        null,
        el("td", null, r.app_name),
        el("td", { class: "mono" }, (r.app_names ?? []).join("、") || "-"),
        el("td", { class: "mono" }, r.proxy_display || "-"),
      ),
    );
  }
  host.append(card("運行狀態與生效規則", el("div", null, el("div", { class: "card-body" }, statusKv), rules.root)));
}

// ------------------------------------------------------------------ 主框架

// renderCrashBanner 在所有分頁頂部渲染全域啟動崩潰恢復橫幅：
// 未解決異常（resolved !== true）為不可誤關的紅色橫幅，直到還原成功自動消退；
// 啟動時已自動還原（auto_recovered === true）則為可關閉的綠色通知；
// 使用者事後手動還原成功（resolved 但非 auto_recovered）時橫幅直接不渲染，避免顯示錯誤的綠色通知。
function renderCrashBanner(host: HTMLElement): void {
  const cr = state.crashRecovery;
  if (cr?.detected !== true) return;

  if (cr.resolved !== true) {
    const texts: HTMLElement[] = [
      el("div", { class: "notice-title" }, "偵測到前次異常中斷遺留的 L3 設定備份，尚未還原"),
      el("div", null, cr.detail || "啟動時自動還原未成功，請手動還原備份後再使用 L3。"),
    ];
    if (cr.error) texts.push(el("div", { class: "err-text" }, "錯誤原因：" + cr.error));
    if (cr.config_path) texts.push(el("div", { class: "mono" }, "設定路徑：" + cr.config_path));

    const actions: HTMLElement[] = [];
    if (cr.needs_admin && state.l3Preflight?.is_admin !== true) {
      const elevate = el("button", { class: "btn primary" }, "以管理員身分重啟");
      elevate.addEventListener("click", restartAsAdminFlow);
      actions.push(elevate, recoverL3BackupButton("重試還原"));
    } else if (cr.service_conflict) {
      if (state.view !== "l3") {
        const go = el("button", { class: "btn" }, "前往 L3 引擎");
        go.addEventListener("click", () => {
          state.view = "l3";
          void onViewChanged();
        });
        actions.push(go);
      }
      actions.push(recoverL3BackupButton("重試還原"));
    } else {
      actions.push(recoverL3BackupButton("一鍵還原備份"));
    }
    host.append(el("div", { class: "notice bad" }, el("div", { class: "notice-text" }, ...texts), el("div", { class: "inline" }, ...actions)));
    return;
  }

  // 已解決但非啟動時自動還原（使用者手動還原成功）：橫幅自動消退，不顯示綠色通知。
  if (cr.auto_recovered !== true) return;
  if (state.crashNoticeDismissed) return;
  const ok = el("button", { class: "btn" }, "知道了");
  ok.addEventListener("click", () => {
    state.crashNoticeDismissed = true;
    render();
  });
  host.append(
    el(
      "div",
      { class: "notice ok" },
      el(
        "div",
        { class: "notice-text" },
        el("div", { class: "notice-title" }, "已於啟動時自動還原前次異常中斷遺留的 L3 設定備份"),
        el("div", null, cr.detail || "系統已自動清理殘留備份，無需手動處理。"),
      ),
      ok,
    ),
  );
}

function render(): void {
  // 同一分頁重繪時保存 .main 的捲動位置，避免背景輪詢把使用者捲回頂部；
  // 切換分頁時不還原（回到頂部）。
  const prevMain = lastRenderedView === state.view ? root.querySelector<HTMLElement>(".main") : null;
  const prevScroll = prevMain ? prevMain.scrollTop : 0;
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
    el("div", { class: "ver" }, "v" + (state.info?.version ?? "1.0.0") + " · 日常 L1 免管理員 · L3 需管理員啟動 · 關閉縮至托盤"),
    el("div", null, state.info?.data_path ?? ""),
    quitBtn,
  );
  const main = el("div", { class: "main" });
  root.append(el("div", { class: "layout" }, el("div", { class: "sidebar" }, el("div", { class: "brand" }, "Proxy", el("span", null, "Manager")), nav, foot), main));
  renderNav();
  renderCrashBanner(main);
  if (state.view === "apps") renderApps(main);
  else if (state.view === "proxies") renderProxies(main);
  else if (state.view === "l3") renderL3(main);
  else if (state.view === "probe") renderProbe(main);
  else renderSessions(main);
  if (prevMain) main.scrollTop = prevScroll;
  lastRenderedView = state.view;
  schedulePoll();
}

async function boot(): Promise<void> {
  try {
    await refreshAll();
    // 安裝完成後主動提權重啟（--view l3）時，啟動後直接落回「L3 引擎」分頁。
    const iv = state.info?.initial_view;
    if (iv === "apps" || iv === "proxies" || iv === "l3" || iv === "probe" || iv === "sessions") {
      state.view = iv as View;
    }
    await refreshHistory();
  } catch (e) {
    toast("初始化失敗：" + errText(e), "err");
  }
  render();
  // 啟動時已自動還原殘留備份時，以 toast 主動告知使用者。
  const cr = state.crashRecovery;
  if (cr?.detected === true && cr.auto_recovered === true) {
    toast(cr.detail || "已於啟動時自動還原前次異常中斷遺留的 L3 設定備份", "ok");
  }
}

void boot();
