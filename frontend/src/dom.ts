export type Child = Node | string | null | undefined | false;

export function el<K extends keyof HTMLElementTagNameMap>(
  tag: K,
  attrs?: Record<string, string> | null,
  ...children: Child[]
): HTMLElementTagNameMap[K] {
  const node = document.createElement(tag);
  if (attrs) {
    for (const [k, v] of Object.entries(attrs)) {
      if (k === "class") node.className = v;
      else node.setAttribute(k, v);
    }
  }
  for (const c of children) {
    if (c === null || c === undefined || c === false) continue;
    // Strings always go through createTextNode, never innerHTML.
    node.append(typeof c === "string" ? document.createTextNode(c) : c);
  }
  return node;
}

export function clear(node: HTMLElement): void {
  while (node.firstChild) node.removeChild(node.firstChild);
}

export function errText(e: unknown): string {
  if (typeof e === "string") return e;
  if (e && typeof e === "object" && "message" in e) {
    return String((e as { message: unknown }).message);
  }
  return String(e);
}

export function toast(message: string, kind: "ok" | "err" | "info" = "info"): void {
  let host = document.querySelector<HTMLElement>(".toasts");
  if (!host) {
    host = el("div", { class: "toasts" });
    document.body.append(host);
  }
  const node = el("div", { class: "toast " + kind }, message);
  host.append(node);
  window.setTimeout(() => node.remove(), 4200);
}

export function openModal(title: string, body: HTMLElement, ...actions: HTMLElement[]): () => void {
  const backdrop = el("div", { class: "modal-backdrop" });
  const close = () => backdrop.remove();
  const modal = el(
    "div",
    { class: "modal" },
    el("h3", null, title),
    el("div", { class: "modal-body" }, body),
    el("div", { class: "modal-foot" }, ...actions),
  );
  backdrop.append(modal);
  backdrop.addEventListener("click", (ev) => {
    if (ev.target === backdrop) close();
  });
  document.body.append(backdrop);
  return close;
}

export function confirmDialog(message: string, onConfirm: () => void): void {
  const cancel = el("button", { class: "btn" }, "取消");
  const yes = el("button", { class: "btn danger" }, "確認");
  const close = openModal("請確認", el("div", null, message), cancel, yes);
  cancel.addEventListener("click", close);
  yes.addEventListener("click", () => {
    close();
    onConfirm();
  });
}

export function field(label: string, control: HTMLElement, hint?: string): HTMLElement {
  return el(
    "div",
    { class: "field" },
    el("label", null, label),
    control,
    hint ? el("div", { class: "hint" }, hint) : null,
  );
}

export function input(type: string, value = "", placeholder = ""): HTMLInputElement {
  const i = el("input", { type });
  i.value = value;
  if (placeholder) i.placeholder = placeholder;
  return i;
}

export function textarea(value = "", placeholder = ""): HTMLTextAreaElement {
  const t = el("textarea");
  t.value = value;
  if (placeholder) t.placeholder = placeholder;
  return t;
}

export function select(options: Array<[string, string]>, value: string): HTMLSelectElement {
  const s = el("select");
  for (const [v, label] of options) {
    s.append(el("option", { value: v }, label));
  }
  s.value = value;
  return s;
}

// table 回傳 .table-wrap 捲動容器：視窗窄於表格最小寬度時改為平滑橫向捲動，
// 不會被 .card { overflow: hidden } 裁掉右側按鈕。tableClass 可選，用於精準鎖定欄寬。
export function table(headers: string[], tableClass?: string): { root: HTMLElement; body: HTMLTableSectionElement } {
  const body = el("tbody");
  const tbl = el(
    "table",
    tableClass ? { class: tableClass } : null,
    el("thead", null, el("tr", null, ...headers.map((h) => el("th", null, h)))),
    body,
  );
  const root = el("div", { class: "table-wrap" }, tbl);
  return { root, body };
}

export function fmtTime(v: unknown): string {
  if (!v) return "-";
  const d = new Date(String(v));
  if (Number.isNaN(d.getTime())) return String(v);
  return d.toLocaleString();
}
