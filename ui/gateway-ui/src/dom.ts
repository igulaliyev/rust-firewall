// Strict CSP + Trusted-Types ('none') + style-src ('self') DOM & UI Toolkit.
// Strict CSP (trusted-types 'none', style-src 'self'): pure DOM node API only!

import type { EndpointMatch, PortRange } from "./types.js";

export type ChildSpec = Node | string | number | null | undefined | false;

export interface ElProps {
  className?: string;
  id?: string;
  title?: string;
  ariaLabel?: string;
  type?: string;
  accept?: string;
  autocomplete?: string;
  placeholder?: string;
  value?: string;
  checked?: boolean;
  disabled?: boolean;
  required?: boolean;
  readOnly?: boolean;
  min?: string;
  max?: string;
  step?: string;
  rows?: number;
  colSpan?: number;
  href?: string;
  download?: string;
  forId?: string;
  dataset?: Record<string, string>;
  onClick?: (ev: MouseEvent) => void;
  onChange?: (ev: Event) => void;
  onInput?: (ev: Event) => void;
  onSubmit?: (ev: SubmitEvent) => void;
}

export function el<K extends keyof HTMLElementTagNameMap>(
  tag: K,
  props?: ElProps | null,
  ...children: ChildSpec[]
): HTMLElementTagNameMap[K] {
  const node = document.createElement(tag);
  if (props) {
    if (props.className) node.className = props.className;
    if (props.id) node.id = props.id;
    if (props.title) node.title = props.title;
    if (props.ariaLabel) node.setAttribute("aria-label", props.ariaLabel);
    if (props.dataset) {
      for (const [k, v] of Object.entries(props.dataset)) {
        node.dataset[k] = v;
      }
    }
    if (props.disabled) {
      node.dataset.logicalDisabled = "1";
    }
    if (node instanceof HTMLButtonElement || node instanceof HTMLInputElement) {
      if (props.type) node.type = props.type;
      if (props.disabled !== undefined) node.disabled = props.disabled;
    }
    if (
      node instanceof HTMLInputElement ||
      node instanceof HTMLTextAreaElement ||
      node instanceof HTMLSelectElement
    ) {
      if (props.value !== undefined) node.value = props.value;
      if (props.required !== undefined) node.required = props.required;
      if (props.disabled !== undefined) node.disabled = props.disabled;
    }
    if (node instanceof HTMLInputElement) {
      if (props.accept !== undefined) node.accept = props.accept;
      if (props.autocomplete !== undefined) node.setAttribute("autocomplete", props.autocomplete);
      if (props.placeholder) node.placeholder = props.placeholder;
      if (props.checked !== undefined) node.checked = props.checked;
      if (props.readOnly !== undefined) node.readOnly = props.readOnly;
      if (props.min !== undefined) node.min = props.min;
      if (props.max !== undefined) node.max = props.max;
      if (props.step !== undefined) node.step = props.step;
    }
    if (node instanceof HTMLTextAreaElement) {
      if (props.placeholder) node.placeholder = props.placeholder;
      if (props.rows !== undefined) node.rows = props.rows;
      if (props.readOnly !== undefined) node.readOnly = props.readOnly;
    }
    if (node instanceof HTMLTableCellElement && props.colSpan !== undefined) {
      node.colSpan = props.colSpan;
    }
    if (node instanceof HTMLAnchorElement) {
      if (props.href) node.href = props.href;
      if (props.download) node.download = props.download;
    }
    if (node instanceof HTMLLabelElement && props.forId) {
      node.htmlFor = props.forId;
    }
    if (props.onClick) node.addEventListener("click", props.onClick as EventListener);
    if (props.onChange) node.addEventListener("change", props.onChange);
    if (props.onInput) node.addEventListener("input", props.onInput);
    if (props.onSubmit) node.addEventListener("submit", props.onSubmit as EventListener);
  }
  for (const ch of children) {
    if (ch === null || ch === undefined || ch === false) continue;
    if (ch instanceof Node) {
      node.appendChild(ch);
    } else {
      node.appendChild(document.createTextNode(String(ch)));
    }
  }
  return node;
}

export function clearEl(node: HTMLElement): void {
  while (node.firstChild) {
    node.removeChild(node.firstChild);
  }
}

export function byId<T extends HTMLElement>(id: string): T | null {
  return document.getElementById(id) as T | null;
}

export type IconName =
  | "shield"
  | "activity"
  | "network"
  | "box"
  | "filter"
  | "route"
  | "lock"
  | "vpn"
  | "terminal"
  | "settings"
  | "search"
  | "alert"
  | "check"
  | "plus"
  | "edit"
  | "trash"
  | "up"
  | "down"
  | "copy"
  | "download"
  | "upload"
  | "play"
  | "refresh"
  | "close"
  | "key"
  | "layers"
  | "sun"
  | "moon"
  | "history"
  | "radar"
  | "server";

const ICON_PATHS: Record<IconName, string[]> = {
  shield: ["M12 2L4 5v6c0 5.5 3.4 10.6 8 12 4.6-1.4 8-6.5 8-12V5l-8-3z"],
  activity: ["M22 12h-4l-3 9L9 3l-3 9H2"],
  network: [
    "M5 4h14v5H5z",
    "M3 16h6v4H3z",
    "M15 16h6v4h-6z",
    "M12 9v4",
    "M6 16v-3h12v3",
  ],
  box: [
    "M21 16V8a2 2 0 0 0-1-1.73l-7-4a2 2 0 0 0-2 0l-7 4A2 2 0 0 0 3 8v8a2 2 0 0 0 1 1.73l7 4a2 2 0 0 0 2 0l7-4A2 2 0 0 0 21 16z",
    "M3.3 7L12 12l8.7-5",
    "M12 22V12",
  ],
  filter: ["M22 3H2l8 9.46V19l4 2v-8.54L22 3z"],
  route: [
    "M6 19a2 2 0 1 0 0-4 2 2 0 0 0 0 4z",
    "M18 9a2 2 0 1 0 0-4 2 2 0 0 0 0 4z",
    "M8 17h5a3 3 0 0 0 0-6H9a3 3 0 0 1 0-6h7",
  ],
  lock: [
    "M5 11h14v10H5z",
    "M8 11V7a4 4 0 0 1 8 0v4",
  ],
  vpn: [
    "M12 2a10 10 0 1 0 0 20 10 10 0 0 0 0-20z",
    "M2 12h20",
    "M12 2a15 15 0 0 1 4 10 15 15 0 0 1-4 10 15 15 0 0 1-4-10 15 15 0 0 1 4-10z",
  ],
  terminal: ["M4 17l6-6-6-6", "M12 19h8"],
  settings: [
    "M12 15a3 3 0 1 0 0-6 3 3 0 0 0 0 6z",
    "M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 1 1-2.83 2.83l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 1 1-4 0v-.09A1.65 1.65 0 0 0 9 19.4a1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 1 1-2.83-2.83l.06-.06a1.65 1.65 0 0 0 .33-1.82 1.65 1.65 0 0 0-1.51-1H3a2 2 0 1 1 0-4h.09A1.65 1.65 0 0 0 4.6 9a1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 1 1 2.83-2.83l.06.06a1.65 1.65 0 0 0 1.82.33H9a1.65 1.65 0 0 0 1-1.51V3a2 2 0 1 1 4 0v.09a1.65 1.65 0 0 0 1 1.51 1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 1 1 2.83 2.83l-.06.06a1.65 1.65 0 0 0-.33 1.82V9c.26.6.85 1 1.51 1H21a2 2 0 1 1 0 4h-.09a1.65 1.65 0 0 0-1.51 1z",
  ],
  search: ["M11 19a8 8 0 1 0 0-16 8 8 0 0 0 0 16z", "M21 21l-4.35-4.35"],
  alert: ["M10.29 3.86L1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z", "M12 9v4", "M12 17h.01"],
  check: ["M20 6L9 17l-5-5"],
  plus: ["M12 5v14", "M5 12h14"],
  edit: ["M11 4H4a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h14a2 2 0 0 0 2-2v-7", "M18.5 2.5a2.1 2.1 0 0 1 3 3L12 15l-4 1 1-4 9.5-9.5z"],
  trash: ["M3 6h18", "M19 6v14a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V6", "M8 6V4a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v2"],
  up: ["M18 15l-6-6-6 6"],
  down: ["M6 9l6 6 6-6"],
  copy: ["M9 9h13v13H9z", "M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"],
  download: ["M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4", "M7 10l5 5 5-5", "M12 15V3"],
  upload: ["M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4", "M17 8l-5-5-5 5", "M12 3v12"],
  play: ["M5 3l14 9-14 9V3z"],
  refresh: ["M23 4v6h-6", "M1 20v-6h6", "M3.51 9a9 9 0 0 1 14.85-3.36L23 10M1 14l4.64 4.36A9 9 0 0 0 20.49 15"],
  close: ["M18 6L6 18", "M6 6l12 12"],
  key: ["M21 2l-2 2m-7.61 7.61a5.5 5.5 0 1 1-7.778 7.778 5.5 5.5 0 0 1 7.777-7.777zm0 0L15.5 7.5m0 0l3 3L22 7l-3-3m-3.5 3.5L19 4"],
  layers: ["M12 2L2 7l10 5 10-5-10-5z", "M2 17l10 5 10-5", "M2 12l10 5 10-5"],
  sun: [
    "M12 16a4 4 0 1 0 0-8 4 4 0 0 0 0 8z",
    "M12 2v2",
    "M12 20v2",
    "M4.93 4.93l1.41 1.41",
    "M17.66 17.66l1.41 1.41",
    "M2 12h2",
    "M20 12h2",
    "M6.34 17.66l-1.41 1.41",
    "M19.07 4.93l-1.41 1.41",
  ],
  moon: ["M21 12.79A9 9 0 1 1 11.21 3 7 7 0 0 0 21 12.79z"],
  history: [
    "M3 3v5h5",
    "M3.05 13A9 9 0 1 0 6 5.3L3 8",
    "M12 7v5l4 2",
  ],
  radar: [
    "M12 2a10 10 0 1 0 10 10",
    "M12 6a6 6 0 1 0 6 6",
    "M12 10a2 2 0 1 0 2 2",
    "M12 12l7-7",
  ],
  server: [
    "M2 5a2 2 0 0 1 2-2h16a2 2 0 0 1 2 2v4a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2V5z",
    "M2 15a2 2 0 0 1 2-2h16a2 2 0 0 1 2 2v4a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2v-4z",
    "M6 7h.01",
    "M6 17h.01",
  ],
};

export function svgIcon(name: IconName, className = "ico"): SVGSVGElement {
  const ns = "http://www.w3.org/2000/svg";
  const svg = document.createElementNS(ns, "svg");
  svg.setAttribute("viewBox", "0 0 24 24");
  svg.setAttribute("width", "18");
  svg.setAttribute("height", "18");
  svg.setAttribute("fill", "none");
  svg.setAttribute("stroke", "currentColor");
  svg.setAttribute("stroke-width", "2");
  svg.setAttribute("stroke-linecap", "round");
  svg.setAttribute("stroke-linejoin", "round");
  svg.setAttribute("class", className);
  svg.setAttribute("aria-hidden", "true");
  for (const d of ICON_PATHS[name]) {
    const p = document.createElementNS(ns, "path");
    p.setAttribute("d", d);
    svg.appendChild(p);
  }
  return svg;
}

export type BadgeVariant =
  | "neutral"
  | "primary"
  | "success"
  | "warn"
  | "danger"
  | "purple"
  | "mono";

export function badge(text: string, variant: BadgeVariant = "neutral"): HTMLSpanElement {
  return el("span", { className: `pill pill-${variant}` }, text);
}

export function meterBar(value: number, max: number, variant: "ok" | "warn" | "danger" = "ok"): HTMLProgressElement {
  const prog = document.createElement("progress");
  prog.className = `meter meter-${variant}`;
  prog.value = Math.max(0, Math.min(max, value));
  prog.max = Math.max(1, max);
  return prog;
}

export function showToast(
  title: string,
  detail = "",
  variant: "info" | "success" | "warn" | "error" = "info",
): void {
  const host = byId("toast-stack");
  if (!host) return;
  const item = el(
    "div",
    { className: `toast toast-${variant}` },
    el("div", { className: "toast-title" }, title),
    detail ? el("div", { className: "toast-detail" }, detail) : null,
  );
  host.appendChild(item);
  window.setTimeout(() => {
    item.classList.add("toast-leaving");
    window.setTimeout(() => item.remove(), 250);
  }, variant === "error" ? 6500 : 4000);
}

export interface ModalOptions {
  title: string;
  subtitle?: string;
  wide?: boolean;
  submitLabel?: string;
  cancelLabel?: string;
  danger?: boolean;
  hideFooter?: boolean;
  preventDismiss?: boolean;
  renderBody: (container: HTMLElement) => void;
  onSubmit?: () => Promise<boolean | void> | boolean | void;
}

let activeModalCleanup: (() => void) | null = null;
let activeModalErrorBox: HTMLElement | null = null;
let activeModalSubmitBtn: HTMLButtonElement | null = null;

export function showModalError(msg: string): void {
  if (!activeModalErrorBox) {
    showToast("Validation error", msg, "error");
    return;
  }
  activeModalErrorBox.textContent = msg;
  activeModalErrorBox.classList.remove("hidden");
  activeModalErrorBox.scrollIntoView({ block: "nearest" });
}

export function clearModalError(): void {
  if (!activeModalErrorBox) return;
  activeModalErrorBox.textContent = "";
  activeModalErrorBox.classList.add("hidden");
}

export function setModalSubmitDisabled(disabled: boolean): void {
  if (!activeModalSubmitBtn) return;
  activeModalSubmitBtn.disabled = disabled;
  if (disabled) {
    activeModalSubmitBtn.dataset.logicalDisabled = "1";
  } else {
    delete activeModalSubmitBtn.dataset.logicalDisabled;
  }
}

export function closeModal(): void {
  if (activeModalCleanup) {
    activeModalCleanup();
    activeModalCleanup = null;
  }
  activeModalErrorBox = null;
  activeModalSubmitBtn = null;
  const backdrop = byId("modal-backdrop");
  if (backdrop) {
    backdrop.classList.add("hidden");
    clearEl(backdrop);
  }
}

export function openModal(opts: ModalOptions): void {
  closeModal();
  const backdrop = byId("modal-backdrop");
  if (!backdrop) return;

  const errorBox = el("div", { id: "active-modal-error", className: "modal-error alert-row alert-row-danger hidden" });
  activeModalErrorBox = errorBox;

  const body = el("div", { className: "modal-body" }, errorBox);
  opts.renderBody(body);

  const header = el(
    "div",
    { className: "modal-header" },
    el(
      "div",
      { className: "modal-heading" },
      el("h3", null, opts.title),
      opts.subtitle ? el("p", { className: "muted modal-sub" }, opts.subtitle) : null,
    ),
    opts.preventDismiss
      ? null
      : el(
          "button",
          {
            type: "button",
            className: "icon-btn",
            title: "Close",
            ariaLabel: "Close dialog",
            onClick: () => closeModal(),
          },
          svgIcon("close"),
        ),
  );

  const submitBtn = opts.onSubmit
    ? (() => {
        const btn = el(
          "button",
          {
            type: "button",
            className: opts.danger ? "btn btn-danger" : "btn btn-primary",
            onClick: async () => {
              if (!opts.onSubmit || btn.disabled) return;
              clearModalError();
              btn.disabled = true;
              try {
                const res = await opts.onSubmit();
                if (res !== false) closeModal();
              } finally {
                if (btn.isConnected && btn.dataset.logicalDisabled !== "1") {
                  btn.disabled = false;
                }
              }
            },
          },
          opts.submitLabel ?? "Save",
        );
        return btn;
      })()
    : null;
  activeModalSubmitBtn = submitBtn;

  const footer = opts.hideFooter
    ? null
    : el(
        "div",
        { className: "modal-footer" },
        opts.preventDismiss
          ? null
          : el(
              "button",
              {
                type: "button",
                className: "btn btn-ghost",
                onClick: () => closeModal(),
              },
              opts.cancelLabel ?? "Cancel",
            ),
        submitBtn,
      );

  const dialog = el(
    "div",
    { className: opts.wide ? "modal-dialog modal-wide" : "modal-dialog" },
    header,
    body,
    footer,
  );

  backdrop.appendChild(dialog);
  backdrop.classList.remove("hidden");

  const onKey = (ev: KeyboardEvent) => {
    if (ev.key === "Escape" && !opts.preventDismiss) closeModal();
  };
  const onBgClick = (ev: MouseEvent) => {
    if (ev.target === backdrop && !opts.preventDismiss) closeModal();
  };
  document.addEventListener("keydown", onKey);
  backdrop.addEventListener("click", onBgClick);
  activeModalCleanup = () => {
    document.removeEventListener("keydown", onKey);
    backdrop.removeEventListener("click", onBgClick);
  };
}

export function openOneTimeSecretModal(opts: {
  title: string;
  subtitle?: string;
  warning: string;
  renderSecrets: (container: HTMLElement) => void;
}): void {
  const ackSw = toggleSwitch(
    "I have securely saved or downloaded these one-time credentials",
    false,
    (checked) => {
      setModalSubmitDisabled(!checked);
    },
    "Closing this dialog permanently clears the secret from browser memory.",
    { localOnly: true },
  );
  openModal({
    title: opts.title,
    subtitle: opts.subtitle,
    wide: true,
    preventDismiss: true,
    submitLabel: "Done — Close",
    renderBody: (box) => {
      box.appendChild(
        el(
          "div",
          { className: "alert-row alert-row-warn" },
          svgIcon("alert"),
          el("strong", null, opts.warning),
        ),
      );
      const content = el("div", { className: "form-stack" });
      opts.renderSecrets(content);
      box.appendChild(content);
      box.appendChild(ackSw.root);
    },
    onSubmit: () => {
      if (!ackSw.input.checked) {
        showModalError("Confirm that you have saved these credentials before closing.");
        return false;
      }
      return true;
    },
  });
  setModalSubmitDisabled(true);
}

export function openConfirmModal(
  title: string,
  message: string,
  confirmLabel: string,
  onConfirm: () => void | Promise<void>,
): void {
  openModal({
    title,
    submitLabel: confirmLabel,
    danger: true,
    renderBody: (box) => {
      box.appendChild(el("p", { className: "confirm-text" }, message));
    },
    onSubmit: async () => {
      await onConfirm();
    },
  });
}

// ---- Reusable Form Builders ----

export function fieldWrap(labelText: string, control: HTMLElement, hint?: string): HTMLDivElement {
  return el(
    "div",
    { className: "field" },
    el("label", { className: "field-label" }, labelText),
    control,
    hint ? el("div", { className: "field-hint" }, hint) : null,
  );
}

export function textInput(value: string, placeholder = ""): HTMLInputElement {
  return el("input", { type: "text", className: "input", value, placeholder });
}

export function numberInput(value: number | null | undefined, min?: number, max?: number, placeholder = ""): HTMLInputElement {
  return el("input", {
    type: "number",
    className: "input",
    value: value !== null && value !== undefined ? String(value) : "",
    min: min !== undefined ? String(min) : undefined,
    max: max !== undefined ? String(max) : undefined,
    placeholder,
  });
}

export function selectInput(
  options: Array<{ value: string; label: string }>,
  current: string,
): HTMLSelectElement {
  const sel = el("select", { className: "select" });
  for (const opt of options) {
    const o = document.createElement("option");
    o.value = opt.value;
    o.textContent = opt.label;
    if (opt.value === current) o.selected = true;
    sel.appendChild(o);
  }
  return sel;
}

export function toggleSwitch(
  label: string,
  checked: boolean,
  onChange?: (val: boolean) => void,
  hint?: string,
  opts?: { localOnly?: boolean; disabled?: boolean },
): { root: HTMLElement; input: HTMLInputElement } {
  const input = el("input", {
    type: "checkbox",
    className: opts?.localOnly ? "switch-input" : "switch-input mutating-switch",
    checked,
    disabled: opts?.disabled,
    onChange: () => {
      if (onChange) onChange(input.checked);
    },
  });
  const root = el(
    "label",
    { className: "switch-row" },
    el(
      "div",
      { className: "switch-copy" },
      el("span", { className: "switch-title" }, label),
      hint ? el("span", { className: "switch-hint" }, hint) : null,
    ),
    el("span", { className: "switch-control" }, input, el("span", { className: "switch-track" })),
  );
  return { root, input };
}

let domLastReadOnly = false;
let domLastAllowStandbyPromote = false;

export function syncMutatingControls(readOnly: boolean, allowHaForcePromote = false): void {
  domLastReadOnly = readOnly;
  domLastAllowStandbyPromote = allowHaForcePromote;
  document.querySelectorAll<HTMLButtonElement>(".mutating-btn").forEach((btn) => {
    if (btn.dataset.asyncBusy === "1") {
      btn.disabled = true;
      return;
    }
    const logical = btn.dataset.logicalDisabled === "1";
    if (btn.dataset.allowStandby === "1" && allowHaForcePromote) {
      btn.disabled = logical;
    } else {
      btn.disabled = readOnly || logical;
    }
  });
  document.querySelectorAll<HTMLInputElement>(".mutating-switch").forEach((sw) => {
    sw.disabled = readOnly || sw.dataset.logicalDisabled === "1";
  });
}

export function bindAsyncButton(
  btn: HTMLButtonElement,
  handler: () => Promise<void>,
): HTMLButtonElement {
  btn.addEventListener("click", () => {
    if (btn.disabled || btn.dataset.asyncBusy === "1") return;
    btn.dataset.asyncBusy = "1";
    btn.disabled = true;
    void (async () => {
      try {
        await handler();
      } finally {
        delete btn.dataset.asyncBusy;
        const logical = btn.dataset.logicalDisabled === "1";
        if (btn.classList.contains("mutating-btn")) {
          if (btn.dataset.allowStandby === "1" && domLastAllowStandbyPromote) {
            btn.disabled = logical;
          } else {
            btn.disabled = domLastReadOnly || logical;
          }
        } else {
          btn.disabled = logical;
        }
      }
    })();
  });
  return btn;
}

export function parseCsvList(raw: string): string[] {
  return raw
    .split(/[\n,;]+/)
    .map((s) => s.trim())
    .filter((s) => s.length > 0);
}

export function parseIntOr(raw: string, fallback: number): number {
  const trimmed = raw.trim();
  if (!trimmed) return fallback;
  const n = Number.parseInt(trimmed, 10);
  return Number.isFinite(n) ? n : fallback;
}

export function parseIntList(raw: string): number[] {
  return parseCsvList(raw)
    .map((s) => Number.parseInt(s, 10))
    .filter((n) => Number.isFinite(n));
}

export type PortRangeParseResult =
  | { ok: true; ranges: PortRange[] }
  | { ok: false; error: string };

export function parsePortRangesStrict(raw: string): PortRangeParseResult {
  const parts = parseCsvList(raw);
  const out: PortRange[] = [];
  for (const part of parts) {
    if (/^\d+$/.test(part)) {
      const p = Number.parseInt(part, 10);
      if (p < 1 || p > 65535) {
        return { ok: false, error: `Port "${part}" is out of valid range 1-65535.` };
      }
      out.push({ start: p, end: p });
    } else if (/^\d+\s*-\s*\d+$/.test(part)) {
      const [a, b] = part.split("-", 2);
      const start = Number.parseInt(a.trim(), 10);
      const end = Number.parseInt(b.trim(), 10);
      if (start < 1 || end > 65535 || start > end) {
        return {
          ok: false,
          error: `Port range "${part}" is invalid (expected start-end within 1-65535 with start <= end).`,
        };
      }
      out.push({ start, end });
    } else {
      return {
        ok: false,
        error: `Invalid port specification "${part}" (use numeric ports like "443" or ranges like "8000-8080").`,
      };
    }
  }
  return { ok: true, ranges: out };
}

export function parsePortRanges(raw: string): PortRange[] {
  const res = parsePortRangesStrict(raw);
  return res.ok ? res.ranges : [];
}

export function formatPortRanges(ranges: PortRange[]): string {
  return ranges.map((r) => (r.start === r.end ? String(r.start) : `${r.start}-${r.end}`)).join(", ");
}

export function formatEndpointMatch(ep: EndpointMatch): string {
  if (ep === "any") return "Any";
  if ("cidr" in ep) return ep.cidr;
  if ("object_ref" in ep) return `@${ep.object_ref}`;
  return `!@${ep.negated_object_ref}`;
}

export function emptyState(title: string, description: string, actionBtn?: HTMLElement): HTMLDivElement {
  return el(
    "div",
    { className: "empty-state" },
    el("div", { className: "empty-title" }, title),
    el("div", { className: "empty-desc" }, description),
    actionBtn ? el("div", { className: "empty-action" }, actionBtn) : null,
  );
}

export function collapsibleCode(summaryLabel: string, text: string): HTMLDetailsElement {
  return el(
    "details",
    { className: "code-details" },
    el("summary", { className: "code-details-summary" }, summaryLabel),
    el("pre", { className: "code-block" }, text),
  );
}

export function subtabBar(
  items: Array<{ id: string; label: string; count?: number }>,
  activeId: string,
  onSelect: (id: string) => void,
): HTMLDivElement {
  return el(
    "div",
    { className: "subtabs" },
    ...items.map((it) =>
      el(
        "button",
        {
          type: "button",
          className: it.id === activeId ? "subtab active" : "subtab",
          onClick: () => onSelect(it.id),
        },
        it.label,
        it.count !== undefined ? el("span", { className: "subtab-count" }, String(it.count)) : null,
      ),
    ),
  );
}
