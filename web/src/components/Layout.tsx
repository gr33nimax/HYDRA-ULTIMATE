import type { ComponentChildren } from "preact";
import type { NodeRecord, SectionId } from "../types";

export const NAV_ITEMS: Array<{ id: SectionId; idx: string; label: string }> = [
  { id: "overview", idx: "01", label: "Обзор" },
  { id: "inbounds", idx: "02", label: "Инбаунды" },
  { id: "users", idx: "03", label: "Пользователи" },
  { id: "routing", idx: "04", label: "Маршрутизация" },
  { id: "servers", idx: "05", label: "Серверы" },
  { id: "system", idx: "06", label: "Система" },
];

interface LayoutProps {
  section: SectionId;
  onSelectSection: (id: SectionId) => void;
  nodes: NodeRecord[];
  selectedNode: string;
  onSelectNode: (id: string) => void;
  counts: Partial<Record<SectionId, number>>;
  coreStatus: string;
  theme: "light" | "dark";
  onSetTheme: (t: "light" | "dark") => void;
  privacy: boolean;
  onTogglePrivacy: () => void;
  pendingCount: number;
  onOpenApply: () => void;
  onOpenCmdK: () => void;
  onLogout: () => void;
  mobOpen: boolean;
  onToggleMob: (open: boolean) => void;
  children: ComponentChildren;
}

export function Layout(props: LayoutProps) {
  const curNav = NAV_ITEMS.find((n) => n.id === props.section) || NAV_ITEMS[0];
  const coreOk = props.coreStatus === "ok";
  const coreWarn = props.coreStatus === "unknown";

  return (
    <div class="shell">
      <div
        class={`scrim ${props.mobOpen ? "" : "hidden"}`}
        onClick={() => props.onToggleMob(false)}
      />
      <aside class={`rail ${props.mobOpen ? "open" : ""}`}>
        <div class="brand">
          <div class="brand-word">
            <span class="brand-bar" />
            HYDRA
          </div>
          <button
            type="button"
            class="btn btn-sm btn-ghost"
            style="color:#989DA6;height:26px;padding:0 8px"
            onClick={props.onLogout}
            title="Выйти"
          >
            Выйти
          </button>
        </div>

        <div class="rail-node">
          <label class="rail-lbl" for="node-sel">
            Сервер
          </label>
          <select
            id="node-sel"
            class="node-sel"
            value={props.selectedNode}
            onChange={(e) => props.onSelectNode((e.target as HTMLSelectElement).value)}
          >
            <option value="all">Все серверы</option>
            {props.nodes.map((n) => (
              <option key={n.id} value={n.id}>
                {n.name} ({n.role === "primary" ? "primary" : n.status})
              </option>
            ))}
          </select>
        </div>

        <nav class="rail-nav">
          {NAV_ITEMS.map((item) => {
            const cnt = props.counts[item.id];
            return (
              <button
                key={item.id}
                type="button"
                class={`nav-it ${props.section === item.id ? "active" : ""}`}
                onClick={() => {
                  props.onSelectSection(item.id);
                  props.onToggleMob(false);
                }}
              >
                <span class="nav-idx">{item.idx}</span>
                <span>{item.label}</span>
                <span class="nav-cnt">{cnt !== undefined ? cnt : ""}</span>
              </button>
            );
          })}
        </nav>

        <div class="rail-foot">
          <div class="core-pill">
            <span style="display:flex;align-items:center;gap:8px">
              <span class={`dot ${coreOk ? "ok" : coreWarn ? "warn" : "err"}`} />
              <span>{coreOk ? "Ядро работает" : coreWarn ? "Нет связи" : "Ядро offline"}</span>
            </span>
          </div>
          <div class="theme-switch" role="group" aria-label="Тема">
            <button
              type="button"
              class={props.theme === "light" ? "active" : ""}
              onClick={() => props.onSetTheme("light")}
            >
              Фарфор
            </button>
            <button
              type="button"
              class={props.theme === "dark" ? "active" : ""}
              onClick={() => props.onSetTheme("dark")}
            >
              Графит
            </button>
          </div>
        </div>
      </aside>

      <div class="main-col">
        <header class="topbar">
          <div style="display:flex;align-items:center;gap:10px;min-width:0">
            <button
              type="button"
              class="mob-btn"
              aria-label="Меню"
              onClick={() => props.onToggleMob(!props.mobOpen)}
            >
              ☰
            </button>
            <div class="crumb">
              {curNav.idx} / {curNav.label.toUpperCase()}
            </div>
          </div>
          <div class="top-actions">
            <button type="button" class="btn btn-sm" onClick={props.onOpenCmdK}>
              <svg viewBox="0 0 24 24" fill="none" stroke-width="2">
                <circle cx="11" cy="11" r="7" />
                <path d="m20 20-3.5-3.5" />
              </svg>
              <span class="hide-sm">Ctrl+K</span>
            </button>
            <button
              type="button"
              class={`btn btn-sm ${props.privacy ? "btn-active" : ""}`}
              onClick={props.onTogglePrivacy}
            >
              {props.privacy ? "Показать" : "Скрыть"}
            </button>
            {props.pendingCount > 0 && (
              <button
                type="button"
                class="btn btn-sm btn-primary"
                onClick={props.onOpenApply}
              >
                Применить ({props.pendingCount})
              </button>
            )}
          </div>
        </header>
        <main class="content">{props.children}</main>
      </div>
    </div>
  );
}
