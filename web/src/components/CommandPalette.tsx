import { useState } from "preact/hooks";
import type { InboundRecord, SectionId, SystemTab, UserRecord } from "../types";
import { NAV_ITEMS } from "./Layout";

interface CommandPaletteProps {
  inbounds: InboundRecord[];
  users: UserRecord[];
  onClose: () => void;
  onNavigate: (sec: SectionId, sysTab?: SystemTab) => void;
  onEditInbound: (ib: InboundRecord) => void;
  onOpenUser: (uid: string) => void;
}

export function CommandPalette(props: CommandPaletteProps) {
  const [query, setQuery] = useState("");
  const q = query.trim().toLowerCase();

  const navMatches = NAV_ITEMS.filter(
    (n) => !q || n.label.toLowerCase().includes(q) || n.idx.includes(q),
  );
  const sysItems: Array<{ tab: SystemTab; label: string }> = [
    { tab: "security", label: "Система → Безопасность" },
    { tab: "telegram", label: "Система → Telegram-бот" },
    { tab: "subscriptions", label: "Система → Подписки и маскировка" },
    { tab: "logs", label: "Система → Логи и бэкапы" },
    { tab: "diagnostics", label: "Система → Диагностика" },
    { tab: "panel", label: "Система → Панель и 2FA" },
  ];
  const sysMatches = sysItems.filter((t) => q && t.label.toLowerCase().includes(q));

  const ibMatches = props.inbounds
    .filter((ib) => q && (ib.name.toLowerCase().includes(q) || ib.protocol.toLowerCase().includes(q)))
    .slice(0, 6);
  const userMatches = props.users
    .filter((u) => q && u.name.toLowerCase().includes(q))
    .slice(0, 6);

  return (
    <div class="backdrop center" onClick={props.onClose}>
      <div class="modal sm" onClick={(e) => e.stopPropagation()}>
        <div class="modal-head">
          <input
            class="input"
            autoFocus
            placeholder="Переход, инбаунд или пользователь..."
            value={query}
            onInput={(e) => setQuery((e.target as HTMLInputElement).value)}
          />
        </div>
        <div style="max-height:380px;overflow-y:auto">
          {navMatches.map((item) => (
            <button
              key={item.id}
              type="button"
              class="cmdk-item"
              onClick={() => {
                props.onNavigate(item.id);
                props.onClose();
              }}
            >
              <span>
                <span class="mono muted">{item.idx}</span> {item.label}
              </span>
              <span class="mono muted" style="font-size:11px">
                раздел
              </span>
            </button>
          ))}
          {sysMatches.map((s) => (
            <button
              key={s.tab}
              type="button"
              class="cmdk-item"
              onClick={() => {
                props.onNavigate("system", s.tab);
                props.onClose();
              }}
            >
              <span>{s.label}</span>
              <span class="mono muted" style="font-size:11px">
                вкладка
              </span>
            </button>
          ))}
          {ibMatches.map((ib) => (
            <button
              key={ib.id}
              type="button"
              class="cmdk-item"
              onClick={() => {
                props.onEditInbound(ib);
                props.onClose();
              }}
            >
              <span>
                <strong>{ib.name}</strong> <span class="muted">({ib.protocol})</span>
              </span>
              <span class="mono muted" style="font-size:11px">
                инбаунд
              </span>
            </button>
          ))}
          {userMatches.map((u) => (
            <button
              key={u.id}
              type="button"
              class="cmdk-item"
              onClick={() => {
                props.onOpenUser(u.id);
                props.onClose();
              }}
            >
              <span>{u.name}</span>
              <span class="mono muted" style="font-size:11px">
                пользователь
              </span>
            </button>
          ))}
          {!navMatches.length && !sysMatches.length && !ibMatches.length && !userMatches.length && (
            <div class="muted" style="padding:18px;text-align:center">
              Ничего не найдено
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
