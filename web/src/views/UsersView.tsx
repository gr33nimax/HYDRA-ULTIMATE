import { useState } from "preact/hooks";
import { api, fmtBytes, fmtTs } from "../api";
import type { UserRecord } from "../types";

interface UsersViewProps {
  users: UserRecord[];
  onOpenUser: (uid: string) => void;
  onChanged: () => void;
  toast: (msg: string) => void;
}

const STATUS_BADGE: Record<string, { cls: string; label: string }> = {
  active: { cls: "ok", label: "активен" },
  disabled: { cls: "", label: "выключен" },
  expired: { cls: "warn", label: "истёк" },
  quota_exceeded: { cls: "err", label: "лимит" },
};

export function UsersView(props: UsersViewProps) {
  const [search, setSearch] = useState("");
  const [statusFilter, setStatusFilter] = useState("all");
  const [selected, setSelected] = useState<Set<string>>(new Set());
  const [showCreate, setShowCreate] = useState(false);

  const [newName, setNewName] = useState("");
  const [newQuotaGb, setNewQuotaGb] = useState("0");
  const [newExpiry, setNewExpiry] = useState("");
  const [newHwid, setNewHwid] = useState("0");
  const [createErr, setCreateErr] = useState("");
  const [busy, setBusy] = useState(false);

  const q = search.trim().toLowerCase();
  const filtered = props.users.filter((u) => {
    if (statusFilter !== "all" && u.status !== statusFilter) return false;
    if (q && !u.name.toLowerCase().includes(q)) return false;
    return true;
  });

  const allChecked = filtered.length > 0 && filtered.every((u) => selected.has(u.id));

  function toggleAll() {
    if (allChecked) {
      setSelected(new Set());
    } else {
      setSelected(new Set(filtered.map((u) => u.id)));
    }
  }

  function toggleOne(uid: string) {
    setSelected((prev) => {
      const next = new Set(prev);
      if (next.has(uid)) next.delete(uid);
      else next.add(uid);
      return next;
    });
  }

  async function runBulk(action: "enable" | "disable" | "reset_traffic" | "delete") {
    if (!selected.size) return;
    setBusy(true);
    try {
      const res = await api<{ affected: number }>("./api/users/bulk", {
        method: "POST",
        body: { action, user_ids: Array.from(selected) },
      });
      setSelected(new Set());
      props.toast(`Обновлено: ${res.affected}`);
      props.onChanged();
    } catch (err) {
      props.toast(err instanceof Error ? err.message : "Ошибка операции");
    } finally {
      setBusy(false);
    }
  }

  async function createUser(ev: Event) {
    ev.preventDefault();
    setCreateErr("");
    setBusy(true);
    try {
      const expiresAt = newExpiry ? Math.floor(new Date(`${newExpiry}T23:59:59Z`).getTime() / 1000) : null;
      const created = await api<UserRecord>("./api/users", {
        method: "POST",
        body: {
          name: newName.trim(),
          quota_bytes: Math.max(0, Number(newQuotaGb) || 0) * 1024 ** 3,
          expires_at: expiresAt,
          hwid_limit: Math.max(0, Number(newHwid) || 0),
        },
      });
      setShowCreate(false);
      setNewName("");
      setNewQuotaGb("0");
      setNewExpiry("");
      setNewHwid("0");
      props.toast("Пользователь создан");
      props.onChanged();
      props.onOpenUser(created.id);
    } catch (err) {
      setCreateErr(err instanceof Error ? err.message : "Ошибка создания");
    } finally {
      setBusy(false);
    }
  }

  return (
    <div>
      <div class="page-head">
        <div>
          <h1 class="page-title">Пользователи</h1>
          <p class="page-sub">Одна подписка Hydra JWE на клиента для всех разрешённых протоколов.</p>
        </div>
        <button type="button" class="btn btn-primary" onClick={() => setShowCreate(true)}>
          + Новый пользователь
        </button>
      </div>

      <div class="card">
        <div class="toolbar">
          <div class="inline-row" style="flex:1;min-width:220px;max-width:360px">
            <input
              class="input"
              placeholder="Поиск по имени..."
              value={search}
              onInput={(e) => setSearch((e.target as HTMLInputElement).value)}
            />
          </div>
          <div class="chip-row">
            {[
              { id: "all", label: `Все (${props.users.length})` },
              { id: "active", label: "Активные" },
              { id: "disabled", label: "Выкл" },
              { id: "expired", label: "Истекли" },
              { id: "quota_exceeded", label: "Лимит" },
            ].map((item) => (
              <button
                key={item.id}
                type="button"
                class={`chip ${statusFilter === item.id ? "active" : ""}`}
                onClick={() => setStatusFilter(item.id)}
              >
                {item.label}
              </button>
            ))}
          </div>
        </div>

        {selected.size > 0 && (
          <div class="bulk-bar">
            <span class="mono" style="font-size:12px">
              Выбрано: <strong>{selected.size}</strong>
            </span>
            <div class="inline-row" style="flex-wrap:wrap">
              <button type="button" class="btn btn-sm" disabled={busy} onClick={() => void runBulk("enable")}>
                Включить
              </button>
              <button type="button" class="btn btn-sm" disabled={busy} onClick={() => void runBulk("disable")}>
                Отключить
              </button>
              <button type="button" class="btn btn-sm" disabled={busy} onClick={() => void runBulk("reset_traffic")}>
                Сброс трафика
              </button>
              <button type="button" class="btn btn-sm btn-danger" disabled={busy} onClick={() => void runBulk("delete")}>
                Удалить
              </button>
            </div>
          </div>
        )}

        <div class="table-wrap">
          <table class="tbl">
            <thead>
              <tr>
                <th style="width:42px">
                  <input type="checkbox" checked={allChecked} onChange={toggleAll} />
                </th>
                <th>Имя</th>
                <th>Статус</th>
                <th>Трафик / квота</th>
                <th>Устройства</th>
                <th>Истекает</th>
              </tr>
            </thead>
            <tbody>
              {filtered.map((u) => {
                const st = STATUS_BADGE[u.status] || { cls: "", label: u.status };
                const isSel = selected.has(u.id);
                return (
                  <tr key={u.id} class={`row-click ${isSel ? "selected" : ""}`}>
                    <td onClick={(e) => e.stopPropagation()}>
                      <input type="checkbox" checked={isSel} onChange={() => toggleOne(u.id)} />
                    </td>
                    <td onClick={() => props.onOpenUser(u.id)}>
                      <strong>{u.name}</strong>
                    </td>
                    <td onClick={() => props.onOpenUser(u.id)}>
                      <span class={`badge ${st.cls}`}>{st.label}</span>
                    </td>
                    <td class="num" onClick={() => props.onOpenUser(u.id)}>
                      {fmtBytes(u.used_bytes)}
                      <span class="muted"> / {u.quota_bytes > 0 ? fmtBytes(u.quota_bytes) : "∞"}</span>
                    </td>
                    <td class="num" onClick={() => props.onOpenUser(u.id)}>
                      {u.device_count} / {u.hwid_limit > 0 ? u.hwid_limit : "∞"}
                    </td>
                    <td class="num muted" onClick={() => props.onOpenUser(u.id)}>
                      {u.expires_at ? fmtTs(u.expires_at) : "бессрочно"}
                    </td>
                  </tr>
                );
              })}
              {filtered.length === 0 && (
                <tr>
                  <td colSpan={6} class="muted" style="text-align:center;padding:24px">
                    Пользователи не найдены
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </div>

      {showCreate && (
        <div class="backdrop center" onClick={() => setShowCreate(false)}>
          <div class="modal sm" onClick={(e) => e.stopPropagation()}>
            <div class="modal-head">
              <div class="card-title">Новый пользователь</div>
              <button type="button" class="btn btn-sm btn-ghost" onClick={() => setShowCreate(false)}>
                ✕
              </button>
            </div>
            <form onSubmit={createUser}>
              <div class="modal-body">
                {createErr && <div class="login-err">{createErr}</div>}
                <div class="field">
                  <label for="u-name">Имя</label>
                  <input
                    id="u-name"
                    class="input"
                    required
                    autoFocus
                    value={newName}
                    onInput={(e) => setNewName((e.target as HTMLInputElement).value)}
                    placeholder="alice"
                  />
                </div>
                <div class="form-2">
                  <div class="field">
                    <label for="u-quota">Квота (ГБ, 0 = ∞)</label>
                    <input
                      id="u-quota"
                      class="input num"
                      type="number"
                      min="0"
                      value={newQuotaGb}
                      onInput={(e) => setNewQuotaGb((e.target as HTMLInputElement).value)}
                    />
                  </div>
                  <div class="field">
                    <label for="u-hwid">Лимит устройств</label>
                    <input
                      id="u-hwid"
                      class="input num"
                      type="number"
                      min="0"
                      value={newHwid}
                      onInput={(e) => setNewHwid((e.target as HTMLInputElement).value)}
                    />
                  </div>
                </div>
                <div class="field">
                  <label for="u-exp">Истекает (опционально)</label>
                  <input
                    id="u-exp"
                    class="input"
                    type="date"
                    value={newExpiry}
                    onInput={(e) => setNewExpiry((e.target as HTMLInputElement).value)}
                  />
                </div>
              </div>
              <div class="modal-foot">
                <button type="button" class="btn" onClick={() => setShowCreate(false)}>
                  Отмена
                </button>
                <button type="submit" class="btn btn-primary" disabled={busy}>
                  {busy ? "Создание..." : "Создать"}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  );
}
