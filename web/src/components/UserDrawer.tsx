import { useEffect, useState } from "preact/hooks";
import { api, copyToClipboard, downloadTextFile, fmtBytes, fmtTs } from "../api";
import { QrCode } from "../qr";
import type { InboundRecord, SectionId, SystemTab, UserRecord } from "../types";

interface UserDrawerProps {
  userId: string;
  inbounds: InboundRecord[];
  privacy: boolean;
  onClose: () => void;
  onChanged: () => void;
  onNavigate: (sec: SectionId, tab?: SystemTab) => void;
  askConfirm: (cfg: { title: string; message: string; confirmLabel?: string; danger?: boolean; onConfirm: () => void | Promise<void> }) => void;
  toast: (msg: string) => void;
}

export function UserDrawer(props: UserDrawerProps) {
  const [tab, setTab] = useState<"sub" | "settings" | "protocols">("sub");
  const [user, setUser] = useState<UserRecord | null>(null);
  const [showExports, setShowExports] = useState(false);
  const [qrOpenKey, setQrOpenKey] = useState<string | null>(null);

  const [status, setStatus] = useState("active");
  const [quotaGb, setQuotaGb] = useState("0");
  const [hwidLimit, setHwidLimit] = useState("0");
  const [expiryDate, setExpiryDate] = useState("");
  const [disallowed, setDisallowed] = useState<Set<string>>(new Set());

  async function loadUser() {
    try {
      const data = await api<UserRecord>(`./api/users/${props.userId}`);
      setUser(data);
      setStatus(data.status);
      setQuotaGb(data.quota_bytes > 0 ? String(Math.round(data.quota_bytes / 1024 ** 3)) : "0");
      setHwidLimit(String(data.hwid_limit || 0));
      setExpiryDate(data.expires_at ? new Date(data.expires_at * 1000).toISOString().slice(0, 10) : "");
      setDisallowed(new Set(data.disallowed_inbound_ids || []));
    } catch (err) {
      props.toast(err instanceof Error ? err.message : "Ошибка загрузки");
    }
  }

  useEffect(() => {
    void loadUser();
  }, [props.userId]);

  async function saveSettings() {
    const expiresAt = expiryDate ? Math.floor(new Date(`${expiryDate}T23:59:59Z`).getTime() / 1000) : null;
    await api(`./api/users/${props.userId}`, {
      method: "PATCH",
      body: {
        status,
        quota_bytes: Math.max(0, Number(quotaGb) || 0) * 1024 ** 3,
        hwid_limit: Math.max(0, Number(hwidLimit) || 0),
        expires_at: expiresAt,
      },
    });
    props.toast("Настройки сохранены");
    await loadUser();
    props.onChanged();
  }

  async function saveProtocols() {
    await api(`./api/users/${props.userId}`, {
      method: "PATCH",
      body: { disallowed_inbound_ids: Array.from(disallowed) },
    });
    props.toast("Доступ к протоколам обновлён");
    await loadUser();
    props.onChanged();
  }

  async function resetTraffic() {
    await api(`./api/users/${props.userId}/reset-traffic`, { method: "POST", body: {} });
    props.toast("Трафик сброшен");
    await loadUser();
    props.onChanged();
  }

  function rotateJwe() {
    props.askConfirm({
      title: "Перевыпустить ключ подписки?",
      message: "Старая ссылка #hydra-key перестанет работать. Пользователю нужно будет передать новую ссылку.",
      confirmLabel: "Перевыпустить",
      danger: true,
      onConfirm: async () => {
        await api(`./api/users/${props.userId}/rotate-jwe`, { method: "POST", body: {} });
        props.toast("Ключ подписки перевыпущен");
        await loadUser();
        props.onChanged();
      },
    });
  }

  async function removeDevice(hwidHash: string) {
    await api(`./api/users/${props.userId}/devices/${encodeURIComponent(hwidHash)}`, { method: "DELETE" });
    props.toast("Устройство отвязано");
    await loadUser();
    props.onChanged();
  }

  function deleteUser() {
    props.askConfirm({
      title: "Удалить пользователя?",
      message: `Пользователь «${user?.name || props.userId}» будет отключён и удалён безвозвратно.`,
      confirmLabel: "Удалить",
      danger: true,
      onConfirm: async () => {
        await api(`./api/users/${props.userId}`, { method: "DELETE" });
        props.toast("Пользователь удалён");
        props.onChanged();
        props.onClose();
      },
    });
  }

  const portalUrl = user ? user.sub_url.split("#")[0] : "";
  const missingSubDomain = Boolean(user && user.sub_url.startsWith("/"));

  return (
    <div class="backdrop" onClick={props.onClose}>
      <aside class="drawer" onClick={(e) => e.stopPropagation()}>
        <div class="drawer-head">
          <div style="min-width:0">
            <div style="font-size:16px;font-weight:800" class="truncate">
              {user?.name || "Загрузка..."}
            </div>
            {user && (
              <div class="mono muted" style="font-size:11.5px">
                {fmtBytes(user.used_bytes)}
                {user.quota_bytes > 0 ? ` / ${fmtBytes(user.quota_bytes)}` : " / ∞"}
              </div>
            )}
          </div>
          <button type="button" class="btn btn-sm btn-ghost" onClick={props.onClose}>
            ✕
          </button>
        </div>

        <div class="drawer-tabs">
          <button type="button" class={`dtab ${tab === "sub" ? "active" : ""}`} onClick={() => setTab("sub")}>
            Подписка
          </button>
          <button type="button" class={`dtab ${tab === "settings" ? "active" : ""}`} onClick={() => setTab("settings")}>
            Настройки
          </button>
          <button type="button" class={`dtab ${tab === "protocols" ? "active" : ""}`} onClick={() => setTab("protocols")}>
            Протоколы
          </button>
        </div>

        <div class="drawer-body">
          {!user && <div class="muted">Загрузка...</div>}

          {user && tab === "sub" && (
            <div>
              {missingSubDomain && (
                <div class="note warn" style="display:flex;align-items:center;justify-content:space-between;gap:8px;flex-wrap:wrap">
                  <span>Не задан домен подписок — ссылка относительная.</span>
                  <button
                    type="button"
                    class="btn btn-sm"
                    onClick={() => {
                      props.onClose();
                      props.onNavigate("system", "subscriptions");
                    }}
                  >
                    Настроить домен →
                  </button>
                </div>
              )}

              <div style="text-align:center;margin-bottom:16px">
                <div class={props.privacy ? "priv-blur" : ""}>
                  <QrCode value={user.sub_url} size={172} />
                </div>
                <div class="mono muted" style="font-size:11.5px;margin-top:8px">
                  Единая ссылка для HydraBox и сторонних клиентов
                </div>
              </div>

              <div class="field">
                <label>Универсальная ссылка подписки</label>
                <div class="inline-row">
                  <input
                    class={`input mono ${props.privacy ? "priv-blur" : ""}`}
                    readOnly
                    value={user.sub_url}
                  />
                  <button
                    type="button"
                    class="btn btn-sm btn-ink"
                    onClick={async () => {
                      if (await copyToClipboard(user.sub_url)) props.toast("Ссылка скопирована");
                    }}
                  >
                    Копия
                  </button>
                </div>
              </div>

              <div class="inline-row mb-16">
                <a class="btn btn-sm" style="flex:1" href={portalUrl} target="_blank" rel="noreferrer">
                  Страница клиента ↗
                </a>
                <button type="button" class="btn btn-sm" onClick={rotateJwe}>
                  Новый ключ
                </button>
              </div>

              <button
                type="button"
                class="collapse-btn"
                onClick={() => setShowExports(!showExports)}
              >
                <span>Отдельные конфиги ({user.individual_configs?.length || 0})</span>
                <span>{showExports ? "−" : "+"}</span>
              </button>

              {showExports && (
                <div style="margin-top:10px;display:grid;gap:10px">
                  {(user.individual_configs || []).map((item) => {
                    const confRaw = typeof item.formats.conf === "string" ? item.formats.conf : "";
                    const qrCandidate =
                      typeof item.formats.uri === "string"
                        ? item.formats.uri
                        : typeof item.formats.vpn_uri === "string"
                          ? item.formats.vpn_uri
                          : typeof item.formats.wg_uri === "string"
                            ? item.formats.wg_uri
                            : "";
                    const isQrOpen = qrOpenKey === item.tag;
                    return (
                      <div key={item.tag} class="card">
                        <div class="card-head" style="padding:8px 12px">
                          <span class="mono" style="font-size:12px;font-weight:700">
                            {item.name}
                          </span>
                          <span class="badge">{item.kind}</span>
                        </div>
                        <div class="card-body" style="padding:10px 12px">
                          <div style="display:flex;flex-wrap:wrap;gap:6px">
                            {confRaw && (
                              <button
                                type="button"
                                class="btn btn-sm btn-ink"
                                onClick={() => {
                                  const safeTag = item.tag.replace(/[^A-Za-z0-9._-]+/g, "-") || "hydra-awg";
                                  downloadTextFile(`${safeTag}.conf`, confRaw);
                                  props.toast("Файл .conf скачан");
                                }}
                              >
                                Скачать .conf
                              </button>
                            )}
                            {Object.entries(item.formats).map(([fmtKey, fmtVal]) => {
                              const text = typeof fmtVal === "string" ? fmtVal : JSON.stringify(fmtVal, null, 2);
                              return (
                                <button
                                  key={fmtKey}
                                  type="button"
                                  class="btn btn-sm"
                                  onClick={async () => {
                                    if (await copyToClipboard(text)) props.toast(`${fmtKey} скопирован`);
                                  }}
                                >
                                  Копия {fmtKey}
                                </button>
                              );
                            })}
                            {qrCandidate && (
                              <button
                                type="button"
                                class={`btn btn-sm ${isQrOpen ? "btn-active" : ""}`}
                                onClick={() => setQrOpenKey(isQrOpen ? null : item.tag)}
                              >
                                QR
                              </button>
                            )}
                          </div>
                          {isQrOpen && qrCandidate && (
                            <div style="text-align:center;margin-top:10px">
                              <div class={props.privacy ? "priv-blur" : ""}>
                                <QrCode value={qrCandidate} size={156} />
                              </div>
                            </div>
                          )}
                        </div>
                      </div>
                    );
                  })}
                  {!(user.individual_configs || []).length && (
                    <div class="muted" style="font-size:12px">
                      Нет активных профилей
                    </div>
                  )}
                </div>
              )}
            </div>
          )}

          {user && tab === "settings" && (
            <div>
              <div class="form-2">
                <div class="field">
                  <label>Статус</label>
                  <select
                    class="select"
                    value={status}
                    onChange={(e) => setStatus((e.target as HTMLSelectElement).value)}
                  >
                    <option value="active">Активен</option>
                    <option value="disabled">Отключён</option>
                    <option value="expired">Истёк</option>
                    <option value="quota_exceeded">Лимит исчерпан</option>
                  </select>
                </div>
                <div class="field">
                  <label>Лимит устройств (HWID)</label>
                  <input
                    class="input num"
                    type="number"
                    min={0}
                    value={hwidLimit}
                    onInput={(e) => setHwidLimit((e.target as HTMLInputElement).value)}
                  />
                </div>
              </div>
              <div class="form-2">
                <div class="field">
                  <label>Квота (ГБ, 0 = безлимит)</label>
                  <input
                    class="input num"
                    type="number"
                    min={0}
                    value={quotaGb}
                    onInput={(e) => setQuotaGb((e.target as HTMLInputElement).value)}
                  />
                </div>
                <div class="field">
                  <label>Действует до</label>
                  <input
                    class="input mono"
                    type="date"
                    value={expiryDate}
                    onInput={(e) => setExpiryDate((e.target as HTMLInputElement).value)}
                  />
                </div>
              </div>

              <div class="inline-row mb-16">
                <button type="button" class="btn btn-primary" style="flex:1" onClick={saveSettings}>
                  Сохранить настройки
                </button>
                <button type="button" class="btn" onClick={resetTraffic}>
                  Сброс трафика
                </button>
              </div>

              <div class="card">
                <div class="card-head" style="padding:10px 14px">
                  <span class="card-title">Устройства ({user.devices?.length || 0})</span>
                </div>
                <div class="card-body" style="padding:10px 14px">
                  {(user.devices || []).map((dev) => (
                    <div key={dev.hwid_hash} class="kv">
                      <div style="min-width:0">
                        <div style="font-size:12.5px;font-weight:600" class="truncate">
                          {dev.model || dev.app || dev.hwid_hash.slice(0, 12)}
                        </div>
                        <div class="mono muted" style="font-size:11px">
                          {props.privacy ? "•••" : dev.ip} · {fmtTs(dev.last_seen_at)}
                        </div>
                      </div>
                      <button
                        type="button"
                        class="btn btn-sm btn-danger"
                        onClick={() => removeDevice(dev.hwid_hash)}
                      >
                        Сброс
                      </button>
                    </div>
                  ))}
                  {!(user.devices || []).length && (
                    <div class="muted" style="font-size:12px">
                      Устройства ещё не привязаны
                    </div>
                  )}
                </div>
              </div>
            </div>
          )}

          {user && tab === "protocols" && (
            <div>
              <div class="note">
                Снимите галочку, чтобы скрыть конкретный инбаунд из подписки и отключить доступ пользователю.
              </div>
              {props.inbounds.map((ib) => {
                const allowed = !disallowed.has(ib.id);
                return (
                  <div key={ib.id} class="chk-row">
                    <label class="chk-label">
                      <input
                        type="checkbox"
                        checked={allowed}
                        onChange={(e) => {
                          const next = new Set(disallowed);
                          if ((e.target as HTMLInputElement).checked) next.delete(ib.id);
                          else next.add(ib.id);
                          setDisallowed(next);
                        }}
                      />
                      <span>
                        <strong>{ib.name}</strong> <span class="badge">{ib.protocol}</span>
                      </span>
                    </label>
                    <span class="mono muted" style="font-size:11.5px">
                      :{ib.listen_port}
                    </span>
                  </div>
                );
              })}
              <button type="button" class="btn btn-primary mt-12" style="width:100%" onClick={saveProtocols}>
                Сохранить доступ
              </button>
            </div>
          )}
        </div>

        <div class="drawer-foot">
          <button type="button" class="btn btn-danger btn-sm" onClick={deleteUser}>
            Удалить
          </button>
          <button type="button" class="btn btn-sm" onClick={props.onClose}>
            Закрыть
          </button>
        </div>
      </aside>
    </div>
  );
}
