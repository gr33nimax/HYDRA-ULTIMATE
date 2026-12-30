import { useEffect, useState } from "preact/hooks";
import { api, copyToClipboard, fmtBytes, fmtTs } from "../api";
import { QrCode } from "../qr";
import type { DecoyTheme, DiagnosticsResponse, SecurityBan, SystemTab } from "../types";

interface SystemViewProps {
  tab: SystemTab;
  onSelectTab: (t: SystemTab) => void;
  onPendingChange: () => void;
  askConfirm: (cfg: { title: string; message: string; confirmLabel?: string; danger?: boolean; onConfirm: () => void | Promise<void> }) => void;
  toast: (msg: string) => void;
}

const TABS: Array<{ id: SystemTab; label: string }> = [
  { id: "security", label: "Безопасность" },
  { id: "telegram", label: "Telegram" },
  { id: "subscriptions", label: "Подписки и декои" },
  { id: "logs", label: "Логи и бэкапы" },
  { id: "diagnostics", label: "Диагностика" },
  { id: "panel", label: "Панель и 2FA" },
];

export function SystemView(props: SystemViewProps) {
  const { tab } = props;

  // Security
  const [secSettings, setSecSettings] = useState({
    ssh_port: 22,
    auto_ban_decoy: true,
    ban_ttl_sec: 86400,
    whitelist_cidrs: "",
  });
  const [bans, setBans] = useState<SecurityBan[]>([]);
  const [fail2ban, setFail2ban] = useState<Record<string, unknown>>({});
  const [banInput, setBanInput] = useState("");
  const [banKind, setBanKind] = useState<"ip" | "asn">("ip");
  const [banReason, setBanReason] = useState("");

  // Telegram
  const [tg, setTg] = useState({
    enabled: false,
    bot_token: "",
    admin_chat_ids: "",
    expiry: true,
    quota: true,
    bans: true,
    node_down: true,
  });

  // Subscriptions
  const [subCfg, setSubCfg] = useState({ domain: "", profile_title: "HYDRA", update_interval_hours: 12 });
  const [themes, setThemes] = useState<DecoyTheme[]>([]);

  // Logs & backups
  const [logs, setLogs] = useState<Array<{ ts: number; level: string; source: string; message: string }>>([]);
  const [logFilter, setLogFilter] = useState("");
  const [logQuery, setLogQuery] = useState("");
  const [backups, setBackups] = useState<Array<{ id: string; size_bytes: number; mtime: number }>>([]);

  // Diagnostics
  const [diag, setDiag] = useState<DiagnosticsResponse | null>(null);
  const [probeWarp, setProbeWarp] = useState(false);

  // Panel & 2FA
  const [panelCfg, setPanelCfg] = useState({ domain: "", secret_path: "", prev_secret_path: "", totp_enabled: false });
  const [rotatedNote, setRotatedNote] = useState<string | null>(null);
  const [curPw, setCurPw] = useState("");
  const [newPw, setNewPw] = useState("");
  const [totpBegin, setTotpBegin] = useState<{ secret: string; uri: string } | null>(null);
  const [totpCode, setTotpCode] = useState("");
  const [totpDisablePw, setTotpDisablePw] = useState("");

  async function loadSecurity() {
    const res = await api<{
      settings: Record<string, unknown>;
      bans: SecurityBan[];
      fail2ban: Record<string, unknown>;
    }>("./api/system/security");
    const s = res.settings || {};
    setSecSettings({
      ssh_port: Number(s.ssh_port || 22),
      auto_ban_decoy: s.auto_ban_decoy !== false,
      ban_ttl_sec: Number(s.ban_ttl_sec ?? 86400),
      whitelist_cidrs: Array.isArray(s.whitelist_cidrs) ? s.whitelist_cidrs.join(", ") : "",
    });
    setBans(res.bans || []);
    setFail2ban(res.fail2ban || {});
  }

  async function loadTelegram() {
    const res = await api<{
      enabled: boolean;
      bot_token: string;
      admin_chat_ids: string[];
      notifications: Record<string, boolean>;
    }>("./api/system/telegram");
    setTg({
      enabled: res.enabled,
      bot_token: res.bot_token || "",
      admin_chat_ids: (res.admin_chat_ids || []).join(", "),
      expiry: res.notifications?.expiry !== false,
      quota: res.notifications?.quota !== false,
      bans: res.notifications?.bans !== false,
      node_down: res.notifications?.node_down !== false,
    });
  }

  async function loadSubs() {
    const res = await api<{ settings: Record<string, unknown>; decoy_themes: DecoyTheme[] }>(
      "./api/system/subscriptions",
    );
    const s = res.settings || {};
    setSubCfg({
      domain: String(s.domain || ""),
      profile_title: String(s.profile_title || "HYDRA"),
      update_interval_hours: Number(s.update_interval_hours || 12),
    });
    setThemes(res.decoy_themes || []);
  }

  async function loadLogsAndBackups() {
    const [lRes, bRes] = await Promise.all([
      api<{ entries: Array<{ ts: number; level: string; source: string; message: string }> }>(
        `./api/system/logs?filter=${encodeURIComponent(logFilter)}&q=${encodeURIComponent(logQuery)}`,
      ),
      api<{ backups: Array<{ id: string; size_bytes: number; mtime: number }> }>("./api/system/backups"),
    ]);
    setLogs(lRes.entries || []);
    setBackups(bRes.backups || []);
  }

  async function loadPanel() {
    const res = await api<{ domain: string; secret_path: string; prev_secret_path?: string; totp_enabled: boolean }>("./api/system/panel");
    setPanelCfg({
      domain: res.domain,
      secret_path: res.secret_path,
      prev_secret_path: res.prev_secret_path || "",
      totp_enabled: res.totp_enabled,
    });
  }

  useEffect(() => {
    if (tab === "security") void loadSecurity();
    else if (tab === "telegram") void loadTelegram();
    else if (tab === "subscriptions") void loadSubs();
    else if (tab === "logs") void loadLogsAndBackups();
    else if (tab === "panel") void loadPanel();
  }, [tab]);

  async function saveSecurity(ev: Event) {
    ev.preventDefault();
    await api("./api/system/security", {
      method: "PUT",
      body: {
        ssh_port: Number(secSettings.ssh_port) || 22,
        auto_ban_decoy: secSettings.auto_ban_decoy,
        ban_ttl_sec: Math.max(0, Number(secSettings.ban_ttl_sec) || 0),
        whitelist_cidrs: secSettings.whitelist_cidrs
          .split(",")
          .map((x) => x.trim())
          .filter(Boolean),
      },
    });
    props.toast("Настройки безопасности сохранены");
    props.onPendingChange();
    await loadSecurity();
  }

  async function addBan(ev: Event) {
    ev.preventDefault();
    if (!banInput.trim()) return;
    try {
      await api("./api/system/bans", {
        method: "POST",
        body:
          banKind === "asn"
            ? { asn: banInput.trim(), reason: banReason.trim() }
            : { ip_cidr: banInput.trim(), reason: banReason.trim() },
      });
      setBanInput("");
      setBanReason("");
      props.toast("Блокировка добавлена");
      await loadSecurity();
    } catch (err) {
      props.toast(err instanceof Error ? err.message : "Ошибка бана");
    }
  }

  async function unban(cidr: string) {
    await api(`./api/system/bans/${encodeURIComponent(cidr)}`, { method: "DELETE" });
    props.toast("Бан снят");
    await loadSecurity();
  }

  async function saveTelegram(ev: Event) {
    ev.preventDefault();
    await api("./api/system/telegram", {
      method: "PUT",
      body: {
        enabled: tg.enabled,
        bot_token: tg.bot_token.trim(),
        admin_chat_ids: tg.admin_chat_ids
          .split(",")
          .map((x) => x.trim())
          .filter(Boolean),
        notifications: {
          expiry: tg.expiry,
          quota: tg.quota,
          bans: tg.bans,
          node_down: tg.node_down,
        },
      },
    });
    props.toast("Telegram-бот обновлён");
    await loadTelegram();
  }

  async function saveSubs(ev: Event) {
    ev.preventDefault();
    await api("./api/system/subscriptions", {
      method: "PUT",
      body: subCfg,
    });
    props.toast("Настройки подписок сохранены");
    props.onPendingChange();
    await loadSubs();
  }

  async function createBackup() {
    await api("./api/system/backups", { method: "POST", body: {} });
    props.toast("Бэкап создан");
    await loadLogsAndBackups();
  }

  function restoreBackup(id: string) {
    props.askConfirm({
      title: "Восстановить бэкап SQLite?",
      message: `Текущая база данных будет атомарно заменена снимком «${id}». Все изменения после этого снимка будут потеряны.`,
      confirmLabel: "Восстановить",
      danger: true,
      onConfirm: async () => {
        try {
          await api(`./api/system/backups/${encodeURIComponent(id)}/restore`, { method: "POST", body: {} });
          props.toast(`Восстановлено: ${id}`);
          await loadLogsAndBackups();
        } catch (err) {
          props.toast(err instanceof Error ? err.message : "Ошибка восстановления");
        }
      },
    });
  }

  async function runDiag() {
    const res = await api<DiagnosticsResponse>(`./api/system/diagnostics?probe_warp=${probeWarp ? 1 : 0}`);
    setDiag(res);
  }

  async function savePanel(ev: Event) {
    ev.preventDefault();
    const prevPath = panelCfg.secret_path;
    const res = await api<{ domain: string; secret_path: string; prev_secret_path?: string; totp_enabled: boolean }>("./api/system/panel", {
      method: "PUT",
      body: { domain: panelCfg.domain.trim(), secret_path: panelCfg.secret_path.trim() },
    });
    setPanelCfg({
      domain: res.domain,
      secret_path: res.secret_path,
      prev_secret_path: res.prev_secret_path || "",
      totp_enabled: res.totp_enabled,
    });
    if (res.secret_path && res.secret_path !== prevPath) {
      setRotatedNote(res.secret_path);
      props.toast(`Новый путь сохранён: ${res.secret_path}`);
    } else {
      props.toast("Настройки панели сохранены");
    }
    props.onPendingChange();
  }

  async function rotatePath() {
    const prevPath = panelCfg.secret_path;
    const res = await api<{ domain: string; secret_path: string; prev_secret_path?: string; totp_enabled: boolean }>("./api/system/panel", {
      method: "PUT",
      body: { rotate_secret_path: true },
    });
    setPanelCfg({
      domain: res.domain,
      secret_path: res.secret_path,
      prev_secret_path: res.prev_secret_path || "",
      totp_enabled: res.totp_enabled,
    });
    if (res.secret_path && res.secret_path !== prevPath) {
      setRotatedNote(res.secret_path);
      props.toast(`Новый путь: ${res.secret_path}`);
    }
    props.onPendingChange();
  }

  async function changePassword(ev: Event) {
    ev.preventDefault();
    try {
      await api("./api/auth/password", {
        method: "POST",
        body: { current_password: curPw, new_password: newPw },
      });
      setCurPw("");
      setNewPw("");
      props.toast("Пароль изменён");
    } catch (err) {
      props.toast(err instanceof Error ? err.message : "Ошибка смены пароля");
    }
  }

  async function startTotp() {
    const res = await api<{ secret: string; uri: string }>("./api/auth/totp", {
      method: "POST",
      body: { action: "begin" },
    });
    setTotpBegin(res);
    setTotpCode("");
  }

  async function confirmTotp(ev: Event) {
    ev.preventDefault();
    try {
      await api("./api/auth/totp", { method: "POST", body: { action: "confirm", code: totpCode } });
      setTotpBegin(null);
      setTotpCode("");
      props.toast("2FA (TOTP) включена");
      await loadPanel();
    } catch (err) {
      props.toast(err instanceof Error ? err.message : "Неверный код");
    }
  }

  async function disableTotp(ev: Event) {
    ev.preventDefault();
    try {
      await api("./api/auth/totp", {
        method: "POST",
        body: { action: "disable", password: totpDisablePw, code: totpCode },
      });
      setTotpDisablePw("");
      setTotpCode("");
      props.toast("2FA отключена");
      await loadPanel();
    } catch (err) {
      props.toast(err instanceof Error ? err.message : "Ошибка отключения 2FA");
    }
  }

  return (
    <div>
      <div class="page-head">
        <div>
          <h1 class="page-title">Система</h1>
          <p class="page-sub">Безопасность, Telegram, подписки, бэкапы, диагностика и доступ в панель.</p>
        </div>
      </div>

      <div class="subtabs">
        {TABS.map((t) => (
          <button
            key={t.id}
            type="button"
            class={`subtab ${tab === t.id ? "active" : ""}`}
            onClick={() => props.onSelectTab(t.id)}
          >
            {t.label}
          </button>
        ))}
      </div>

      {tab === "security" && (
        <div class="grid-even">
          <form class="card" onSubmit={saveSecurity}>
            <div class="card-head">
              <div class="card-title">Защита узла</div>
            </div>
            <div class="card-body">
              <div class="form-2">
                <div class="field">
                  <label>Порт SSH</label>
                  <input
                    class="input num"
                    type="number"
                    value={secSettings.ssh_port}
                    onInput={(e) => setSecSettings({ ...secSettings, ssh_port: Number((e.target as HTMLInputElement).value) })}
                  />
                </div>
                <div class="field">
                  <label>TTL бана (сек, 0 = вечно)</label>
                  <input
                    class="input num"
                    type="number"
                    value={secSettings.ban_ttl_sec}
                    onInput={(e) => setSecSettings({ ...secSettings, ban_ttl_sec: Number((e.target as HTMLInputElement).value) })}
                  />
                </div>
              </div>
              <div class="field">
                <label>Белый список CIDR (через запятую)</label>
                <input
                  class="input mono"
                  value={secSettings.whitelist_cidrs}
                  placeholder="10.0.0.0/8, 192.168.1.0/24"
                  onInput={(e) => setSecSettings({ ...secSettings, whitelist_cidrs: (e.target as HTMLInputElement).value })}
                />
              </div>
              <div class="chk-row" style="margin:0">
                <label class="chk-label">
                  <input
                    type="checkbox"
                    checked={secSettings.auto_ban_decoy}
                    onChange={(e) => setSecSettings({ ...secSettings, auto_ban_decoy: (e.target as HTMLInputElement).checked })}
                  />
                  Автобан сканеров с decoy-сайтов
                </label>
              </div>
              <div class="mt-12 note" style="margin-bottom:0">
                fail2ban: <strong>{String(fail2ban.active ? "active" : fail2ban.installed ? "inactive" : "не установлен")}</strong>
              </div>
            </div>
            <div class="card-foot">
              <span />
              <button type="submit" class="btn btn-primary btn-sm">
                Сохранить
              </button>
            </div>
          </form>

          <div class="card">
            <div class="card-head">
              <div class="card-title">Бан IP / CIDR / ASN ({bans.length})</div>
            </div>
            <div class="card-body">
              <form class="inline-row mb-16" style="flex-wrap:wrap" onSubmit={addBan}>
                <select
                  class="select select-sm"
                  value={banKind}
                  onChange={(e) => setBanKind((e.target as HTMLSelectElement).value as "ip" | "asn")}
                >
                  <option value="ip">IP/CIDR</option>
                  <option value="asn">ASN</option>
                </select>
                <input
                  class="input mono"
                  style="min-width:130px"
                  placeholder={banKind === "asn" ? "AS12345" : "203.0.113.5/32"}
                  value={banInput}
                  onInput={(e) => setBanInput((e.target as HTMLInputElement).value)}
                />
                <input
                  class="input"
                  style="min-width:110px"
                  placeholder="Причина"
                  value={banReason}
                  onInput={(e) => setBanReason((e.target as HTMLInputElement).value)}
                />
                <button type="submit" class="btn btn-danger btn-sm">
                  Забанить
                </button>
              </form>
              <div class="table-wrap">
                <table class="tbl compact">
                  <thead>
                    <tr>
                      <th>IP/CIDR</th>
                      <th>Источник</th>
                      <th class="right">Действие</th>
                    </tr>
                  </thead>
                  <tbody>
                    {bans.map((b) => (
                      <tr key={b.ip_cidr}>
                        <td class="mono">{b.ip_cidr}</td>
                        <td>
                          <span class="badge">{b.source}</span>
                        </td>
                        <td class="right">
                          <button type="button" class="btn btn-sm" onClick={() => void unban(b.ip_cidr)}>
                            Снять
                          </button>
                        </td>
                      </tr>
                    ))}
                    {bans.length === 0 && (
                      <tr>
                        <td colSpan={3} class="muted" style="text-align:center;padding:16px">
                          Активных банов нет
                        </td>
                      </tr>
                    )}
                  </tbody>
                </table>
              </div>
            </div>
          </div>
        </div>
      )}

      {tab === "telegram" && (
        <form class="card" onSubmit={saveTelegram}>
          <div class="card-head">
            <div class="card-title">Telegram-бот</div>
            <label class="switch">
              <input
                type="checkbox"
                checked={tg.enabled}
                onChange={(e) => setTg({ ...tg, enabled: (e.target as HTMLInputElement).checked })}
              />
              <span class="sw-track" />
              <span>{tg.enabled ? "Включён" : "Выключен"}</span>
            </label>
          </div>
          <div class="card-body">
            <div class="form-2">
              <div class="field">
                <label>Bot token (*** = без изменений)</label>
                <input
                  class="input mono"
                  value={tg.bot_token}
                  placeholder="123456:ABC..."
                  onInput={(e) => setTg({ ...tg, bot_token: (e.target as HTMLInputElement).value })}
                />
              </div>
              <div class="field">
                <label>Admin chat ID (через запятую)</label>
                <input
                  class="input mono"
                  value={tg.admin_chat_ids}
                  placeholder="123456789"
                  onInput={(e) => setTg({ ...tg, admin_chat_ids: (e.target as HTMLInputElement).value })}
                />
              </div>
            </div>
            <div class="form-2">
              {(
                [
                  ["expiry", "Истечение подписок"],
                  ["quota", "Превышение квот"],
                  ["bans", "Новые блокировки"],
                  ["node_down", "Падение серверов"],
                ] as const
              ).map(([k, lbl]) => (
                <div key={k} class="chk-row" style="margin:0">
                  <label class="chk-label">
                    <input
                      type="checkbox"
                      checked={tg[k]}
                      onChange={(e) => setTg({ ...tg, [k]: (e.target as HTMLInputElement).checked })}
                    />
                    {lbl}
                  </label>
                </div>
              ))}
            </div>
          </div>
          <div class="card-foot">
            <span />
            <button type="submit" class="btn btn-primary btn-sm">
              Сохранить
            </button>
          </div>
        </form>
      )}

      {tab === "subscriptions" && (
        <div class="grid-even">
          <form class="card" onSubmit={saveSubs}>
            <div class="card-head">
              <div class="card-title">Подписки (Hydra JWE)</div>
            </div>
            <div class="card-body">
              <div class="field">
                <label>Домен подписок</label>
                <input
                  class="input mono"
                  value={subCfg.domain}
                  placeholder="sub.example.com"
                  onInput={(e) => setSubCfg({ ...subCfg, domain: (e.target as HTMLInputElement).value })}
                />
              </div>
              <div class="form-2">
                <div class="field">
                  <label>Название профиля</label>
                  <input
                    class="input"
                    value={subCfg.profile_title}
                    onInput={(e) => setSubCfg({ ...subCfg, profile_title: (e.target as HTMLInputElement).value })}
                  />
                </div>
                <div class="field">
                  <label>Интервал обновления (ч)</label>
                  <input
                    class="input num"
                    type="number"
                    min="1"
                    max="168"
                    value={subCfg.update_interval_hours}
                    onInput={(e) =>
                      setSubCfg({ ...subCfg, update_interval_hours: Number((e.target as HTMLInputElement).value) })
                    }
                  />
                </div>
              </div>
            </div>
            <div class="card-foot">
              <span class="muted" style="font-size:12px">Одна ссылка `#hydra-key=...` по умолчанию</span>
              <button type="submit" class="btn btn-primary btn-sm">
                Сохранить
              </button>
            </div>
          </form>

          <div class="card">
            <div class="card-head">
              <div class="card-title">Каталог декоев ({themes.length})</div>
            </div>
            <div class="card-body" style="max-height:320px;overflow-y:auto">
              {themes.map((th) => (
                <div key={th.name} class="kv">
                  <div>
                    <strong>{th.label || th.name}</strong>
                    <div class="muted" style="font-size:12px">{th.description}</div>
                  </div>
                  <span class="badge mono">{th.name}</span>
                </div>
              ))}
            </div>
          </div>
        </div>
      )}

      {tab === "logs" && (
        <div class="grid-even">
          <div class="card">
            <div class="card-head">
              <div class="card-title">Журнал событий</div>
              <div class="inline-row">
                <select
                  class="select select-sm"
                  value={logFilter}
                  onChange={(e) => setLogFilter((e.target as HTMLSelectElement).value)}
                >
                  <option value="">Все</option>
                  <option value="err">ERR</option>
                  <option value="warn">WARN</option>
                  <option value="apply">apply</option>
                </select>
                <input
                  class="input"
                  style="height:30px;width:130px"
                  placeholder="Поиск..."
                  value={logQuery}
                  onInput={(e) => setLogQuery((e.target as HTMLInputElement).value)}
                />
                <button type="button" class="btn btn-sm" onClick={() => void loadLogsAndBackups()}>
                  Обновить
                </button>
              </div>
            </div>
            <div class="card-body">
              <div class="log-box">
                {logs.map((l, i) => (
                  <div key={i} class="log-line">
                    <span class="dim">{fmtTs(l.ts).slice(6)}</span>
                    <span class={l.level === "ERR" ? "err-c" : l.level === "WARN" ? "warn-c" : "ok-c"}>{l.level}</span>
                    <span class="log-src muted truncate">{l.source}</span>
                    <span>{l.message}</span>
                  </div>
                ))}
                {logs.length === 0 && <div class="muted">Записей нет</div>}
              </div>
            </div>
          </div>

          <div class="card">
            <div class="card-head">
              <div class="card-title">Бэкапы SQLite ({backups.length})</div>
              <button type="button" class="btn btn-sm btn-primary" onClick={() => void createBackup()}>
                Создать бэкап
              </button>
            </div>
            <div class="table-wrap">
              <table class="tbl compact">
                <thead>
                  <tr>
                    <th>Файл</th>
                    <th>Размер</th>
                    <th class="right">Действие</th>
                  </tr>
                </thead>
                <tbody>
                  {backups.map((b) => (
                    <tr key={b.id}>
                      <td class="mono">{b.id}</td>
                      <td class="num muted">{fmtBytes(b.size_bytes)}</td>
                      <td class="right">
                        <button type="button" class="btn btn-sm" onClick={() => void restoreBackup(b.id)}>
                          Восстановить
                        </button>
                      </td>
                    </tr>
                  ))}
                  {backups.length === 0 && (
                    <tr>
                      <td colSpan={3} class="muted" style="text-align:center;padding:18px">
                        Бэкапов пока нет
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      )}

      {tab === "diagnostics" && (
        <div class="card">
          <div class="card-head">
            <div class="card-title">Диагностика системы</div>
            <div class="inline-row">
              <label class="chk-label" style="font-size:12px">
                <input type="checkbox" checked={probeWarp} onChange={(e) => setProbeWarp((e.target as HTMLInputElement).checked)} />
                Проверить WARP
              </label>
              <button type="button" class="btn btn-sm btn-primary" onClick={() => void runDiag()}>
                Запустить проверку
              </button>
            </div>
          </div>
          <div class="card-body">
            {diag ? (
              <div>
                <div class="mb-16 inline-row">
                  <span class={`badge ${diag.status === "ok" ? "ok" : diag.status === "warn" ? "warn" : "err"}`}>
                    Статус: {diag.status}
                  </span>
                  <span class="mono muted" style="font-size:12px">{fmtTs(diag.timestamp)}</span>
                </div>
                {diag.checks.map((c) => (
                  <div key={c.name} class="card mb-16" style="box-shadow:none">
                    <div class="card-head">
                      <span class="mono" style="font-weight:700">{c.name}</span>
                      <span class={`badge ${c.status === "ok" ? "ok" : c.status === "warn" ? "warn" : c.status === "fail" ? "err" : ""}`}>
                        {c.status}
                      </span>
                    </div>
                    <div class="card-body">
                      <div style="margin-bottom:8px">{c.summary}</div>
                      {Object.keys(c.details || {}).length > 0 && (
                        <pre class="code" style="max-height:140px">{JSON.stringify(c.details, null, 2)}</pre>
                      )}
                    </div>
                  </div>
                ))}
              </div>
            ) : (
              <div class="note" style="margin:0">Нажмите «Запустить проверку» для комплексной проверки ядра, сертификатов и портов.</div>
            )}
          </div>
        </div>
      )}

      {tab === "panel" && (
        <div class="grid-even">
          <form class="card" onSubmit={savePanel}>
            <div class="card-head">
              <div class="card-title">Адрес и секретный путь</div>
            </div>
            <div class="card-body">
              <div class="field">
                <label>Домен панели</label>
                <input
                  class="input mono"
                  value={panelCfg.domain}
                  placeholder="panel.example.com"
                  onInput={(e) => setPanelCfg({ ...panelCfg, domain: (e.target as HTMLInputElement).value })}
                />
              </div>
              <div class="field">
                <label>Секретный путь</label>
                <div class="inline-row">
                  <input
                    class="input mono"
                    value={panelCfg.secret_path}
                    onInput={(e) => setPanelCfg({ ...panelCfg, secret_path: (e.target as HTMLInputElement).value })}
                  />
                  <button
                    type="button"
                    class="btn btn-sm"
                    onClick={async () => {
                      if (await copyToClipboard(panelCfg.secret_path)) props.toast("Путь скопирован");
                    }}
                  >
                    Копировать
                  </button>
                </div>
              </div>
              {(rotatedNote || panelCfg.prev_secret_path) && (
                <div class="note warn" style="margin-bottom:0">
                  <div style="margin-bottom:6px">
                    Старый путь <code>{panelCfg.prev_secret_path || "текущий"}</code> останется доступным до завершения «Применить».
                    После применения откроется только новый путь:
                  </div>
                  <div class="inline-row" style="flex-wrap:wrap">
                    <code class="mono">{rotatedNote || panelCfg.secret_path}/</code>
                    <a class="btn btn-sm btn-ink" href={`${(rotatedNote || panelCfg.secret_path).replace(/\/+$/, "")}/`}>
                      Перейти на новый путь →
                    </a>
                  </div>
                </div>
              )}
            </div>
            <div class="card-foot">
              <button type="button" class="btn btn-sm" onClick={() => void rotatePath()}>
                Ротировать путь
              </button>
              <button type="submit" class="btn btn-sm btn-primary">
                Сохранить
              </button>
            </div>
          </form>

          <div class="card">
            <div class="card-head">
              <div class="card-title">Пароль и 2FA (TOTP)</div>
              <span class={`badge ${panelCfg.totp_enabled ? "ok" : ""}`}>
                2FA {panelCfg.totp_enabled ? "вкл" : "выкл"}
              </span>
            </div>
            <div class="card-body">
              <form class="mb-16" onSubmit={changePassword}>
                <div class="form-2">
                  <div class="field">
                    <label>Текущий пароль</label>
                    <input class="input" type="password" value={curPw} onInput={(e) => setCurPw((e.target as HTMLInputElement).value)} />
                  </div>
                  <div class="field">
                    <label>Новый пароль</label>
                    <input class="input" type="password" minLength={8} value={newPw} onInput={(e) => setNewPw((e.target as HTMLInputElement).value)} />
                  </div>
                </div>
                <button type="submit" class="btn btn-sm btn-ink">
                  Сменить пароль
                </button>
              </form>

              {!panelCfg.totp_enabled && !totpBegin && (
                <button type="button" class="btn btn-sm btn-primary" onClick={() => void startTotp()}>
                  Настроить 2FA
                </button>
              )}

              {!panelCfg.totp_enabled && totpBegin && (
                <form onSubmit={confirmTotp}>
                  <div class="inline-row mb-16" style="align-items:flex-start;flex-wrap:wrap">
                    <QrCode value={totpBegin.uri} size={136} />
                    <div style="flex:1;min-width:160px">
                      <div class="field">
                        <label>Секрет</label>
                        <input class="input mono" readOnly value={totpBegin.secret} />
                      </div>
                      <div class="field">
                        <label>Код из приложения</label>
                        <input
                          class="input num"
                          maxLength={6}
                          required
                          placeholder="000000"
                          value={totpCode}
                          onInput={(e) => setTotpCode((e.target as HTMLInputElement).value)}
                        />
                      </div>
                    </div>
                  </div>
                  <button type="submit" class="btn btn-sm btn-primary">
                    Подтвердить 2FA
                  </button>
                </form>
              )}

              {panelCfg.totp_enabled && (
                <form onSubmit={disableTotp}>
                  <div class="form-2">
                    <div class="field">
                      <label>Пароль (или код)</label>
                      <input
                        class="input"
                        type="password"
                        value={totpDisablePw}
                        onInput={(e) => setTotpDisablePw((e.target as HTMLInputElement).value)}
                      />
                    </div>
                    <div class="field">
                      <label>Код TOTP</label>
                      <input
                        class="input num"
                        maxLength={6}
                        value={totpCode}
                        onInput={(e) => setTotpCode((e.target as HTMLInputElement).value)}
                      />
                    </div>
                  </div>
                  <button type="submit" class="btn btn-sm btn-danger">
                    Отключить 2FA
                  </button>
                </form>
              )}
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
