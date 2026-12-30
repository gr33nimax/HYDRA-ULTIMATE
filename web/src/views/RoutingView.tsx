import { useEffect, useState } from "preact/hooks";
import { api } from "../api";
import type { RoutingOutbound, RoutingResponse, RoutingRule, WarpProbeItem } from "../types";

interface RoutingViewProps {
  onPendingChange: () => void;
  askConfirm: (cfg: { title: string; message: string; confirmLabel?: string; danger?: boolean; onConfirm: () => void | Promise<void> }) => void;
  toast: (msg: string) => void;
}

const MATCH_TYPES = [
  { value: "domain_suffix", label: "domain_suffix" },
  { value: "domain", label: "domain" },
  { value: "domain_keyword", label: "domain_keyword" },
  { value: "ip_cidr", label: "ip_cidr" },
  { value: "rule_set", label: "rule_set" },
  { value: "protocol", label: "protocol" },
  { value: "port", label: "port" },
  { value: "inbound", label: "inbound" },
];

export function RoutingView(props: RoutingViewProps) {
  const [data, setData] = useState<RoutingResponse | null>(null);
  const [dnsMode, setDnsMode] = useState("https");
  const [dnsPreset, setDnsPreset] = useState("cloudflare");
  const [dnsStrategy, setDnsStrategy] = useState("ipv4_only");
  const [dnsServer, setDnsServer] = useState("");
  const [dnsStamp, setDnsStamp] = useState("");

  const [warpDraft, setWarpDraft] = useState({
    enabled: false,
    mode: "masque",
    address: "162.159.198.1",
    port: "443",
    license_key: "",
  });
  const [showWarpKey, setShowWarpKey] = useState(false);
  const [warpProbeRows, setWarpProbeRows] = useState<WarpProbeItem[]>([]);
  const [warpProbeRaw, setWarpProbeRaw] = useState<string | null>(null);

  const [showRuleModal, setShowRuleModal] = useState(false);
  const [editingRuleId, setEditingRuleId] = useState<string | null>(null);
  const [ruleForm, setRuleForm] = useState({
    label: "",
    match_type: "domain_suffix",
    match_value: "",
    outbound_id: "direct",
  });

  const [testTarget, setTestTarget] = useState("");
  const [testResult, setTestResult] = useState<Record<string, unknown> | null>(null);
  const [busy, setBusy] = useState(false);

  async function loadRouting() {
    const res = await api<RoutingResponse>("./api/routing");
    setData(res);
    const dns = res.dns || {};
    setDnsMode(String(dns.mode || "https"));
    setDnsPreset(String(dns.preset || "cloudflare"));
    setDnsStrategy(String(dns.strategy || "ipv4_only"));
    setDnsServer(String(dns.server || ""));
    setDnsStamp(String(dns.stamp || ""));
    const warp = res.outbounds.find((o) => o.id === "warp");
    if (warp) {
      setWarpDraft({
        enabled: warp.enabled,
        mode: String(warp.settings?.mode || "masque"),
        address: String(warp.settings?.address || "162.159.198.1"),
        port: String(warp.settings?.port || 443),
        license_key: String(warp.settings?.license_key || ""),
      });
    }
  }

  useEffect(() => {
    void loadRouting();
  }, []);

  async function saveOutbound(ob: RoutingOutbound, enabled: boolean, settings?: Record<string, unknown>) {
    setBusy(true);
    try {
      await api(`./api/routing/outbounds/${encodeURIComponent(ob.id)}`, {
        method: "PUT",
        body: { name: ob.name, type: ob.type, enabled, settings: settings ?? ob.settings },
      });
      props.toast(`Выход ${ob.id} сохранён`);
      await loadRouting();
      props.onPendingChange();
    } catch (err) {
      props.toast(err instanceof Error ? err.message : "Ошибка сохранения");
    } finally {
      setBusy(false);
    }
  }

  async function saveWarp() {
    const existing = data?.outbounds.find((o) => o.id === "warp") || {
      id: "warp",
      name: "Cloudflare WARP",
      type: "warp",
      enabled: warpDraft.enabled,
      settings: {},
    };
    const nextSettings: Record<string, unknown> = {
      ...existing.settings,
      mode: warpDraft.mode,
      address: warpDraft.address.trim() || "162.159.198.1",
      port: Number(warpDraft.port) || (warpDraft.mode === "wireguard" ? 2408 : 443),
    };
    if (warpDraft.license_key.trim()) {
      nextSettings.license_key = warpDraft.license_key.trim();
    } else {
      delete nextSettings.license_key;
    }
    await saveOutbound(existing, warpDraft.enabled, nextSettings);
  }

  async function probeWarp() {
    setBusy(true);
    setWarpProbeRows([]);
    setWarpProbeRaw(null);
    try {
      const res = await api<Record<string, unknown>>("./api/routing/warp/probe", {
        method: "POST",
        body: { mode: warpDraft.mode, limit: 12 },
      });
      if (Array.isArray(res.results)) {
        setWarpProbeRows(res.results as WarpProbeItem[]);
      } else {
        setWarpProbeRaw(JSON.stringify(res, null, 2));
      }
      props.toast("Проверка WARP завершена");
    } catch (err) {
      setWarpProbeRaw(err instanceof Error ? err.message : "Ошибка WARP probe");
    } finally {
      setBusy(false);
    }
  }

  async function saveDns(ev: Event) {
    ev.preventDefault();
    setBusy(true);
    try {
      const payload: Record<string, unknown> = {
        mode: dnsMode,
        preset: dnsPreset,
        strategy: dnsStrategy,
      };
      if (dnsMode === "sdns") {
        if (dnsStamp.trim()) payload.stamp = dnsStamp.trim();
      } else if (dnsServer.trim()) {
        payload.server = dnsServer.trim();
      }
      await api("./api/routing/dns", { method: "PUT", body: payload });
      props.toast("DNS сохранён");
      await loadRouting();
      props.onPendingChange();
    } catch (err) {
      props.toast(err instanceof Error ? err.message : "Ошибка DNS");
    } finally {
      setBusy(false);
    }
  }

  function openNewRule() {
    setEditingRuleId(null);
    setRuleForm({ label: "", match_type: "domain_suffix", match_value: "", outbound_id: "direct" });
    setShowRuleModal(true);
  }

  function openEditRule(r: RoutingRule) {
    setEditingRuleId(r.id);
    setRuleForm({
      label: r.label,
      match_type: r.match_type,
      match_value: r.match_value,
      outbound_id: r.outbound_id,
    });
    setShowRuleModal(true);
  }

  function toggleRuleSetTag(tag: string) {
    const parts = ruleForm.match_value
      .split(",")
      .map((x) => x.trim())
      .filter(Boolean);
    const next = parts.includes(tag) ? parts.filter((x) => x !== tag) : [...parts, tag];
    setRuleForm({ ...ruleForm, match_value: next.join(", ") });
  }

  async function submitRule(ev: Event) {
    ev.preventDefault();
    setBusy(true);
    try {
      if (editingRuleId) {
        await api(`./api/routing/rules/${encodeURIComponent(editingRuleId)}`, {
          method: "PATCH",
          body: ruleForm,
        });
        props.toast("Правило обновлено");
      } else {
        await api("./api/routing/rules", { method: "POST", body: ruleForm });
        props.toast("Правило добавлено");
      }
      setShowRuleModal(false);
      setEditingRuleId(null);
      setRuleForm({ label: "", match_type: "domain_suffix", match_value: "", outbound_id: "direct" });
      await loadRouting();
      props.onPendingChange();
    } catch (err) {
      props.toast(err instanceof Error ? err.message : "Ошибка правила");
    } finally {
      setBusy(false);
    }
  }

  async function toggleRule(rule: RoutingRule) {
    await api(`./api/routing/rules/${encodeURIComponent(rule.id)}`, {
      method: "PATCH",
      body: { enabled: !rule.enabled },
    });
    await loadRouting();
    props.onPendingChange();
  }

  async function moveRule(idx: number, delta: number) {
    if (!data) return;
    const list = [...data.rules];
    const target = idx + delta;
    if (target < 0 || target >= list.length) return;
    const [item] = list.splice(idx, 1);
    list.splice(target, 0, item);
    await api("./api/routing/rules/order", {
      method: "PUT",
      body: { rule_ids: list.map((r) => r.id) },
    });
    await loadRouting();
    props.onPendingChange();
  }

  function deleteRule(rule: RoutingRule) {
    props.askConfirm({
      title: "Удалить правило?",
      message: `Правило «${rule.label}» (${rule.match_type}: ${rule.match_value}) будет удалено.`,
      confirmLabel: "Удалить",
      danger: true,
      onConfirm: async () => {
        await api(`./api/routing/rules/${encodeURIComponent(rule.id)}`, { method: "DELETE" });
        props.toast("Правило удалено");
        await loadRouting();
        props.onPendingChange();
      },
    });
  }

  async function runTest(ev: Event) {
    ev.preventDefault();
    if (!testTarget.trim()) return;
    try {
      const res = await api<Record<string, unknown>>("./api/routing/test", {
        method: "POST",
        body: { target: testTarget.trim() },
      });
      setTestResult(res);
    } catch (err) {
      props.toast(err instanceof Error ? err.message : "Ошибка проверки");
    }
  }

  const outbounds = data?.outbounds || [];
  const rules = data?.rules || [];
  const cascadeOutbounds = data?.cascade_outbounds || [];
  const ruleSetPresets = data?.builtin_rule_sets || [];
  const selectedTags = new Set(
    ruleForm.match_value
      .split(",")
      .map((x) => x.trim())
      .filter(Boolean),
  );

  return (
    <div>
      <div class="page-head">
        <div>
          <h1 class="page-title">Маршрутизация</h1>
          <p class="page-sub">Выходы (direct, block, WARP, каскады), DNS с поддержкой DNSCrypt (sdns://) и правила по приоритету.</p>
        </div>
        <button type="button" class="btn btn-primary" onClick={openNewRule}>
          + Правило
        </button>
      </div>

      <div class="grid-3" style="align-items:start">
        {outbounds.filter((o) => o.id !== "warp").map((ob) => (
          <div key={ob.id} class="card srv-card">
            <div class="inline-row" style="justify-content:space-between">
              <div>
                <div class="card-title">{ob.id}</div>
                <div class="muted" style="font-size:12px">{ob.name}</div>
              </div>
              <span class={`badge ${ob.enabled ? "ok" : ""}`}>{ob.enabled ? "вкл" : "выкл"}</span>
            </div>
            <div class="inline-row" style="justify-content:space-between">
              <span class="mono muted" style="font-size:11.5px">{ob.type}</span>
              {ob.id !== "direct" && (
                <label class="switch">
                  <input
                    type="checkbox"
                    checked={ob.enabled}
                    disabled={busy}
                    onChange={() => void saveOutbound(ob, !ob.enabled)}
                  />
                  <span class="sw-track" />
                </label>
              )}
            </div>
          </div>
        ))}

        <div class="card srv-card primary" style="grid-column: span 1">
          <div class="inline-row" style="justify-content:space-between">
            <div>
              <div class="card-title">warp</div>
              <div class="muted" style="font-size:12px">Cloudflare WARP</div>
            </div>
            <label class="switch">
              <input
                type="checkbox"
                checked={warpDraft.enabled}
                onChange={(e) => setWarpDraft({ ...warpDraft, enabled: (e.target as HTMLInputElement).checked })}
              />
              <span class="sw-track" />
            </label>
          </div>
          <div class="muted" style="font-size:11.5px">
            Бесплатный профиль WARP регистрируется автоматически при первом запуске ядра.
          </div>
          <div class="form-2">
            <div class="field" style="margin:0">
              <label>Режим</label>
              <select
                class="select select-sm"
                style="width:100%"
                value={warpDraft.mode}
                onChange={(e) => setWarpDraft({ ...warpDraft, mode: (e.target as HTMLSelectElement).value })}
              >
                <option value="masque">masque</option>
                <option value="masque_h2">masque_h2</option>
                <option value="wireguard">wireguard</option>
              </select>
            </div>
            <div class="field" style="margin:0">
              <label>Порт</label>
              <input
                class="input num"
                style="height:30px"
                value={warpDraft.port}
                onInput={(e) => setWarpDraft({ ...warpDraft, port: (e.target as HTMLInputElement).value })}
              />
            </div>
          </div>
          <div class="field" style="margin:0">
            <label>Адрес</label>
            <input
              class="input mono"
              style="height:30px"
              value={warpDraft.address}
              onInput={(e) => setWarpDraft({ ...warpDraft, address: (e.target as HTMLInputElement).value })}
            />
          </div>
          <button type="button" class="collapse-btn" style="padding:6px 10px" onClick={() => setShowWarpKey(!showWarpKey)}>
            <span>WARP+ ключ (опционально)</span>
            <span>{showWarpKey ? "−" : "+"}</span>
          </button>
          {showWarpKey && (
            <input
              class="input mono"
              type="password"
              style="height:30px"
              placeholder="xxxxxxxx-xxxxxxxx-xxxxxxxx"
              value={warpDraft.license_key}
              onInput={(e) => setWarpDraft({ ...warpDraft, license_key: (e.target as HTMLInputElement).value })}
            />
          )}
          <div class="inline-row">
            <button type="button" class="btn btn-sm btn-primary" disabled={busy} onClick={() => void saveWarp()}>
              Сохранить WARP
            </button>
            <button type="button" class="btn btn-sm" disabled={busy} onClick={() => void probeWarp()}>
              Проверить WARP
            </button>
          </div>
        </div>
      </div>

      {(warpProbeRows.length > 0 || warpProbeRaw) && (
        <div class="card mb-16">
          <div class="card-head">
            <div class="card-title">Результаты WARP Probe</div>
            <button
              type="button"
              class="btn btn-sm btn-ghost"
              onClick={() => {
                setWarpProbeRows([]);
                setWarpProbeRaw(null);
              }}
            >
              Скрыть
            </button>
          </div>
          {warpProbeRows.length > 0 ? (
            <div class="table-wrap">
              <table class="tbl compact">
                <thead>
                  <tr>
                    <th>Endpoint</th>
                    <th>RTT</th>
                    <th>Handshake</th>
                    <th>Loss</th>
                    <th class="right">Действие</th>
                  </tr>
                </thead>
                <tbody>
                  {warpProbeRows.map((row, idx) => (
                    <tr key={idx}>
                      <td class="mono">{row.endpoint || `${row.address}:${row.port}`}</td>
                      <td class="num">{row.rtt_ms !== undefined ? `${row.rtt_ms} мс` : "—"}</td>
                      <td class="num">{row.handshake_ms !== undefined ? `${row.handshake_ms} мс` : "—"}</td>
                      <td class="num">{row.loss_percent !== undefined ? `${row.loss_percent}%` : "—"}</td>
                      <td class="right">
                        <button
                          type="button"
                          class="btn btn-sm btn-ink"
                          onClick={() => {
                            setWarpDraft({
                              ...warpDraft,
                              address: String(row.address),
                              port: String(row.port || 443),
                            });
                            props.toast(`Выбран endpoint ${row.address}:${row.port}`);
                          }}
                        >
                          Выбрать
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          ) : (
            <div class="card-body">
              <pre class="code" style="max-height:180px">{warpProbeRaw}</pre>
            </div>
          )}
        </div>
      )}

      <div class="grid-even">
        <form class="card" onSubmit={saveDns}>
          <div class="card-head">
            <div class="card-title">DNS (hydracore)</div>
            <span class="badge">{dnsMode.toUpperCase()}</span>
          </div>
          <div class="card-body">
            <div class="form-3">
              <div class="field">
                <label>Режим</label>
                <select
                  class="select"
                  value={dnsMode}
                  onChange={(e) => {
                    const m = (e.target as HTMLSelectElement).value;
                    setDnsMode(m);
                    if (m === "sdns" && !dnsPreset.includes("dnscrypt")) setDnsPreset("quad9_dnscrypt");
                  }}
                >
                  <option value="https">DoH (https)</option>
                  <option value="tls">DoT (tls)</option>
                  <option value="quic">DoQ (quic)</option>
                  <option value="sdns">DNSCrypt (sdns)</option>
                </select>
              </div>
              <div class="field">
                <label>Пресет</label>
                <select
                  class="select"
                  value={dnsPreset}
                  onChange={(e) => setDnsPreset((e.target as HTMLSelectElement).value)}
                >
                  {(data?.dns_presets || ["cloudflare", "quad9", "adguard"]).map((p) => (
                    <option key={p} value={p}>
                      {p}
                    </option>
                  ))}
                </select>
              </div>
              <div class="field">
                <label>Стратегия</label>
                <select
                  class="select"
                  value={dnsStrategy}
                  onChange={(e) => setDnsStrategy((e.target as HTMLSelectElement).value)}
                >
                  <option value="ipv4_only">ipv4_only</option>
                  <option value="prefer_ipv4">prefer_ipv4</option>
                  <option value="prefer_ipv6">prefer_ipv6</option>
                  <option value="ipv6_only">ipv6_only</option>
                </select>
              </div>
            </div>
            {dnsMode === "sdns" ? (
              <div class="field">
                <label>Свой stamp (опционально)</label>
                <input
                  class="input mono"
                  value={dnsStamp}
                  placeholder="sdns://..."
                  onInput={(e) => setDnsStamp((e.target as HTMLInputElement).value)}
                />
              </div>
            ) : (
              <div class="field">
                <label>Свой сервер (опционально)</label>
                <input
                  class="input mono"
                  value={dnsServer}
                  placeholder="1.1.1.1"
                  onInput={(e) => setDnsServer((e.target as HTMLInputElement).value)}
                />
              </div>
            )}
          </div>
          <div class="card-foot">
            <span class="muted" style="font-size:12px">После сохранения примените конфиг</span>
            <button type="submit" class="btn btn-sm btn-primary" disabled={busy}>
              Сохранить DNS
            </button>
          </div>
        </form>

        <form class="card" onSubmit={runTest}>
          <div class="card-head">
            <div class="card-title">Проверка маршрута</div>
          </div>
          <div class="card-body">
            <div class="inline-row mb-16">
              <input
                class="input mono"
                placeholder="example.com или 1.1.1.1"
                value={testTarget}
                onInput={(e) => setTestTarget((e.target as HTMLInputElement).value)}
              />
              <button type="submit" class="btn btn-ink">
                Проверить
              </button>
            </div>
            {testResult ? (
              <pre class="code">{JSON.stringify(testResult, null, 2)}</pre>
            ) : (
              <div class="note" style="margin:0">
                Показывает, какое правило и какой выход (direct/block/warp/каскад) сработают для домена или IP.
              </div>
            )}
          </div>
        </form>
      </div>

      <div class="card">
        <div class="card-head">
          <div class="card-title">Правила маршрутизации ({rules.length})</div>
        </div>
        <div class="table-wrap">
          <table class="tbl">
            <thead>
              <tr>
                <th style="width:62px">Вкл</th>
                <th style="width:72px">Порядок</th>
                <th>Метка</th>
                <th>Тип</th>
                <th>Значение</th>
                <th>Выход</th>
                <th class="right">Действия</th>
              </tr>
            </thead>
            <tbody>
              {rules.map((r, idx) => (
                <tr key={r.id}>
                  <td>
                    <label class="switch">
                      <input type="checkbox" checked={r.enabled} onChange={() => void toggleRule(r)} />
                      <span class="sw-track" />
                    </label>
                  </td>
                  <td class="num muted">{r.priority}</td>
                  <td>
                    <strong>{r.label}</strong>
                  </td>
                  <td>
                    <span class="badge">{r.match_type}</span>
                  </td>
                  <td class="mono">{r.match_value}</td>
                  <td>
                    <span class={`badge ${r.outbound_id === "block" ? "err" : r.outbound_id === "warp" ? "warn" : "ok"}`}>
                      {r.outbound_id}
                    </span>
                  </td>
                  <td class="right">
                    <div class="row-actions">
                      <button
                        type="button"
                        class="btn btn-sm btn-icon"
                        disabled={idx === 0}
                        onClick={() => void moveRule(idx, -1)}
                        title="Вверх"
                      >
                        ↑
                      </button>
                      <button
                        type="button"
                        class="btn btn-sm btn-icon"
                        disabled={idx === rules.length - 1}
                        onClick={() => void moveRule(idx, 1)}
                        title="Вниз"
                      >
                        ↓
                      </button>
                      <button type="button" class="btn btn-sm" onClick={() => openEditRule(r)}>
                        Изменить
                      </button>
                      <button type="button" class="btn btn-sm btn-danger" onClick={() => deleteRule(r)}>
                        Удалить
                      </button>
                    </div>
                  </td>
                </tr>
              ))}
              {rules.length === 0 && (
                <tr>
                  <td colSpan={7} class="muted" style="text-align:center;padding:24px">
                    Правил пока нет — весь трафик идёт в direct
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </div>

      {showRuleModal && (
        <div class="backdrop center" onClick={() => setShowRuleModal(false)}>
          <div class="modal sm" onClick={(e) => e.stopPropagation()}>
            <div class="modal-head">
              <div class="card-title">{editingRuleId ? "Редактировать правило" : "Новое правило"}</div>
              <button type="button" class="btn btn-sm btn-ghost" onClick={() => setShowRuleModal(false)}>
                ✕
              </button>
            </div>
            <form onSubmit={submitRule}>
              <div class="modal-body">
                <div class="field">
                  <label>Метка</label>
                  <input
                    class="input"
                    required
                    value={ruleForm.label}
                    onInput={(e) => setRuleForm({ ...ruleForm, label: (e.target as HTMLInputElement).value })}
                    placeholder="RU через direct"
                  />
                </div>
                <div class="form-2">
                  <div class="field">
                    <label>Тип совпадения</label>
                    <select
                      class="select"
                      value={ruleForm.match_type}
                      onChange={(e) =>
                        setRuleForm({ ...ruleForm, match_type: (e.target as HTMLSelectElement).value })
                      }
                    >
                      {MATCH_TYPES.map((m) => (
                        <option key={m.value} value={m.value}>
                          {m.label}
                        </option>
                      ))}
                    </select>
                  </div>
                  <div class="field">
                    <label>Выход</label>
                    <select
                      class="select"
                      value={ruleForm.outbound_id}
                      onChange={(e) =>
                        setRuleForm({ ...ruleForm, outbound_id: (e.target as HTMLSelectElement).value })
                      }
                    >
                      {outbounds.map((o) => (
                        <option key={o.id} value={o.id}>
                          {o.id}
                        </option>
                      ))}
                      {cascadeOutbounds.map((c) => (
                        <option key={c.id} value={c.id}>
                          {c.id} ({c.label})
                        </option>
                      ))}
                    </select>
                  </div>
                </div>
                <div class="field">
                  <label>Значение (через запятую)</label>
                  <input
                    class="input mono"
                    required
                    value={ruleForm.match_value}
                    onInput={(e) => setRuleForm({ ...ruleForm, match_value: (e.target as HTMLInputElement).value })}
                    placeholder={ruleForm.match_type === "rule_set" ? "geosite-ru, geoip-ru" : ".ru, .рф"}
                  />
                </div>
                {ruleForm.match_type === "rule_set" && ruleSetPresets.length > 0 && (
                  <div class="field">
                    <label>Готовые списки SagerNet (.srs)</label>
                    <div class="chip-row">
                      {ruleSetPresets.map((preset) => (
                        <button
                          key={preset.tag}
                          type="button"
                          class={`chip ${selectedTags.has(preset.tag) ? "active" : ""}`}
                          title={preset.label}
                          onClick={() => toggleRuleSetTag(preset.tag)}
                        >
                          {preset.tag}
                        </button>
                      ))}
                    </div>
                  </div>
                )}
              </div>
              <div class="modal-foot">
                <button type="button" class="btn" onClick={() => setShowRuleModal(false)}>
                  Отмена
                </button>
                <button type="submit" class="btn btn-primary" disabled={busy}>
                  {editingRuleId ? "Сохранить" : "Добавить"}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  );
}
