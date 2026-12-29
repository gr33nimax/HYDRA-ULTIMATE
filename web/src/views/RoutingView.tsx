import { useEffect, useState } from "preact/hooks";
import { api } from "../api";
import type { RoutingOutbound, RoutingResponse, RoutingRule } from "../types";

interface RoutingViewProps {
  onPendingChange: () => void;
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

  const [warpDraft, setWarpDraft] = useState({ enabled: false, mode: "masque", address: "162.159.198.1", port: "443" });
  const [warpProbeOut, setWarpProbeOut] = useState<string | null>(null);

  const [showRuleModal, setShowRuleModal] = useState(false);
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
    await saveOutbound(existing, warpDraft.enabled, {
      ...existing.settings,
      mode: warpDraft.mode,
      address: warpDraft.address.trim() || "162.159.198.1",
      port: Number(warpDraft.port) || (warpDraft.mode === "wireguard" ? 2408 : 443),
    });
  }

  async function probeWarp() {
    setBusy(true);
    setWarpProbeOut(null);
    try {
      const res = await api<Record<string, unknown>>("./api/routing/warp/probe", {
        method: "POST",
        body: { mode: warpDraft.mode, limit: 12 },
      });
      setWarpProbeOut(JSON.stringify(res, null, 2));
      props.toast("Проверка WARP завершена");
    } catch (err) {
      setWarpProbeOut(err instanceof Error ? err.message : "Ошибка WARP probe");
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

  async function createRule(ev: Event) {
    ev.preventDefault();
    setBusy(true);
    try {
      await api("./api/routing/rules", { method: "POST", body: ruleForm });
      setShowRuleModal(false);
      setRuleForm({ label: "", match_type: "domain_suffix", match_value: "", outbound_id: "direct" });
      props.toast("Правило добавлено");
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

  async function deleteRule(ruleId: string) {
    await api(`./api/routing/rules/${encodeURIComponent(ruleId)}`, { method: "DELETE" });
    props.toast("Правило удалено");
    await loadRouting();
    props.onPendingChange();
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

  return (
    <div>
      <div class="page-head">
        <div>
          <h1 class="page-title">Маршрутизация</h1>
          <p class="page-sub">Выходы (direct, block, WARP), DNS с поддержкой DNSCrypt (sdns://) и правила по приоритету.</p>
        </div>
        <button type="button" class="btn btn-primary" onClick={() => setShowRuleModal(true)}>
          + Правило
        </button>
      </div>

      <div class="grid-3">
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
          <div class="inline-row">
            <button type="button" class="btn btn-sm btn-primary" disabled={busy} onClick={() => void saveWarp()}>
              Сохранить WARP
            </button>
            <button type="button" class="btn btn-sm" disabled={busy} onClick={() => void probeWarp()}>
              Проверить WARP
            </button>
          </div>
          {warpProbeOut && <pre class="code" style="max-height:140px">{warpProbeOut}</pre>}
        </div>
      </div>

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
                Показывает, какое правило и какой выход (direct/block/warp) сработают для домена или IP.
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
                      <button type="button" class="btn btn-sm btn-danger" onClick={() => void deleteRule(r.id)}>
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
              <div class="card-title">Новое правило</div>
              <button type="button" class="btn btn-sm btn-ghost" onClick={() => setShowRuleModal(false)}>
                ✕
              </button>
            </div>
            <form onSubmit={createRule}>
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
                    placeholder=".ru, .рф"
                  />
                </div>
              </div>
              <div class="modal-foot">
                <button type="button" class="btn" onClick={() => setShowRuleModal(false)}>
                  Отмена
                </button>
                <button type="submit" class="btn btn-primary" disabled={busy}>
                  Добавить
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  );
}
