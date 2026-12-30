import { useEffect, useState } from "preact/hooks";
import { api, copyToClipboard, fmtBytes, fmtUptime, maskText, meterClass } from "../api";
import type { InboundRecord, OverviewResponse, SectionId, SessionRecord, SystemTab, TrafficPoint, TrafficResponse } from "../types";

interface OverviewViewProps {
  overview: OverviewResponse;
  selectedNode: string;
  privacy: boolean;
  onEditInbound: (ib: InboundRecord) => void;
  onNavigate: (sec: SectionId, sysTab?: SystemTab) => void;
  toast: (msg: string) => void;
}

function buildChartPaths(points: TrafficPoint[], width: number, height: number, padX: number, padY: number) {
  if (!points.length) {
    return { rxLine: "", rxArea: "", txLine: "", maxVal: 1, coords: [] as Array<{ x: number; yRx: number; yTx: number; pt: TrafficPoint }> };
  }
  const maxVal = Math.max(1, ...points.flatMap((p) => [p.rx_bytes, p.tx_bytes]));
  const plotW = width - padX * 2;
  const plotH = height - padY * 2;
  const stepX = points.length > 1 ? plotW / (points.length - 1) : 0;

  const coords = points.map((pt, i) => ({
    x: points.length > 1 ? padX + i * stepX : width / 2,
    yRx: padY + plotH - (pt.rx_bytes / maxVal) * plotH,
    yTx: padY + plotH - (pt.tx_bytes / maxVal) * plotH,
    pt,
  }));

  const rxLine = coords.map((c, i) => `${i === 0 ? "M" : "L"}${c.x.toFixed(1)},${c.yRx.toFixed(1)}`).join(" ");
  const txLine = coords.map((c, i) => `${i === 0 ? "M" : "L"}${c.x.toFixed(1)},${c.yTx.toFixed(1)}`).join(" ");
  const baseY = (padY + plotH).toFixed(1);
  const rxArea = `${rxLine} L${coords[coords.length - 1].x.toFixed(1)},${baseY} L${coords[0].x.toFixed(1)},${baseY} Z`;
  return { rxLine, rxArea, txLine, maxVal, coords };
}

export function OverviewView(props: OverviewViewProps) {
  const { overview } = props;
  const [range, setRange] = useState<"24h" | "7d" | "30d">("24h");
  const [traffic, setTraffic] = useState<TrafficResponse | null>(null);
  const [hoverIdx, setHoverIdx] = useState<number | null>(null);
  const [sessions, setSessions] = useState<SessionRecord[]>([]);
  const [sessionsAvail, setSessionsAvail] = useState(true);

  async function loadSessions() {
    try {
      const res = await api<{ sessions: SessionRecord[]; available?: boolean }>("./api/sessions");
      setSessions(res.sessions || []);
      setSessionsAvail(res.available !== false);
    } catch {
      setSessions([]);
      setSessionsAvail(false);
    }
  }

  useEffect(() => {
    void loadSessions();
  }, [overview]);

  async function kickSession(id: number) {
    try {
      await api(`./api/sessions/${encodeURIComponent(String(id))}`, { method: "DELETE" });
      props.toast("Сессия закрыта");
      await loadSessions();
    } catch (err) {
      props.toast(err instanceof Error ? err.message : "Ошибка закрытия сессии");
    }
  }

  useEffect(() => {
    let active = true;
    api<TrafficResponse>(`./api/traffic?range=${range}&node_id=${encodeURIComponent(props.selectedNode)}`)
      .then((res) => {
        if (active) setTraffic(res);
      })
      .catch(() => {
        if (active) setTraffic({ range, granularity: "hour", since_ts: 0, points: [] });
      });
    return () => {
      active = false;
    };
  }, [range, props.selectedNode]);

  const primaryNode =
    overview.nodes.find((n) => n.id === props.selectedNode) ||
    overview.nodes.find((n) => n.id === "local") ||
    overview.nodes[0];

  const totalRx = (traffic?.points || []).reduce((s, p) => s + p.rx_bytes, 0);
  const totalTx = (traffic?.points || []).reduce((s, p) => s + p.tx_bytes, 0);
  const chart = buildChartPaths(traffic?.points || [], 720, 220, 18, 20);
  const hover = hoverIdx !== null ? chart.coords[hoverIdx] : null;
  const dnsMode = String(overview.dns?.mode || "https").toUpperCase();
  const coreOk = overview.core_status === "ok";

  return (
    <div>
      <div class="page-head">
        <div>
          <h1 class="page-title">Обзор</h1>
          <p class="page-sub">Состояние узла, активные инбаунды и суммарный трафик.</p>
        </div>
        <div class="inline-row">
          <button type="button" class="btn" onClick={() => props.onNavigate("inbounds")}>
            Инбаунды
          </button>
          <button type="button" class="btn btn-primary" onClick={() => props.onNavigate("users")}>
            Пользователи
          </button>
        </div>
      </div>

      <div class="kpi-grid">
        <div class="card kpi-card accent">
          <div class="kpi-top">
            <div>
              <div class="kpi-lbl">Онлайн</div>
              <div class="kpi-val">{overview.active_sessions}</div>
            </div>
            <span class={`badge ${coreOk ? "ok" : "warn"}`}>{coreOk ? "live" : "sync"}</span>
          </div>
          <div class="kpi-foot">
            <span>Активных юзеров</span>
            <span class="num">
              {overview.users_active} / {overview.users_total}
            </span>
          </div>
        </div>

        <div class="card kpi-card">
          <div class="kpi-top">
            <div>
              <div class="kpi-lbl">Трафик 24ч</div>
              <div class="kpi-val">{fmtBytes(overview.traffic_24h.rx_bytes + overview.traffic_24h.tx_bytes)}</div>
            </div>
            <span class="badge">RX/TX</span>
          </div>
          <div class="kpi-foot">
            <span class="num">↓ {fmtBytes(overview.traffic_24h.rx_bytes)}</span>
            <span class="num">↑ {fmtBytes(overview.traffic_24h.tx_bytes)}</span>
          </div>
        </div>

        <div class="card kpi-card">
          <div class="kpi-top">
            <div>
              <div class="kpi-lbl">Инбаунды</div>
              <div class="kpi-val">
                {overview.inbounds_enabled}
                <span class="muted" style="font-size:18px;font-weight:600"> / {overview.inbounds_total}</span>
              </div>
            </div>
            <span class={`badge ${overview.pending_changes > 0 ? "warn" : "ok"}`}>
              {overview.pending_changes > 0 ? `${overview.pending_changes} ждут` : "чисто"}
            </span>
          </div>
          <div class="kpi-foot">
            <span>Узлы онлайн</span>
            <span class="num">
              {overview.nodes_online} / {overview.nodes_total}
            </span>
          </div>
        </div>

        <div class="card kpi-card">
          <div class="kpi-lbl">Сервер</div>
          <div class="mini-meters">
            <div class="mm-row">
              <span class="muted">CPU</span>
              <div class="bar">
                <div
                  class={`bar-fill ${meterClass(primaryNode?.cpu_pct || 0)}`}
                  style={`width:${Math.min(100, Math.round(primaryNode?.cpu_pct || 0))}%`}
                />
              </div>
              <span class="num right">{Math.round(primaryNode?.cpu_pct || 0)}%</span>
            </div>
            <div class="mm-row">
              <span class="muted">RAM</span>
              <div class="bar">
                <div
                  class={`bar-fill ${meterClass(primaryNode?.ram_pct || 0)}`}
                  style={`width:${Math.min(100, Math.round(primaryNode?.ram_pct || 0))}%`}
                />
              </div>
              <span class="num right">{Math.round(primaryNode?.ram_pct || 0)}%</span>
            </div>
            <div class="mm-row">
              <span class="muted">SSD</span>
              <div class="bar">
                <div
                  class={`bar-fill ${meterClass(primaryNode?.disk_pct || 0)}`}
                  style={`width:${Math.min(100, Math.round(primaryNode?.disk_pct || 0))}%`}
                />
              </div>
              <span class="num right">{Math.round(primaryNode?.disk_pct || 0)}%</span>
            </div>
          </div>
          <div class="kpi-foot">
            <span>Аптайм</span>
            <span class="num">{fmtUptime(primaryNode?.uptime_sec || 0)}</span>
          </div>
        </div>
      </div>

      <div class="grid-hero">
        <div class="monolith">
          <div class="mono-head">
            <div class="mono-title">
              <span class="dot err" />
              Трафик сети
            </div>
            <div class="mono-seg">
              {(["24h", "7d", "30d"] as const).map((r) => (
                <button
                  key={r}
                  type="button"
                  class={range === r ? "active" : ""}
                  onClick={() => {
                    setRange(r);
                    setHoverIdx(null);
                  }}
                >
                  {r}
                </button>
              ))}
            </div>
          </div>
          <div style="padding:14px 16px 8px;display:flex;flex-wrap:wrap;justify-content:space-between;align-items:baseline;gap:10px">
            <div style="display:flex;gap:18px;align-items:baseline">
              <div>
                <div class="mono" style="font-size:11px;color:#989DA6">ВХОД (RX)</div>
                <div class="num" style="font-size:20px;font-weight:800;color:#FFFFFF">
                  {fmtBytes(hover ? hover.pt.rx_bytes : totalRx)}
                </div>
              </div>
              <div>
                <div class="mono" style="font-size:11px;color:#989DA6">ИСХОД (TX)</div>
                <div class="num" style="font-size:20px;font-weight:800;color:#EF4444">
                  {fmtBytes(hover ? hover.pt.tx_bytes : totalTx)}
                </div>
              </div>
            </div>
            <div class="mono" style="font-size:11.5px;color:#989DA6">
              {hover
                ? new Date(hover.pt.ts_bucket * 1000).toLocaleString("ru-RU", {
                    day: "2-digit",
                    month: "2-digit",
                    hour: "2-digit",
                    minute: "2-digit",
                  })
                : `пик ${fmtBytes(chart.maxVal)}`}
            </div>
          </div>
          <div style="padding:0 12px 14px;flex:1;min-height:210px">
            {chart.coords.length > 0 ? (
              <svg
                viewBox="0 0 720 220"
                style="width:100%;height:210px;display:block"
                onMouseLeave={() => setHoverIdx(null)}
              >
                <defs>
                  <linearGradient id="rxGrad" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="0%" stop-color="#F5F4EF" stop-opacity="0.22" />
                    <stop offset="100%" stop-color="#F5F4EF" stop-opacity="0" />
                  </linearGradient>
                </defs>
                {[0.25, 0.5, 0.75, 1].map((f) => {
                  const y = 20 + 180 * f;
                  return <line key={f} x1="18" y1={y} x2="702" y2={y} stroke="#2B2E35" stroke-width="1" />;
                })}
                <path d={chart.rxArea} fill="url(#rxGrad)" />
                <path d={chart.rxLine} fill="none" stroke="#F5F4EF" stroke-width="2" />
                <path d={chart.txLine} fill="none" stroke="#EF4444" stroke-width="1.8" stroke-dasharray="4 3" />
                {hover && (
                  <g>
                    <line x1={hover.x} y1="16" x2={hover.x} y2="200" stroke="#555A66" stroke-width="1" />
                    <circle cx={hover.x} cy={hover.yRx} r="4" fill="#F5F4EF" />
                    <circle cx={hover.x} cy={hover.yTx} r="4" fill="#EF4444" />
                  </g>
                )}
                {chart.coords.map((c, i) => {
                  const w = chart.coords.length > 1 ? 684 / chart.coords.length : 684;
                  return (
                    <rect
                      key={i}
                      x={Math.max(18, c.x - w / 2)}
                      y="0"
                      width={Math.max(8, w)}
                      height="220"
                      fill="transparent"
                      onMouseEnter={() => setHoverIdx(i)}
                    />
                  );
                })}
              </svg>
            ) : (
              <div
                class="mono"
                style="height:210px;display:grid;place-items:center;color:#7C8390;border:1px dashed #2B2E35;border-radius:3px"
              >
                Нет замеров трафика за выбранный период
              </div>
            )}
          </div>
        </div>

        <div class="card">
          <div class="card-head">
            <div class="card-title">Состояние сервера</div>
            <span class={`badge ${coreOk ? "ok" : "err"}`}>{coreOk ? "online" : overview.core_status}</span>
          </div>
          <div class="card-body">
            <div class="kv">
              <span class="kv-k">Ядро</span>
              <span class="kv-v mono">{overview.core_version || "hydracore"}</span>
            </div>
            <div class="kv">
              <span class="kv-k">IP адрес</span>
              <span class="kv-v">
                <span class={`mono ${props.privacy ? "priv-blur" : ""}`}>
                  {maskText(primaryNode?.host || "—", props.privacy)}
                </span>
                {primaryNode?.host && (
                  <button
                    type="button"
                    class="btn btn-sm"
                    onClick={async () => {
                      if (await copyToClipboard(primaryNode.host)) props.toast("IP скопирован");
                    }}
                  >
                    Копировать
                  </button>
                )}
              </span>
            </div>
            <div class="kv">
              <span class="kv-k">DNS</span>
              <span class="kv-v mono">{dnsMode}</span>
            </div>
            <div class="kv">
              <span class="kv-k">Блокировки</span>
              <span class="kv-v num">{overview.bans_active}</span>
            </div>
            <div class="kv">
              <span class="kv-k">Telegram-бот</span>
              <span class="kv-v">
                <span class={`badge ${overview.telegram_enabled ? "ok" : ""}`}>
                  {overview.telegram_enabled ? "включён" : "выключен"}
                </span>
              </span>
            </div>
          </div>
          <div class="card-foot">
            <button type="button" class="btn btn-sm" onClick={() => props.onNavigate("routing")}>
              Маршрутизация
            </button>
            <button type="button" class="btn btn-sm" onClick={() => props.onNavigate("system", "telegram")}>
              Telegram
            </button>
          </div>
        </div>
      </div>

      <div class="card">
        <div class="card-head">
          <div class="card-title">Активные инбаунды</div>
          <button type="button" class="btn btn-sm" onClick={() => props.onNavigate("inbounds")}>
            Все ({overview.inbounds_total})
          </button>
        </div>
        <div class="table-wrap">
          <table class="tbl compact">
            <thead>
              <tr>
                <th>Имя</th>
                <th>Протокол</th>
                <th>Порт</th>
                <th>Домен</th>
                <th class="right">Узел</th>
              </tr>
            </thead>
            <tbody>
              {overview.active_inbounds.slice(0, 8).map((ib) => (
                <tr key={ib.id} class="row-click" onClick={() => props.onEditInbound(ib)}>
                  <td>
                    <strong>{ib.name}</strong>
                  </td>
                  <td>
                    <span class="badge">{ib.protocol}</span>
                  </td>
                  <td class="num">{ib.listen_port}</td>
                  <td class={`mono muted ${props.privacy && ib.domain ? "priv-blur" : ""}`}>
                    {ib.domain ? maskText(ib.domain, props.privacy) : "—"}
                  </td>
                  <td class="right mono muted">{ib.node_id}</td>
                </tr>
              ))}
              {overview.active_inbounds.length === 0 && (
                <tr>
                  <td colSpan={5} class="muted" style="text-align:center;padding:20px">
                    Нет активных инбаундов
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </div>

      <div class="card mt-12">
        <div class="card-head">
          <div class="card-title">Активные сессии ({sessions.length})</div>
          <button type="button" class="btn btn-sm" onClick={() => void loadSessions()}>
            Обновить
          </button>
        </div>
        <div class="table-wrap">
          <table class="tbl compact">
            <thead>
              <tr>
                <th>Пользователь</th>
                <th>Инбаунд</th>
                <th>Назначение</th>
                <th>Трафик</th>
                <th class="right">Действие</th>
              </tr>
            </thead>
            <tbody>
              {sessions.slice(0, 20).map((s) => (
                <tr key={s.id}>
                  <td>
                    <strong>{s.user || "—"}</strong>
                    {s.source && (
                      <div class={`mono muted ${props.privacy ? "priv-blur" : ""}`} style="font-size:11px">
                        {maskText(s.source, props.privacy)}
                      </div>
                    )}
                  </td>
                  <td>
                    <span class="badge">{s.inbound || s.inbound_type || "—"}</span>
                  </td>
                  <td class={`mono muted ${props.privacy && s.destination ? "priv-blur" : ""}`}>
                    {s.destination ? maskText(s.destination, props.privacy) : "—"}
                  </td>
                  <td class="num muted">
                    ↓ {fmtBytes(s.down_bytes || 0)} · ↑ {fmtBytes(s.up_bytes || 0)}
                  </td>
                  <td class="right">
                    <button
                      type="button"
                      class="btn btn-sm btn-danger"
                      onClick={() => void kickSession(s.id)}
                    >
                      Кик
                    </button>
                  </td>
                </tr>
              ))}
              {sessions.length === 0 && (
                <tr>
                  <td colSpan={5} class="muted" style="text-align:center;padding:20px">
                    {sessionsAvail ? "Нет активных подключений" : "Ядро hydractl недоступно — сессии появятся после запуска"}
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
