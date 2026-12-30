import { useEffect, useRef, useState } from "preact/hooks";
import { api, ApiError } from "../api";
import { QrCode } from "../qr";
import type { FieldSpec, InboundRecord, NodeRecord, SchemasResponse } from "../types";

interface InboundModalProps {
  editing: InboundRecord | null;
  schemas: SchemasResponse;
  nodes: NodeRecord[];
  defaultNodeId: string;
  onClose: () => void;
  onSaved: () => void;
  toast: (msg: string) => void;
}

interface PoolRoomInfo {
  slot?: number;
  index?: number;
  status?: string;
  state?: string;
  active?: boolean;
  error?: string;
  join_link?: string;
}

interface PoolSnapshot {
  active_count?: number;
  ready_count?: number;
  error_count?: number;
  rooms?: PoolRoomInfo[];
  slots?: PoolRoomInfo[];
  join_links?: string[];
  [key: string]: unknown;
}

function buildDefaults(sc: SchemasResponse["protocols"][number] | undefined): Record<string, unknown> {
  const init: Record<string, unknown> = {};
  for (const f of sc?.fields || []) {
    if (f.default !== null && f.default !== undefined) init[f.key] = f.default;
  }
  return init;
}

export function InboundModal(props: InboundModalProps) {
  const protocols = props.schemas.protocols;
  const [protocol, setProtocol] = useState(props.editing?.protocol || protocols[0]?.id || "vless_reality");
  const schema = protocols.find((p) => p.id === protocol) || protocols[0];

  const [nodeId, setNodeId] = useState(
    props.editing?.node_id || (props.defaultNodeId !== "all" ? props.defaultNodeId : "local"),
  );
  const [name, setName] = useState(props.editing?.name || "");
  const [listenPort, setListenPort] = useState(
    props.editing ? String(props.editing.listen_port) : String(schema?.default_port || 443),
  );
  const [domain, setDomain] = useState(props.editing?.domain || "");
  const [settings, setSettings] = useState<Record<string, unknown>>(() =>
    props.editing ? { ...props.editing.settings } : buildDefaults(schema),
  );
  const [showAdvanced, setShowAdvanced] = useState(false);
  const [showManualCookies, setShowManualCookies] = useState(false);
  const [previewJson, setPreviewJson] = useState<string | null>(null);
  const [poolSnap, setPoolSnap] = useState<PoolSnapshot | null>(null);
  const [poolErr, setPoolErr] = useState("");
  const [vkCookies, setVkCookies] = useState("");
  const [vkQr, setVkQr] = useState<{ sessionId: string; url: string; status: string; error?: string } | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const pollRef = useRef<number | null>(null);
  const protoRef = useRef(protocol);
  protoRef.current = protocol;

  useEffect(() => {
    return () => {
      if (pollRef.current !== null) window.clearInterval(pollRef.current);
    };
  }, []);

  async function autoGenerateSecrets(sc: SchemasResponse["protocols"][number] | undefined, current: Record<string, unknown>) {
    if (!sc) return;
    const expectedProto = sc.id;
    const seenKinds = new Set<string>();
    const updates: Record<string, unknown> = {};
    for (const f of sc.fields) {
      if (!f.generator) continue;
      if (current[f.key]) continue;
      if (f.generator === "reality_keys" || f.generator === "wg_keys" || f.generator === "short_id") {
        if (seenKinds.has(f.generator)) continue;
        seenKinds.add(f.generator);
      }
      try {
        const res = await api<Record<string, unknown>>("./api/inbounds/generate", {
          method: "POST",
          body: { kind: f.generator },
        });
        if (protoRef.current !== expectedProto) return;
        if (f.generator === "reality_keys") {
          if (!current.private_key && res.private_key) updates.private_key = res.private_key;
          if (!current.public_key && res.public_key) updates.public_key = res.public_key;
          if (!current.short_id && res.short_id) updates.short_id = res.short_id;
        } else if (f.generator === "wg_keys") {
          if (!current.private_key && res.private_key) updates.private_key = res.private_key;
          if (!current.public_key && res.public_key) updates.public_key = res.public_key;
        } else if (f.generator === "short_id") {
          if (!current.short_id && res.short_id) updates.short_id = res.short_id;
        } else if (res.value !== undefined) {
          updates[f.key] = res.value;
        }
      } catch {
        // user can trigger manual Gen if backend unreachable
      }
    }
    if (protoRef.current !== expectedProto) return;
    if (Object.keys(updates).length > 0) {
      setSettings((prev) => {
        const merged: Record<string, unknown> = { ...prev };
        for (const [k, v] of Object.entries(updates)) {
          if (!merged[k]) merged[k] = v;
        }
        return merged;
      });
    }
  }

  useEffect(() => {
    if (props.editing) return;
    const sc = protocols.find((p) => p.id === protocol);
    if (!sc) return;
    const init = buildDefaults(sc);
    setListenPort(String(sc.default_port));
    setSettings(init);
    setDomain("");
    void autoGenerateSecrets(sc, init);
  }, [protocol]);

  useEffect(() => {
    if (props.editing && props.editing.protocol === "calls") {
      void loadPool();
    }
  }, [props.editing?.id]);

  function setField(key: string, val: unknown) {
    setSettings((prev) => ({ ...prev, [key]: val }));
  }

  async function runGenerator(kind: string, targetKey: string) {
    try {
      const res = await api<Record<string, unknown>>("./api/inbounds/generate", {
        method: "POST",
        body: { kind },
      });
      if (kind === "reality_keys") {
        setSettings((prev) => ({
          ...prev,
          private_key: res.private_key,
          public_key: res.public_key,
          short_id: prev.short_id || res.short_id,
        }));
      } else if (kind === "wg_keys") {
        setSettings((prev) => ({
          ...prev,
          private_key: res.private_key,
          public_key: res.public_key,
        }));
      } else if (kind === "short_id") {
        setField("short_id", res.short_id);
      } else {
        setField(targetKey, res.value);
      }
      props.toast("Сгенерировано");
    } catch (err) {
      setError(err instanceof Error ? err.message : "Ошибка генерации");
    }
  }

  async function applyAwgPreset() {
    try {
      const res = await api<Record<string, unknown>>("./api/inbounds/generate", {
        method: "POST",
        body: {
          kind: "awg_preset",
          generation: settings.generation || "3.0",
          strategy: settings.strategy || "wired",
          carrier: settings.carrier || "none",
        },
      });
      setSettings((prev) => ({ ...prev, ...res }));
      props.toast("Пресет AmneziaWG применён");
    } catch (err) {
      setError(err instanceof Error ? err.message : "Ошибка пресета");
    }
  }

  async function loadPreview() {
    if (!props.editing) return;
    try {
      const res = await api<Record<string, unknown>>(`./api/inbounds/${props.editing.id}/preview`, {
        method: "POST",
        body: {},
      });
      setPreviewJson(JSON.stringify(res, null, 2));
    } catch (err) {
      setError(err instanceof Error ? err.message : "Ошибка предпросмотра");
    }
  }

  async function loadPool() {
    if (!props.editing) return;
    setPoolErr("");
    try {
      const res = await api<PoolSnapshot>(`./api/inbounds/${props.editing.id}/calls/pool`);
      setPoolSnap(res);
    } catch (err) {
      setPoolSnap(null);
      setPoolErr(err instanceof Error ? err.message : "Пул недоступен");
    }
  }

  async function rotatePool(slot = -1) {
    if (!props.editing) return;
    try {
      const res = await api<PoolSnapshot>(`./api/inbounds/${props.editing.id}/calls/rotate`, {
        method: "POST",
        body: { slot },
      });
      setPoolSnap(res);
      props.toast(slot >= 0 ? `Ротация слота #${slot + 1}` : "Запущена ротация всех комнат");
    } catch (err) {
      setError(err instanceof Error ? err.message : "Ошибка ротации");
    }
  }

  async function saveVkCookies() {
    if (!props.editing || !vkCookies.trim()) return;
    try {
      const res = await api<PoolSnapshot>(`./api/inbounds/${props.editing.id}/calls/credentials`, {
        method: "POST",
        body: { cookie_header: vkCookies.trim(), validate: true, bootstrap: true },
      });
      setVkCookies("");
      setPoolSnap(res);
      props.toast("Куки VK сохранены");
    } catch (err) {
      setError(err instanceof Error ? err.message : "Ошибка сохранения куки");
    }
  }

  async function startVkQr() {
    if (!props.editing) return;
    if (pollRef.current !== null) {
      window.clearInterval(pollRef.current);
      pollRef.current = null;
    }
    setError("");
    try {
      const res = await api<{ session_id: string; qr_url: string; expires_in: number }>(
        `./api/inbounds/${props.editing.id}/calls/vk-auth/start`,
        { method: "POST", body: {} },
      );
      setVkQr({ sessionId: res.session_id, url: res.qr_url, status: "pending" });
      const inboundId = props.editing.id;
      pollRef.current = window.setInterval(async () => {
        try {
          const poll = await api<{ status: string; applied?: boolean; error?: string; pool?: PoolSnapshot }>(
            `./api/inbounds/${inboundId}/calls/vk-auth/${encodeURIComponent(res.session_id)}`,
          );
          if (poll.status === "ok") {
            if (pollRef.current !== null) {
              window.clearInterval(pollRef.current);
              pollRef.current = null;
            }
            setVkQr({ sessionId: res.session_id, url: res.qr_url, status: "ok", error: poll.error });
            if (poll.pool) setPoolSnap(poll.pool);
            else void loadPool();
            props.toast(poll.applied ? "VK подключён, пул комнат обновлён" : "Вход выполнен, но ядро не ответило");
          } else if (poll.status === "expired" || poll.status === "error") {
            if (pollRef.current !== null) {
              window.clearInterval(pollRef.current);
              pollRef.current = null;
            }
            setVkQr({ sessionId: res.session_id, url: res.qr_url, status: poll.status, error: poll.error });
          }
        } catch {
          // ignore transient polling error
        }
      }, 2000);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Не удалось запустить VK QR");
    }
  }

  async function handleSave(ev: Event) {
    ev.preventDefault();
    setError("");
    setBusy(true);
    try {
      const payload = {
        name: name.trim() || schema?.label || protocol,
        protocol,
        node_id: nodeId,
        listen_port: Number(listenPort) || 0,
        domain: domain.trim(),
        settings,
      };
      if (props.editing) {
        await api(`./api/inbounds/${props.editing.id}`, { method: "PATCH", body: payload });
        props.toast("Инбаунд обновлён");
      } else {
        await api("./api/inbounds", { method: "POST", body: payload });
        props.toast("Инбаунд создан");
      }
      props.onSaved();
      props.onClose();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Ошибка сохранения");
    } finally {
      setBusy(false);
    }
  }

  function renderField(f: FieldSpec, forceRequired = false) {
    const val = settings[f.key];
    if (f.kind === "bool") {
      return (
        <div key={f.key} class="chk-row">
          <div>
            <div style="font-size:13px;font-weight:600">{f.label}</div>
            {f.help && <div class="field-help">{f.help}</div>}
          </div>
          <label class="switch">
            <input
              type="checkbox"
              checked={Boolean(val)}
              onChange={(e) => setField(f.key, (e.target as HTMLInputElement).checked)}
            />
            <span class="sw-track" />
          </label>
        </div>
      );
    }
    if (f.kind === "select") {
      return (
        <div key={f.key} class="field">
          <label>{f.label}</label>
          <select
            class="select"
            value={String(val ?? f.default ?? "")}
            onChange={(e) => setField(f.key, (e.target as HTMLSelectElement).value)}
          >
            {f.options.map((opt) => (
              <option key={opt.value} value={opt.value}>
                {opt.label}
              </option>
            ))}
          </select>
          {f.help && <span class="field-help">{f.help}</span>}
        </div>
      );
    }
    return (
      <div key={f.key} class="field">
        <label>{f.label}</label>
        <div class="inline-row">
          <input
            class={`input ${f.kind === "number" || f.kind === "secret" || f.kind === "domain" ? "mono" : ""}`}
            type={f.kind === "number" ? "number" : f.kind === "secret" ? "password" : "text"}
            value={String(val ?? "")}
            required={(f.required || forceRequired) && !f.generator}
            onInput={(e) => {
              const raw = (e.target as HTMLInputElement).value;
              setField(f.key, f.kind === "number" ? (raw === "" ? "" : Number(raw)) : raw);
            }}
          />
          {f.generator && (
            <button
              type="button"
              class="btn btn-sm"
              onClick={() => runGenerator(f.generator as string, f.key)}
            >
              Gen
            </button>
          )}
        </div>
        {f.help && <span class="field-help">{f.help}</span>}
      </div>
    );
  }

  const mainFields: Array<{ spec: FieldSpec; forceReq?: boolean }> = [];
  const advFields: Array<{ spec: FieldSpec; forceReq?: boolean }> = [];
  const decoyKind = String(settings.decoy_kind || "static");
  const webMode = String(settings.web_mode || "off");

  for (const f of schema?.fields || []) {
    if (protocol === "vless_cdn") {
      if (decoyKind === "webcam") {
        if (f.key === "decoy_theme") continue;
        if (f.key === "webcam_source") {
          mainFields.push({ spec: f, forceReq: true });
          continue;
        }
      } else {
        if (["webcam_source", "hls_time", "list_size", "idle_timeout", "weather_city"].includes(f.key)) continue;
      }
    } else if (protocol === "mtproxy") {
      if (webMode === "off" && ["web_domain", "ws_path", "web_internal_port"].includes(f.key)) continue;
      if (webMode === "web-only" && f.key === "domain_fronting_host") continue;
      if (webMode !== "off" && f.key === "web_domain") {
        mainFields.push({ spec: f, forceReq: true });
        continue;
      }
      if (webMode !== "off" && f.key === "ws_path") {
        mainFields.push({ spec: f });
        continue;
      }
    }
    if (f.advanced) advFields.push({ spec: f });
    else mainFields.push({ spec: f });
  }

  const roomList: PoolRoomInfo[] = Array.isArray(poolSnap?.rooms)
    ? poolSnap.rooms
    : Array.isArray(poolSnap?.slots)
      ? poolSnap.slots
      : [];

  return (
    <div class="backdrop center" onClick={props.onClose}>
      <div class="modal" onClick={(e) => e.stopPropagation()}>
        <div class="modal-head">
          <div class="card-title">
            {props.editing ? `Редактировать · ${props.editing.name}` : "Новый инбаунд"}
          </div>
          <button type="button" class="btn btn-sm btn-ghost" onClick={props.onClose}>
            ✕
          </button>
        </div>

        <form id="ib-form" class="modal-body" onSubmit={handleSave}>
          {error && <div class="login-err">{error}</div>}

          {!props.editing && (
            <div class="proto-pills">
              {protocols.map((p) => (
                <button
                  key={p.id}
                  type="button"
                  class={`proto-pill ${protocol === p.id ? "active" : ""}`}
                  onClick={() => setProtocol(p.id)}
                >
                  {p.label}
                </button>
              ))}
            </div>
          )}

          <div class="form-3">
            <div class="field">
              <label>Название</label>
              <input
                class="input"
                value={name}
                placeholder={schema?.label || protocol}
                onInput={(e) => setName((e.target as HTMLInputElement).value)}
              />
            </div>
            <div class="field">
              <label>Порт</label>
              <input
                class="input num"
                type="number"
                min={1}
                max={65535}
                value={listenPort}
                onInput={(e) => setListenPort((e.target as HTMLInputElement).value)}
              />
            </div>
            <div class="field">
              <label>Сервер</label>
              <select
                class="select"
                value={nodeId}
                disabled={Boolean(props.editing)}
                onChange={(e) => setNodeId((e.target as HTMLSelectElement).value)}
              >
                {props.nodes.map((n) => (
                  <option key={n.id} value={n.id}>
                    {n.name}
                  </option>
                ))}
              </select>
            </div>
          </div>

          {schema?.needs_domain && (
            <div class="field">
              <label>Домен</label>
              <input
                class="input mono"
                required
                placeholder="edge.example.com"
                value={domain}
                onInput={(e) => setDomain((e.target as HTMLInputElement).value)}
              />
            </div>
          )}

          {protocol === "amneziawg" && (
            <div class="note inline-row" style="justify-content:space-between;flex-wrap:wrap">
              <span>Быстрый генератор директив AmneziaWG ({String(settings.generation || "3.0")})</span>
              <button type="button" class="btn btn-sm btn-ink" onClick={applyAwgPreset}>
                Сгенерировать параметры
              </button>
            </div>
          )}

          {mainFields.map((item) => renderField(item.spec, Boolean(item.forceReq)))}

          {advFields.length > 0 && (
            <div class="mt-12">
              <button
                type="button"
                class="collapse-btn"
                onClick={() => setShowAdvanced(!showAdvanced)}
              >
                <span>Расширенные параметры ({advFields.length})</span>
                <span>{showAdvanced ? "−" : "+"}</span>
              </button>
              {showAdvanced && <div style="margin-top:12px">{advFields.map((item) => renderField(item.spec))}</div>}
            </div>
          )}

          {props.editing && protocol === "calls" && (
            <div class="mt-12">
              <div class="card">
                <div class="card-head">
                  <span class="card-title">VK RoomPool</span>
                  <div class="row-actions">
                    <button type="button" class="btn btn-sm btn-primary" onClick={() => void startVkQr()}>
                      Войти через VK (QR)
                    </button>
                    <button type="button" class="btn btn-sm" onClick={() => void loadPool()}>
                      Статус
                    </button>
                    <button type="button" class="btn btn-sm btn-ink" onClick={() => void rotatePool(-1)}>
                      Ротировать все
                    </button>
                  </div>
                </div>
                <div class="card-body">
                  {vkQr && (
                    <div class="note" style="margin-bottom:12px">
                      <div class="inline-row" style="align-items:flex-start;flex-wrap:wrap;gap:14px">
                        <QrCode value={vkQr.url} size={132} />
                        <div style="flex:1;min-width:180px">
                          <div style="font-weight:700;margin-bottom:6px">
                            {vkQr.status === "pending"
                              ? "Ожидание подтверждения в приложении VK..."
                              : vkQr.status === "ok"
                                ? "Вход выполнен"
                                : `Ошибка: ${vkQr.error || vkQr.status}`}
                          </div>
                          <a class="mono" style="font-size:11.5px;word-break:break-all" href={vkQr.url} target="_blank" rel="noreferrer">
                            {vkQr.url}
                          </a>
                          {vkQr.error && vkQr.status === "ok" && (
                            <div class="warn-c" style="font-size:11.5px;margin-top:6px">{vkQr.error}</div>
                          )}
                        </div>
                      </div>
                    </div>
                  )}

                  {poolSnap && (
                    <div class="inline-row mb-16" style="flex-wrap:wrap">
                      <span class="badge ok">активных: {Number(poolSnap.active_count || (poolSnap.join_links?.length ?? 0))}</span>
                      {poolSnap.ready_count !== undefined && <span class="badge">готовых: {Number(poolSnap.ready_count)}</span>}
                      {Number(poolSnap.error_count || 0) > 0 && <span class="badge err">ошибок: {Number(poolSnap.error_count)}</span>}
                    </div>
                  )}

                  {roomList.length > 0 && (
                    <div class="slot-grid">
                      {roomList.map((room, idx) => {
                        const slotIdx = room.slot ?? room.index ?? idx;
                        const st = String(room.status || room.state || (room.active ? "active" : "ready")).toLowerCase();
                        const cls = st.includes("err") || st.includes("fail") ? "err" : st.includes("active") || st.includes("ok") || st.includes("ready") ? "ok" : "";
                        return (
                          <div key={slotIdx} class={`slot-pill ${cls}`}>
                            <div>
                              <strong>#{slotIdx + 1}</strong> {st}
                            </div>
                            <button
                              type="button"
                              class="btn btn-sm"
                              style="height:24px;padding:0 7px;font-size:11px"
                              onClick={() => void rotatePool(slotIdx)}
                            >
                              Ротация
                            </button>
                          </div>
                        );
                      })}
                    </div>
                  )}

                  {poolErr && <div class="muted mb-16" style="font-size:12px">{poolErr}</div>}

                  <button
                    type="button"
                    class="collapse-btn"
                    onClick={() => setShowManualCookies(!showManualCookies)}
                  >
                    <span>Ручной ввод Cookie (резерв)</span>
                    <span>{showManualCookies ? "−" : "+"}</span>
                  </button>
                  {showManualCookies && (
                    <div class="inline-row mt-12">
                      <input
                        class="input mono"
                        type="password"
                        placeholder="Cookie header (remixnsid=...)"
                        value={vkCookies}
                        onInput={(e) => setVkCookies((e.target as HTMLInputElement).value)}
                      />
                      <button type="button" class="btn btn-sm" onClick={() => void saveVkCookies()}>
                        Сохранить
                      </button>
                    </div>
                  )}
                </div>
              </div>
            </div>
          )}

          {props.editing && (
            <div class="mt-12">
              <button type="button" class="btn btn-sm" onClick={() => void loadPreview()}>
                Предпросмотр конфига (без секретов)
              </button>
              {previewJson && (
                <pre class="code" style="margin-top:10px">
                  {previewJson}
                </pre>
              )}
            </div>
          )}
        </form>

        <div class="modal-foot">
          <button type="button" class="btn" onClick={props.onClose}>
            Отмена
          </button>
          <button type="submit" form="ib-form" class="btn btn-primary" disabled={busy}>
            {busy ? "Сохранение..." : props.editing ? "Сохранить" : "Создать"}
          </button>
        </div>
      </div>
    </div>
  );
}
