import { useEffect, useState } from "preact/hooks";
import { api, ApiError } from "../api";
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
  const [settings, setSettings] = useState<Record<string, unknown>>(() => {
    if (props.editing) return { ...props.editing.settings };
    const init: Record<string, unknown> = {};
    for (const f of schema?.fields || []) {
      if (f.default !== null && f.default !== undefined) init[f.key] = f.default;
    }
    return init;
  });
  const [showAdvanced, setShowAdvanced] = useState(false);
  const [previewJson, setPreviewJson] = useState<string | null>(null);
  const [poolJson, setPoolJson] = useState<string | null>(null);
  const [vkCookies, setVkCookies] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");

  useEffect(() => {
    if (props.editing) return;
    const sc = protocols.find((p) => p.id === protocol);
    if (!sc) return;
    setListenPort(String(sc.default_port));
    const init: Record<string, unknown> = {};
    for (const f of sc.fields) {
      if (f.default !== null && f.default !== undefined) init[f.key] = f.default;
    }
    setSettings(init);
    setDomain("");
  }, [protocol]);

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
    try {
      const res = await api<Record<string, unknown>>(`./api/inbounds/${props.editing.id}/calls/pool`);
      setPoolJson(JSON.stringify(res, null, 2));
    } catch (err) {
      setPoolJson(err instanceof Error ? err.message : "Недоступно");
    }
  }

  async function rotatePool() {
    if (!props.editing) return;
    try {
      const res = await api<Record<string, unknown>>(`./api/inbounds/${props.editing.id}/calls/rotate`, {
        method: "POST",
        body: { slot: -1 },
      });
      setPoolJson(JSON.stringify(res, null, 2));
      props.toast("Запущена ротация комнат");
    } catch (err) {
      setError(err instanceof Error ? err.message : "Ошибка ротации");
    }
  }

  async function saveVkCookies() {
    if (!props.editing || !vkCookies.trim()) return;
    try {
      const res = await api<Record<string, unknown>>(`./api/inbounds/${props.editing.id}/calls/credentials`, {
        method: "POST",
        body: { cookie_header: vkCookies.trim(), validate: true, bootstrap: true },
      });
      setVkCookies("");
      setPoolJson(JSON.stringify(res, null, 2));
      props.toast("Куки VK сохранены");
    } catch (err) {
      setError(err instanceof Error ? err.message : "Ошибка сохранения куки");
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

  function renderField(f: FieldSpec) {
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
            required={f.required && !f.generator}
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

  const mainFields = (schema?.fields || []).filter((f) => !f.advanced);
  const advFields = (schema?.fields || []).filter((f) => f.advanced);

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

          {mainFields.map(renderField)}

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
              {showAdvanced && <div style="margin-top:12px">{advFields.map(renderField)}</div>}
            </div>
          )}

          {props.editing && protocol === "calls" && (
            <div class="mt-12">
              <div class="card">
                <div class="card-head">
                  <span class="card-title">VK RoomPool</span>
                  <div class="row-actions">
                    <button type="button" class="btn btn-sm" onClick={loadPool}>
                      Статус
                    </button>
                    <button type="button" class="btn btn-sm btn-ink" onClick={rotatePool}>
                      Ротация
                    </button>
                  </div>
                </div>
                <div class="card-body">
                  <div class="inline-row mb-16">
                    <input
                      class="input mono"
                      type="password"
                      placeholder="Cookie header (remixnsid=...)"
                      value={vkCookies}
                      onInput={(e) => setVkCookies((e.target as HTMLInputElement).value)}
                    />
                    <button type="button" class="btn btn-sm" onClick={saveVkCookies}>
                      Обновить куки
                    </button>
                  </div>
                  {poolJson && <pre class="code">{poolJson}</pre>}
                </div>
              </div>
            </div>
          )}

          {props.editing && (
            <div class="mt-12">
              <button type="button" class="btn btn-sm" onClick={loadPreview}>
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
