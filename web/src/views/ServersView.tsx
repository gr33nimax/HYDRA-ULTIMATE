import { useEffect, useState } from "preact/hooks";
import { api, copyToClipboard, fmtUptime, maskText, meterClass } from "../api";
import type { CascadeRecord, NodeRecord } from "../types";

interface ServersViewProps {
  privacy: boolean;
  onNodesChanged: () => void;
  onPendingChange: () => void;
  askConfirm: (cfg: { title: string; message: string; confirmLabel?: string; danger?: boolean; onConfirm: () => void | Promise<void> }) => void;
  toast: (msg: string) => void;
}

export function ServersView(props: ServersViewProps) {
  const [nodes, setNodes] = useState<NodeRecord[]>([]);
  const [cascades, setCascades] = useState<CascadeRecord[]>([]);

  const [showEnroll, setShowEnroll] = useState(false);
  const [enrollName, setEnrollName] = useState("");
  const [enrollResult, setEnrollResult] = useState<{ token: string; command: string; expires_at: number } | null>(null);

  const [editing, setEditing] = useState<NodeRecord | null>(null);
  const [editName, setEditName] = useState("");
  const [editHost, setEditHost] = useState("");
  const [editRole, setEditRole] = useState("edge");

  const [newCascade, setNewCascade] = useState<CascadeRecord>({
    entry_node_id: "",
    exit_node_id: "",
    label: "",
    enabled: true,
  });

  async function loadNodes() {
    const res = await api<{ nodes: NodeRecord[]; cascades: CascadeRecord[] }>("./api/nodes");
    setNodes(res.nodes);
    setCascades(res.cascades || []);
    if (res.nodes.length >= 2 && !newCascade.entry_node_id) {
      setNewCascade({
        entry_node_id: res.nodes[0].id,
        exit_node_id: res.nodes[1].id,
        label: `${res.nodes[0].name} → ${res.nodes[1].name}`,
        enabled: true,
      });
    }
  }

  useEffect(() => {
    void loadNodes();
  }, []);

  async function toggleInSub(node: NodeRecord) {
    await api(`./api/nodes/${encodeURIComponent(node.id)}`, {
      method: "PATCH",
      body: { in_subscription: !node.in_subscription },
    });
    props.toast(node.in_subscription ? "Узел исключён из подписки" : "Узел добавлен в подписку");
    await loadNodes();
    props.onNodesChanged();
  }

  async function saveEdit(ev: Event) {
    ev.preventDefault();
    if (!editing) return;
    await api(`./api/nodes/${encodeURIComponent(editing.id)}`, {
      method: "PATCH",
      body: { name: editName.trim(), host: editHost.trim(), role: editRole },
    });
    setEditing(null);
    props.toast("Сервер обновлён");
    await loadNodes();
    props.onNodesChanged();
  }

  function deleteNode(node: NodeRecord) {
    props.askConfirm({
      title: "Удалить сервер?",
      message: `Узел «${node.name}» будет отключён и удалён вместе со связанными каскадами.`,
      confirmLabel: "Удалить",
      danger: true,
      onConfirm: async () => {
        try {
          await api(`./api/nodes/${encodeURIComponent(node.id)}`, { method: "DELETE" });
          props.toast("Сервер удалён");
          await loadNodes();
          props.onNodesChanged();
          props.onPendingChange();
        } catch (err) {
          props.toast(err instanceof Error ? err.message : "Ошибка удаления");
        }
      },
    });
  }

  async function createEnroll(ev: Event) {
    ev.preventDefault();
    const res = await api<{ token: string; command: string; expires_at: number }>("./api/nodes/enroll-token", {
      method: "POST",
      body: { name: enrollName.trim() || "Edge Node" },
    });
    setEnrollResult(res);
  }

  async function saveCascades(next: CascadeRecord[]) {
    const res = await api<{ cascades: CascadeRecord[] }>("./api/nodes/cascade", { method: "PUT", body: { cascades: next } });
    setCascades(res.cascades || next);
    props.toast("Каскады сохранены");
    props.onPendingChange();
  }

  const nodeMap = new Map(nodes.map((n) => [n.id, n]));

  return (
    <div>
      <div class="page-head">
        <div>
          <h1 class="page-title">Серверы</h1>
          <p class="page-sub">Главный узел, edge/exit-ноды (mTLS) и двухшаговые каскады.</p>
        </div>
        <button
          type="button"
          class="btn btn-primary"
          onClick={() => {
            setEnrollResult(null);
            setEnrollName("");
            setShowEnroll(true);
          }}
        >
          + Подключить сервер
        </button>
      </div>

      <div class="grid-3">
        {nodes.map((n) => (
          <div key={n.id} class={`card srv-card ${n.id === "local" || n.role === "primary" ? "primary" : ""}`}>
            <div class="inline-row" style="justify-content:space-between;align-items:flex-start">
              <div style="min-width:0">
                <div style="font-size:16px;font-weight:800" class="truncate">
                  {n.name}
                </div>
                <div class={`mono muted ${props.privacy && n.host ? "priv-blur" : ""}`} style="font-size:12px">
                  {n.host ? maskText(n.host, props.privacy) : "IP не задан"}
                </div>
              </div>
              {n.id === "local" ? (
                <span class={`badge ${n.status === "online" ? "ok" : "warn"}`}>{n.status}</span>
              ) : (
                <span class={`badge ${n.connected ? "ok" : "warn"}`}>
                  {n.connected ? "WS online" : "оффлайн"}
                </span>
              )}
            </div>

            <div class="mini-meters">
              <div class="mm-row">
                <span class="muted">CPU</span>
                <div class="bar">
                  <div class={`bar-fill ${meterClass(n.cpu_pct)}`} style={`width:${Math.min(100, Math.round(n.cpu_pct))}%`} />
                </div>
                <span class="num right">{Math.round(n.cpu_pct)}%</span>
              </div>
              <div class="mm-row">
                <span class="muted">RAM</span>
                <div class="bar">
                  <div class={`bar-fill ${meterClass(n.ram_pct)}`} style={`width:${Math.min(100, Math.round(n.ram_pct))}%`} />
                </div>
                <span class="num right">{Math.round(n.ram_pct)}%</span>
              </div>
              <div class="mm-row">
                <span class="muted">SSD</span>
                <div class="bar">
                  <div class={`bar-fill ${meterClass(n.disk_pct)}`} style={`width:${Math.min(100, Math.round(n.disk_pct))}%`} />
                </div>
                <span class="num right">{Math.round(n.disk_pct)}%</span>
              </div>
            </div>

            <div class="inline-row" style="justify-content:space-between;font-size:12px">
              <span class="mono muted">
                {n.role} · {fmtUptime(n.uptime_sec)}
              </span>
              <label class="switch">
                <input type="checkbox" checked={n.in_subscription} onChange={() => void toggleInSub(n)} />
                <span class="sw-track" />
                <span class="muted" style="font-size:11.5px">в подписке</span>
              </label>
            </div>

            <div class="inline-row" style="justify-content:flex-end">
              <button
                type="button"
                class="btn btn-sm"
                onClick={() => {
                  setEditing(n);
                  setEditName(n.name);
                  setEditHost(n.host);
                  setEditRole(n.role);
                }}
              >
                Изменить
              </button>
              {n.id !== "local" && (
                <button type="button" class="btn btn-sm btn-danger" onClick={() => deleteNode(n)}>
                  Удалить
                </button>
              )}
            </div>
          </div>
        ))}
      </div>

      <div class="card">
        <div class="card-head">
          <div class="card-title">Каскады (entry → exit)</div>
        </div>
        <div class="card-body">
          {cascades.map((c, idx) => {
            const exitNode = nodeMap.get(c.exit_node_id);
            const missingIp = !exitNode || !exitNode.host?.trim();
            return (
              <div key={idx} class="chk-row" style="flex-wrap:wrap">
                <div>
                  <strong>{c.label || `${c.entry_node_id} → ${c.exit_node_id}`}</strong>
                  <div class="mono muted" style="font-size:11.5px">
                    {c.entry_node_id} → {c.exit_node_id}
                    {c.transit_port ? ` · :${c.transit_port}` : ""}
                  </div>
                  {missingIp && (
                    <div class="warn-c" style="font-size:11.5px;margin-top:3px">
                      У exit-узла «{exitNode?.name || c.exit_node_id}» не задан IP/Host — укажите его перед применением.
                    </div>
                  )}
                </div>
                <div class="inline-row">
                  <label class="switch">
                    <input
                      type="checkbox"
                      checked={c.enabled}
                      onChange={() => {
                        const next = cascades.map((x, i) => (i === idx ? { ...x, enabled: !x.enabled } : x));
                        void saveCascades(next);
                      }}
                    />
                    <span class="sw-track" />
                  </label>
                  <button
                    type="button"
                    class="btn btn-sm btn-danger"
                    onClick={() =>
                      props.askConfirm({
                        title: "Удалить каскад?",
                        message: `Связка «${c.label || `${c.entry_node_id} → ${c.exit_node_id}`}» будет удалена.`,
                        confirmLabel: "Удалить",
                        danger: true,
                        onConfirm: () => saveCascades(cascades.filter((_, i) => i !== idx)),
                      })
                    }
                  >
                    Удалить
                  </button>
                </div>
              </div>
            );
          })}

          {nodes.length >= 2 ? (
            <div class="form-3 mt-12">
              <select
                class="select"
                value={newCascade.entry_node_id}
                onChange={(e) => setNewCascade({ ...newCascade, entry_node_id: (e.target as HTMLSelectElement).value })}
              >
                <option value="">Entry узел</option>
                {nodes.map((n) => (
                  <option key={n.id} value={n.id}>
                    {n.name}
                  </option>
                ))}
              </select>
              <select
                class="select"
                value={newCascade.exit_node_id}
                onChange={(e) => setNewCascade({ ...newCascade, exit_node_id: (e.target as HTMLSelectElement).value })}
              >
                <option value="">Exit узел</option>
                {nodes.map((n) => (
                  <option key={n.id} value={n.id}>
                    {n.name}
                  </option>
                ))}
              </select>
              <button
                type="button"
                class="btn btn-ink"
                disabled={!newCascade.entry_node_id || !newCascade.exit_node_id || newCascade.entry_node_id === newCascade.exit_node_id}
                onClick={() => {
                  const next = [
                    ...cascades,
                    {
                      ...newCascade,
                      label: newCascade.label || `${newCascade.entry_node_id} → ${newCascade.exit_node_id}`,
                    },
                  ];
                  void saveCascades(next);
                }}
              >
                Добавить каскад
              </button>
            </div>
          ) : (
            <div class="note" style="margin:0">
              Для настройки каскада подключите минимум второй сервер (exit).
            </div>
          )}
        </div>
      </div>

      {showEnroll && (
        <div class="backdrop center" onClick={() => setShowEnroll(false)}>
          <div class="modal sm" onClick={(e) => e.stopPropagation()}>
            <div class="modal-head">
              <div class="card-title">Подключить сервер</div>
              <button type="button" class="btn btn-sm btn-ghost" onClick={() => setShowEnroll(false)}>
                ✕
              </button>
            </div>
            {!enrollResult ? (
              <form onSubmit={createEnroll}>
                <div class="modal-body">
                  <div class="field">
                    <label>Имя узла</label>
                    <input
                      class="input"
                      autoFocus
                      required
                      value={enrollName}
                      onInput={(e) => setEnrollName((e.target as HTMLInputElement).value)}
                      placeholder="fi-helsinki-01"
                    />
                  </div>
                  <div class="note" style="margin:0">
                    Одноразовый токен действует 15 минут.
                  </div>
                </div>
                <div class="modal-foot">
                  <button type="button" class="btn" onClick={() => setShowEnroll(false)}>
                    Отмена
                  </button>
                  <button type="submit" class="btn btn-primary">
                    Выпустить токен
                  </button>
                </div>
              </form>
            ) : (
              <div>
                <div class="modal-body">
                  <div class="note">Запустите команду на новом VPS:</div>
                  <pre class="code" style="white-space:pre-wrap;word-break:break-all">{enrollResult.command}</pre>
                </div>
                <div class="modal-foot">
                  <button
                    type="button"
                    class="btn btn-ink"
                    onClick={async () => {
                      if (await copyToClipboard(enrollResult.command)) props.toast("Команда скопирована");
                    }}
                  >
                    Копировать команду
                  </button>
                  <button type="button" class="btn" onClick={() => setShowEnroll(false)}>
                    Готово
                  </button>
                </div>
              </div>
            )}
          </div>
        </div>
      )}

      {editing && (
        <div class="backdrop center" onClick={() => setEditing(null)}>
          <div class="modal sm" onClick={(e) => e.stopPropagation()}>
            <div class="modal-head">
              <div class="card-title">Редактировать сервер</div>
              <button type="button" class="btn btn-sm btn-ghost" onClick={() => setEditing(null)}>
                ✕
              </button>
            </div>
            <form onSubmit={saveEdit}>
              <div class="modal-body">
                <div class="field">
                  <label>Имя</label>
                  <input class="input" value={editName} onInput={(e) => setEditName((e.target as HTMLInputElement).value)} />
                </div>
                <div class="field">
                  <label>IP / Host</label>
                  <input class="input mono" value={editHost} onInput={(e) => setEditHost((e.target as HTMLInputElement).value)} />
                </div>
                <div class="field">
                  <label>Роль</label>
                  <select class="select" value={editRole} onChange={(e) => setEditRole((e.target as HTMLSelectElement).value)}>
                    <option value="primary">primary</option>
                    <option value="edge">edge</option>
                    <option value="exit">exit</option>
                  </select>
                </div>
              </div>
              <div class="modal-foot">
                <button type="button" class="btn" onClick={() => setEditing(null)}>
                  Отмена
                </button>
                <button type="submit" class="btn btn-primary">
                  Сохранить
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  );
}
