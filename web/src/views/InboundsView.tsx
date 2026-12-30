import { useState } from "preact/hooks";
import { api, maskText } from "../api";
import type { InboundRecord, SchemasResponse } from "../types";

interface InboundsViewProps {
  inbounds: InboundRecord[];
  schemas: SchemasResponse;
  privacy: boolean;
  onAdd: () => void;
  onEdit: (ib: InboundRecord) => void;
  onChanged: () => void;
  askConfirm: (cfg: { title: string; message: string; confirmLabel?: string; danger?: boolean; onConfirm: () => void | Promise<void> }) => void;
  toast: (msg: string) => void;
}

export function InboundsView(props: InboundsViewProps) {
  const [search, setSearch] = useState("");
  const [statusFilter, setStatusFilter] = useState<"all" | "on" | "off">("all");
  const [busyId, setBusyId] = useState<string | null>(null);

  const schemaMap = new Map(props.schemas.protocols.map((p) => [p.id, p]));
  const q = search.trim().toLowerCase();

  const filtered = props.inbounds.filter((ib) => {
    if (statusFilter === "on" && !ib.enabled) return false;
    if (statusFilter === "off" && ib.enabled) return false;
    if (!q) return true;
    return (
      ib.name.toLowerCase().includes(q) ||
      ib.protocol.toLowerCase().includes(q) ||
      ib.domain.toLowerCase().includes(q) ||
      String(ib.listen_port).includes(q)
    );
  });

  async function toggleEnabled(ib: InboundRecord) {
    setBusyId(ib.id);
    try {
      await api(`./api/inbounds/${ib.id}`, {
        method: "PATCH",
        body: { enabled: !ib.enabled },
      });
      props.toast(ib.enabled ? "Инбаунд выключен" : "Инбаунд включён");
      props.onChanged();
    } catch (err) {
      props.toast(err instanceof Error ? err.message : "Ошибка");
    } finally {
      setBusyId(null);
    }
  }

  async function duplicateInbound(ib: InboundRecord) {
    setBusyId(ib.id);
    try {
      await api(`./api/inbounds/${ib.id}/duplicate`, { method: "POST", body: {} });
      props.toast("Копия создана (выключена)");
      props.onChanged();
    } catch (err) {
      props.toast(err instanceof Error ? err.message : "Ошибка копирования");
    } finally {
      setBusyId(null);
    }
  }

  function deleteInbound(ib: InboundRecord) {
    props.askConfirm({
      title: "Удалить инбаунд?",
      message: `Инбаунд «${ib.name}» (${ib.protocol}:${ib.listen_port}) будет удалён. Для применения к ядру потребуется нажать «Применить».`,
      confirmLabel: "Удалить",
      danger: true,
      onConfirm: async () => {
        setBusyId(ib.id);
        try {
          await api(`./api/inbounds/${ib.id}`, { method: "DELETE" });
          props.toast("Инбаунд удалён");
          props.onChanged();
        } catch (err) {
          props.toast(err instanceof Error ? err.message : "Ошибка удаления");
        } finally {
          setBusyId(null);
        }
      },
    });
  }

  return (
    <div>
      <div class="page-head">
        <div>
          <h1 class="page-title">Инбаунды</h1>
          <p class="page-sub">
            Единый конструктор всех {props.schemas.protocols.length} протоколов ядра. Изменения применяются пакетно.
          </p>
        </div>
        <button type="button" class="btn btn-primary" onClick={props.onAdd}>
          + Добавить инбаунд
        </button>
      </div>

      <div class="card">
        <div class="toolbar">
          <div class="inline-row" style="flex:1;min-width:220px;max-width:420px">
            <input
              class="input"
              placeholder="Поиск по имени, протоколу, порту..."
              value={search}
              onInput={(e) => setSearch((e.target as HTMLInputElement).value)}
            />
          </div>
          <div class="chip-row">
            <button
              type="button"
              class={`chip ${statusFilter === "all" ? "active" : ""}`}
              onClick={() => setStatusFilter("all")}
            >
              Все ({props.inbounds.length})
            </button>
            <button
              type="button"
              class={`chip ${statusFilter === "on" ? "active" : ""}`}
              onClick={() => setStatusFilter("on")}
            >
              Активные ({props.inbounds.filter((i) => i.enabled).length})
            </button>
            <button
              type="button"
              class={`chip ${statusFilter === "off" ? "active" : ""}`}
              onClick={() => setStatusFilter("off")}
            >
              Выкл ({props.inbounds.filter((i) => !i.enabled).length})
            </button>
          </div>
        </div>

        <div class="table-wrap">
          <table class="tbl">
            <thead>
              <tr>
                <th style="width:68px">Вкл</th>
                <th>Имя</th>
                <th>Протокол</th>
                <th>Порт</th>
                <th>Домен</th>
                <th>Узел</th>
                <th class="right">Действия</th>
              </tr>
            </thead>
            <tbody>
              {filtered.map((ib) => {
                const sc = schemaMap.get(ib.protocol);
                const isSingleton = sc?.cardinality === "singleton";
                return (
                  <tr key={ib.id}>
                    <td>
                      <label class="switch">
                        <input
                          type="checkbox"
                          checked={ib.enabled}
                          disabled={busyId === ib.id}
                          onChange={() => void toggleEnabled(ib)}
                        />
                        <span class="sw-track" />
                      </label>
                    </td>
                    <td class="row-click" onClick={() => props.onEdit(ib)}>
                      <strong>{ib.name}</strong>
                      <div class="mono muted" style="font-size:11px">
                        {ib.tag}
                      </div>
                    </td>
                    <td>
                      <span class="badge">{sc?.label || ib.protocol}</span>
                    </td>
                    <td class="num">
                      {ib.listen_port}
                      {ib.internal_port ? (
                        <span class="muted" style="font-size:11px"> → {ib.internal_port}</span>
                      ) : null}
                    </td>
                    <td class={`mono muted ${props.privacy && ib.domain ? "priv-blur" : ""}`}>
                      {ib.domain ? maskText(ib.domain, props.privacy) : "—"}
                    </td>
                    <td class="mono muted">{ib.node_id}</td>
                    <td class="right">
                      <div class="row-actions">
                        {!isSingleton && (
                          <button
                            type="button"
                            class="btn btn-sm"
                            disabled={busyId === ib.id}
                            onClick={() => void duplicateInbound(ib)}
                          >
                            Копия
                          </button>
                        )}
                        <button type="button" class="btn btn-sm" onClick={() => props.onEdit(ib)}>
                          Изменить
                        </button>
                        <button
                          type="button"
                          class="btn btn-sm btn-danger"
                          disabled={busyId === ib.id}
                          onClick={() => void deleteInbound(ib)}
                        >
                          Удалить
                        </button>
                      </div>
                    </td>
                  </tr>
                );
              })}
              {filtered.length === 0 && (
                <tr>
                  <td colSpan={7} class="muted" style="text-align:center;padding:24px">
                    Инбаунды не найдены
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
