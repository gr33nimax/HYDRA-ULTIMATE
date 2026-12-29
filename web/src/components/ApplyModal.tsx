import { useEffect, useState } from "preact/hooks";
import { api, streamJobEvents } from "../api";
import type { PendingResponse } from "../types";

interface ApplyModalProps {
  pending: PendingResponse;
  onClose: () => void;
  onApplied: () => void;
}

export function ApplyModal({ pending, onClose, onApplied }: ApplyModalProps) {
  const [jobId, setJobId] = useState<string | null>(null);
  const [logs, setLogs] = useState<string[]>([]);
  const [status, setStatus] = useState<"idle" | "running" | "ok" | "failed">("idle");
  const [summary, setSummary] = useState("");

  useEffect(() => {
    if (!jobId) return;
    return streamJobEvents(
      jobId,
      (line) => setLogs((prev) => [...prev, line]),
      (st, sum) => {
        setStatus(st === "ok" ? "ok" : "failed");
        setSummary(sum);
        if (st === "ok") onApplied();
      },
      (msg) => {
        setLogs((prev) => [...prev, msg]);
        setStatus("failed");
      },
    );
  }, [jobId]);

  async function startApply() {
    setLogs([]);
    setSummary("");
    setStatus("running");
    try {
      const res = await api<{ job_id: string }>("./api/apply", { method: "POST", body: {} });
      setJobId(res.job_id);
    } catch (err) {
      setStatus("failed");
      setSummary(err instanceof Error ? err.message : "Ошибка запуска");
    }
  }

  return (
    <div class="backdrop center" onClick={status === "running" ? undefined : onClose}>
      <div class="modal" onClick={(e) => e.stopPropagation()}>
        <div class="modal-head">
          <div class="card-title">Применение конфигурации ({pending.count})</div>
          <button type="button" class="btn btn-sm btn-ghost" disabled={status === "running"} onClick={onClose}>
            ✕
          </button>
        </div>
        <div class="modal-body">
          {pending.items.length > 0 && status === "idle" && (
            <div class="mb-16">
              <div class="note">
                Изменения будут проверены перед заменой живых конфигов. При ошибке сработает автоматический откат.
              </div>
              {pending.items.slice(-10).map((it, i) => (
                <div key={i} class="kv">
                  <span class="mono" style="font-size:12px">
                    {it.reason}
                  </span>
                </div>
              ))}
            </div>
          )}
          {status !== "idle" && (
            <div>
              <div class="inline-row mb-16" style="justify-content:space-between">
                <span
                  class={`badge ${status === "ok" ? "ok" : status === "failed" ? "err" : "warn"}`}
                >
                  {status === "running" ? "Применение..." : status === "ok" ? "Готово" : "Ошибка"}
                </span>
                {summary && <span class="mono muted" style="font-size:12px">{summary}</span>}
              </div>
              <pre class="code">{logs.join("\n") || "Ожидание лога..."}</pre>
            </div>
          )}
        </div>
        <div class="modal-foot">
          <button type="button" class="btn" disabled={status === "running"} onClick={onClose}>
            Закрыть
          </button>
          {status === "idle" && (
            <button type="button" class="btn btn-primary" onClick={startApply}>
              Применить сейчас
            </button>
          )}
          {status === "failed" && (
            <button type="button" class="btn btn-primary" onClick={startApply}>
              Повторить
            </button>
          )}
        </div>
      </div>
    </div>
  );
}
