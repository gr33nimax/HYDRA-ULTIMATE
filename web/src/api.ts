let csrfToken = "";

export function setCsrfToken(token: string | undefined): void {
  csrfToken = token || "";
}

export class ApiError extends Error {
  status: number;
  constructor(status: number, message: string) {
    super(message);
    this.status = status;
  }
}

export async function api<T>(
  path: string,
  options: { method?: string; body?: unknown } = {},
): Promise<T> {
  const method = options.method || "GET";
  const headers: Record<string, string> = { Accept: "application/json" };
  let body: string | undefined;
  if (options.body !== undefined) {
    headers["Content-Type"] = "application/json";
    body = JSON.stringify(options.body);
  }
  if (["POST", "PUT", "PATCH", "DELETE"].includes(method.toUpperCase()) && csrfToken) {
    headers["X-CSRF-Token"] = csrfToken;
  }
  const cleanPath = path.startsWith("./") ? path : `./${path.replace(/^\/+/, "")}`;
  const resp = await fetch(cleanPath, {
    method,
    headers,
    body,
    credentials: "same-origin",
  });
  const text = await resp.text();
  let data: unknown = null;
  if (text) {
    try {
      data = JSON.parse(text);
    } catch {
      data = { detail: text };
    }
  }
  if (!resp.ok) {
    const msg =
      (data && typeof data === "object" && "detail" in data ? String((data as { detail: unknown }).detail) : "") ||
      (data && typeof data === "object" && "error" in data ? String((data as { error: unknown }).error) : "") ||
      `HTTP ${resp.status}`;
    throw new ApiError(resp.status, msg);
  }
  return (data ?? {}) as T;
}

export function streamJobEvents(
  jobId: string,
  onLog: (line: string) => void,
  onDone: (status: string, summary: string) => void,
  onError: (msg: string) => void,
): () => void {
  const es = new EventSource(`./api/jobs/${encodeURIComponent(jobId)}/events`, { withCredentials: true });
  es.addEventListener("log", (ev) => {
    try {
      const parsed = JSON.parse((ev as MessageEvent).data) as { message?: string };
      if (parsed.message) onLog(parsed.message);
    } catch {
      // ignore malformed chunk
    }
  });
  es.addEventListener("done", (ev) => {
    try {
      const parsed = JSON.parse((ev as MessageEvent).data) as { status?: string; summary?: string };
      onDone(parsed.status || "ok", parsed.summary || "");
    } catch {
      onDone("ok", "");
    }
    es.close();
  });
  es.onerror = () => {
    onError("Поток событий прерван");
    es.close();
  };
  return () => es.close();
}

export function fmtBytes(bytes: number): string {
  if (!bytes || bytes <= 0) return "0 Б";
  const units = ["Б", "КБ", "МБ", "ГБ", "ТБ"];
  let idx = 0;
  let val = bytes;
  while (val >= 1024 && idx < units.length - 1) {
    val /= 1024;
    idx += 1;
  }
  return `${val >= 100 || idx === 0 ? val.toFixed(0) : val.toFixed(1)} ${units[idx]}`;
}

export function fmtUptime(sec: number): string {
  if (!sec || sec <= 0) return "—";
  const d = Math.floor(sec / 86400);
  const h = Math.floor((sec % 86400) / 3600);
  const m = Math.floor((sec % 3600) / 60);
  if (d > 0) return `${d}д ${h}ч`;
  if (h > 0) return `${h}ч ${m}м`;
  return `${m}м`;
}

export function fmtTs(ts: number | null | undefined): string {
  if (!ts) return "—";
  const d = new Date(ts * 1000);
  return d.toLocaleString("ru-RU", {
    day: "2-digit",
    month: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
  });
}

export async function copyToClipboard(text: string): Promise<boolean> {
  try {
    await navigator.clipboard.writeText(text);
    return true;
  } catch {
    const ta = document.createElement("textarea");
    ta.value = text;
    ta.style.position = "fixed";
    ta.style.opacity = "0";
    document.body.appendChild(ta);
    ta.select();
    const ok = document.execCommand("copy");
    document.body.removeChild(ta);
    return ok;
  }
}

export function meterClass(pct: number): string {
  if (pct >= 85) return "err";
  if (pct >= 65) return "warn";
  return "ok";
}

export function maskText(value: string, privacy: boolean): string {
  if (!privacy || !value) return value;
  return "••••••••••••";
}

export function downloadTextFile(filename: string, content: string): void {
  const blob = new Blob([content], { type: "text/plain;charset=utf-8" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  window.setTimeout(() => {
    URL.revokeObjectURL(url);
    a.remove();
  }, 250);
}
