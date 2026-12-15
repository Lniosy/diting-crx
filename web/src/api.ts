const API = "/api";

export type Severity = "critical" | "high" | "medium" | "low" | "info";

export interface Finding {
  id: string;
  rule_id: string;
  title: string;
  severity: Severity;
  category: string;
  confidence: "confirmed" | "likely" | "possible";
  description: string;
  impact: string;
  remediation: string;
  cwe?: string;
  tags: string[];
  file: string;
  line: number;
  snippet: string;
  evidence: string;
  source: "static" | "dynamic";
  dynamic_proof?: string;
  poc?: string;
  occurrences?: number;
  llm?: { verdict: string; reason: string; poc: string; confidence?: number };
}

export interface Check {
  id: string;
  kind: string;
  title: string;
  severity: Severity;
  status: "confirmed" | "blocked" | "not_applicable" | "error";
  evidence: string;
  impact: string;
}

export interface Sample {
  name: string;
  version: string;
  manifest_version: number;
  description: string;
  author?: string;
  homepage_url?: string;
  ext_id: string;
  runtime_id: string;
  container: string;
  signature: "verified" | "invalid" | "unverified" | "none";
  signature_note: string;
  crx_sha256: string;
  size: number;
  file_count: number;
  permissions: string[];
  host_permissions: string[];
  optional_permissions: string[];
  host_scope: string;
  content_script_scope: string;
  content_scripts: { matches: string[]; js: string[]; run_at: string; all_frames: boolean; world: string }[];
  web_accessible_resources: { resources: string[]; matches: string[]; use_dynamic_url: boolean }[];
  externally_connectable: { matches?: string[]; ids?: string[] };
  csp: string;
  update_url: string;
  background: Record<string, unknown>;
  popup: string;
  entry_points: { type: string; path: string }[];
  min_chrome: string;
  store: { id?: string; name?: string; users?: string; rating?: string; rating_count?: string; updated?: string; url?: string; icon?: string; description?: string };
}

export interface TaskResult {
  sample: Sample;
  stats: { severity_counts: Record<string, number>; file_count: number; js_files: number; total_bytes: number };
  findings: Finding[];
  dynamic: {
    ok: boolean;
    engine: string;
    ext_id: string;
    duration: number;
    checks: Check[];
    requests: { host: string; count: number }[];
    screenshots: string[];
    console: string[];
    errors: string[];
  };
  endpoints: { host: string; urls: string[]; files: string[] }[];
  capabilities: { key: string; label: string; level: string; description: string; evidence: string; file?: string; line?: number }[];
  obfuscation: { files: number; avg_score: number; worst: number };
  score: number;
  verdict: string;
  summary: string;
  agent: { mode: string; model: string };
  coverage: { item: string; status: string }[];
  reports?: string[];
}

export interface Task {
  id: string;
  created_at: number;
  updated_at: number;
  status: "queued" | "running" | "done" | "failed";
  stage: string;
  progress: number;
  source: string;
  source_ref: string;
  sample_name: string;
  verdict: string;
  score: number;
  error: string;
  result: TaskResult;
}

export interface TaskSummary {
  id: string;
  created_at: number;
  updated_at: number;
  status: Task["status"];
  stage: string;
  progress: number;
  source: string;
  sample_name: string;
  verdict: string;
  score: number;
  error: string;
}

export interface EventItem {
  seq: number;
  ts: number;
  stage: string;
  agent: string;
  level: "info" | "ok" | "warn" | "error";
  message: string;
}

export interface StoreItem {
  id: string;
  name: string;
  slug: string;
  rating: string;
  description: string;
  url: string;
}

export interface Health {
  ok: boolean;
  version: string;
  chrome: string;
  llm: { configured: boolean; model: string; base_url: string; enabled: boolean; key_hint: string };
  dynamic: { enabled: boolean; headless: boolean };
  data_dir: string;
}

export interface RuleItem {
  id: string;
  title: string;
  severity: Severity;
  category: string;
  description: string;
  impact: string;
  remediation: string;
  cwe: string;
  tags: string[];
}

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  const res = await fetch(API + path, init);
  if (!res.ok) {
    let detail = res.statusText;
    try {
      const data = await res.json();
      detail = data.detail || detail;
    } catch {
      /* ignore */
    }
    throw new Error(detail);
  }
  return (await res.json()) as T;
}

export const api = {
  health: () => request<Health>("/health"),
  stats: () => request<{ tasks: number; done: number; avg_score: number }>("/stats"),
  tasks: (limit = 30) => request<{ tasks: TaskSummary[] }>(`/tasks?limit=${limit}`),
  task: (id: string) => request<Task>(`/tasks/${id}`),
  rules: () => request<{ rules: RuleItem[]; count: number }>("/rules"),
  config: () => request<{ llm: Health["llm"]; dynamic: Health["dynamic"]; chrome: string }>("/config"),
  scanUrl: (url: string) =>
    request<{ task_id: string }>("/scan/url", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ url }),
    }),
  scanUpload: async (file: File) => {
    const form = new FormData();
    form.append("file", file);
    return request<{ task_id: string }>("/scan/upload", { method: "POST", body: form });
  },
  search: (q: string) => request<{ items: StoreItem[] }>(`/store/search?q=${encodeURIComponent(q)}`),
  saveLLM: (body: Record<string, unknown>) =>
    request<{ ok: boolean; llm: Health["llm"] }>("/config/llm", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
    }),
  setDynamic: (body: Record<string, unknown>) =>
    request<{ ok: boolean; dynamic: Health["dynamic"] }>("/config/dynamic", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
    }),
  testLLM: () => request<{ ok: boolean; reply?: string; error?: string }>("/config/test", { method: "POST" }),
  removeTask: (id: string) => request<{ ok: boolean }>(`/tasks/${id}`, { method: "DELETE" }),
  events: (id: string, after: number) =>
    request<{ events: EventItem[]; status: string; progress: number; stage: string }>(
      `/tasks/${id}/events?after=${after}`,
    ),
};

export function streamEvents(
  id: string,
  onEvent: (event: EventItem) => void,
  onEnd: () => void,
): () => void {
  const source = new EventSource(`${API}/tasks/${id}/stream`);
  source.onmessage = (msg) => {
    try {
      onEvent(JSON.parse(msg.data) as EventItem);
    } catch {
      /* ignore */
    }
  };
  source.addEventListener("end", () => {
    source.close();
    onEnd();
  });
  source.onerror = () => {
    source.close();
    onEnd();
  };
  return () => source.close();
}

export const SEVERITY_ORDER: Severity[] = ["critical", "high", "medium", "low", "info"];

export const SEVERITY_LABEL: Record<Severity, string> = {
  critical: "严重",
  high: "高危",
  medium: "中危",
  low: "低危",
  info: "提示",
};

export const CONFIDENCE_LABEL: Record<string, string> = {
  confirmed: "已确认",
  likely: "较可能",
  possible: "待复核",
};

export function formatTime(ts: number): string {
  const d = new Date(ts * 1000);
  const pad = (n: number) => String(n).padStart(2, "0");
  return `${d.getMonth() + 1}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}`;
}

export function formatBytes(size: number): string {
  if (size >= 1024 * 1024) return `${(size / 1024 / 1024).toFixed(1)} MB`;
  if (size >= 1024) return `${Math.round(size / 1024)} KB`;
  return `${size} B`;
}

export function verdictTone(verdict: string): string {
  if (verdict.includes("高危")) return "critical";
  if (verdict.includes("中危")) return "high";
  if (verdict.includes("低危")) return "medium";
  if (verdict.includes("干净") || verdict.includes("未发现")) return "ok";
  return "low";
}
