import { useEffect, useRef } from "react";
import type { EventItem, Severity } from "../api";
import { SEVERITY_LABEL } from "../api";

export function SeverityBadge({ severity, count }: { severity: Severity; count?: number }) {
  return (
    <span className={`badge sev-${severity}`}>
      <i />
      {SEVERITY_LABEL[severity]}
      {count !== undefined && <b>{count}</b>}
    </span>
  );
}

export function VerdictBadge({ verdict }: { verdict: string }) {
  const tone = verdict.includes("高危")
    ? "critical"
    : verdict.includes("中危")
      ? "high"
      : verdict.includes("低危")
        ? "medium"
        : "ok";
  return <span className={`verdict verdict-${tone}`}>{verdict || "待定"}</span>;
}

export function ScoreRing({ score, verdict, size = 132 }: { score: number; verdict: string; size?: number }) {
  const radius = size / 2 - 10;
  const circumference = 2 * Math.PI * radius;
  const offset = circumference * (1 - Math.min(100, Math.max(0, score)) / 100);
  const color =
    score >= 70 ? "#e0443e" : score >= 40 ? "#e08a3e" : score >= 12 ? "#d8c04a" : "#3dd6c4";
  return (
    <div className="score-ring" style={{ width: size, height: size }}>
      <svg width={size} height={size} viewBox={`0 0 ${size} ${size}`}>
        <circle cx={size / 2} cy={size / 2} r={radius} fill="none" stroke="#20232a" strokeWidth="7" />
        <circle
          cx={size / 2}
          cy={size / 2}
          r={radius}
          fill="none"
          stroke={color}
          strokeWidth="7"
          strokeLinecap="round"
          strokeDasharray={circumference}
          strokeDashoffset={offset}
          transform={`rotate(-90 ${size / 2} ${size / 2})`}
          style={{ transition: "stroke-dashoffset .8s ease" }}
        />
      </svg>
      <div className="score-ring-inner">
        <strong style={{ color }}>{score}</strong>
        <span>{verdict || "待定"}</span>
      </div>
    </div>
  );
}

const STAGES = [
  { key: "ingest", label: "拆包", hint: "CRX / ZIP" },
  { key: "recon", label: "测绘", hint: "攻击面" },
  { key: "static", label: "静态审计", hint: "规则引擎" },
  { key: "dynamic", label: "动态验证", hint: "真实 Chrome" },
  { key: "correlate", label: "定级", hint: "证据合并" },
  { key: "report", label: "报告", hint: "MD / DOCX" },
];

export function StageRail({ stage, progress, status }: { stage: string; progress: number; status: string }) {
  const activeIndex = Math.max(0, STAGES.findIndex((s) => s.key === stage));
  const done = status === "done";
  return (
    <div className="stage-rail">
      {STAGES.map((item, index) => {
        const isActive = !done && index === activeIndex && status === "running";
        const isDone = done || index < activeIndex || (index === activeIndex && progress >= 100);
        return (
          <div key={item.key} className={`stage ${isActive ? "active" : ""} ${isDone ? "done" : ""}`}>
            <div className="stage-dot">
              {isDone ? <CheckIcon /> : <span>{index + 1}</span>}
              {isActive && <em />}
            </div>
            <div className="stage-meta">
              <strong>{item.label}</strong>
              <span>{item.hint}</span>
            </div>
            {index < STAGES.length - 1 && <div className="stage-line" />}
          </div>
        );
      })}
    </div>
  );
}

export function LogTerminal({ events }: { events: EventItem[] }) {
  const ref = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (ref.current) ref.current.scrollTop = ref.current.scrollHeight;
  }, [events.length]);
  return (
    <div className="terminal" ref={ref}>
      {events.length === 0 && <div className="terminal-empty">等待 Agent 输出…</div>}
      {events.map((event) => (
        <div key={event.seq} className={`log-line log-${event.level}`}>
          <span className="log-agent">{event.agent}</span>
          <span className="log-msg">{event.message}</span>
        </div>
      ))}
    </div>
  );
}

export function Panel({
  title,
  action,
  children,
  className = "",
}: {
  title?: string;
  action?: React.ReactNode;
  children: React.ReactNode;
  className?: string;
}) {
  return (
    <section className={`panel ${className}`}>
      {(title || action) && (
        <header className="panel-head">
          <h3>{title}</h3>
          {action}
        </header>
      )}
      {children}
    </section>
  );
}

export function Empty({ title, hint }: { title: string; hint?: string }) {
  return (
    <div className="empty">
      <ShieldIcon />
      <strong>{title}</strong>
      {hint && <span>{hint}</span>}
    </div>
  );
}

export function Spinner({ label }: { label?: string }) {
  return (
    <span className="spinner-wrap">
      <span className="spinner" />
      {label && <span>{label}</span>}
    </span>
  );
}

export function CheckIcon() {
  return (
    <svg viewBox="0 0 16 16" width="12" height="12" fill="none">
      <path d="M3 8.5l3.2 3L13 4.5" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" />
    </svg>
  );
}

export function ShieldIcon() {
  return (
    <svg viewBox="0 0 24 24" width="22" height="22" fill="none">
      <path d="M12 3l7 3v5c0 4.4-2.9 8.2-7 9.5-4.1-1.3-7-5.1-7-9.5V6l7-3z" stroke="currentColor" strokeWidth="1.4" />
      <path d="M9 12l2 2 4-4" stroke="currentColor" strokeWidth="1.4" strokeLinecap="round" />
    </svg>
  );
}

export function SearchIcon() {
  return (
    <svg viewBox="0 0 20 20" width="16" height="16" fill="none">
      <circle cx="9" cy="9" r="5.5" stroke="currentColor" strokeWidth="1.5" />
      <path d="M13.2 13.2L17 17" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" />
    </svg>
  );
}

export function UploadIcon() {
  return (
    <svg viewBox="0 0 24 24" width="20" height="20" fill="none">
      <path d="M12 16V5m0 0L7.5 9.5M12 5l4.5 4.5" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round" />
      <path d="M4 17v2h16v-2" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" />
    </svg>
  );
}

export function DownloadIcon() {
  return (
    <svg viewBox="0 0 20 20" width="15" height="15" fill="none">
      <path d="M10 3v9m0 0l-3.5-3.5M10 12l3.5-3.5" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" />
      <path d="M4 15v2h12v-2" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" />
    </svg>
  );
}

export function CloseIcon() {
  return (
    <svg viewBox="0 0 20 20" width="16" height="16" fill="none">
      <path d="M5 5l10 10M15 5L5 15" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" />
    </svg>
  );
}

export function ArrowIcon() {
  return (
    <svg viewBox="0 0 20 20" width="15" height="15" fill="none">
      <path d="M4 10h11m0 0l-4-4m4 4l-4 4" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round" />
    </svg>
  );
}
