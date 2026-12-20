import { useEffect, useMemo, useState } from "react";
import {
  api,
  CONFIDENCE_LABEL,
  formatBytes,
  formatTime,
  SEVERITY_LABEL,
  SEVERITY_ORDER,
  streamEvents,
  type EventItem,
  type Finding,
  type Severity,
  type Task,
} from "../api";
import {
  ArrowIcon,
  CloseIcon,
  DownloadIcon,
  Empty,
  LogTerminal,
  Panel,
  ScoreRing,
  SeverityBadge,
  Spinner,
  StageRail,
  VerdictBadge,
} from "../components/ui";

type Tab = "overview" | "findings" | "dynamic" | "report";

export function TaskView({ id, onBack }: { id: string; onBack: () => void }) {
  const [task, setTask] = useState<Task | null>(null);
  const [events, setEvents] = useState<EventItem[]>([]);
  const [tab, setTab] = useState<Tab>("overview");
  const [filter, setFilter] = useState<Severity | "all">("all");
  const [selected, setSelected] = useState<Finding | null>(null);
  const [error, setError] = useState("");

  useEffect(() => {
    let alive = true;
    let timer: number | undefined;
    setEvents([]);
    setTask(null);
    setSelected(null);

    const load = async () => {
      try {
        const next = await api.task(id);
        if (!alive) return;
        setTask(next);
        if (next.status === "running" || next.status === "queued") {
          timer = window.setTimeout(load, 1400);
        }
      } catch (err) {
        if (alive) setError(String(err instanceof Error ? err.message : err));
      }
    };
    load();

    const stop = streamEvents(
      id,
      (event) =>
        setEvents((prev) => (prev.some((item) => item.seq === event.seq) ? prev : [...prev, event])),
      () => {
        if (alive) load();
      },
    );
    return () => {
      alive = false;
      if (timer) window.clearTimeout(timer);
      stop();
    };
  }, [id]);

  useEffect(() => {
    const onKey = (event: KeyboardEvent) => {
      if (event.key === "Escape") setSelected(null);
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, []);

  const result = task?.result;
  const sample = result?.sample;
  const findings = result?.findings ?? [];
  const counts = useMemo(() => {
    const base: Record<string, number> = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
    findings.forEach((f) => {
      base[f.severity] = (base[f.severity] ?? 0) + 1;
    });
    return base;
  }, [findings]);
  const shown = filter === "all" ? findings : findings.filter((f) => f.severity === filter);

  if (!task) {
    return (
      <div className="task-loading">
        {error ? <div className="inline-error">{error}</div> : <Spinner label="载入任务…" />}
      </div>
    );
  }

  const running = task.status === "running" || task.status === "queued";

  return (
    <div className="task-view">
      <header className="task-head">
        <button className="back-btn" onClick={onBack}>
          ← 返回
        </button>
        <div className="task-title">
          <h1>{sample?.name || task.sample_name || (task.status === "failed" ? "审查失败" : "分析中…")}</h1>
          <span>
            {sample ? `v${sample.version} · V${sample.manifest_version} · ` : ""}
            <code>{sample?.ext_id || (task.status === "done" ? "无签名 ID" : task.status === "failed" ? "未解析" : "解析中")}</code>
          </span>
        </div>
        {task.status === "done" && <VerdictBadge verdict={task.verdict} />}
        {running && (
          <span className="live-pill">
            <i /> LIVE {task.progress}%
          </span>
        )}
        {task.status === "failed" && <span className="verdict verdict-critical">失败</span>}
        {task.status !== "running" && task.status !== "queued" && (
          <button
            className="ghost-btn"
            onClick={async () => {
              if (!window.confirm("删除这个审查任务？解包内容和报告会一起清掉。")) return;
              await api.removeTask(id);
              onBack();
            }}
          >
            删除
          </button>
        )}
      </header>

      {task.status === "failed" && (
        <Panel title="任务失败" className="fail-panel">
          <p>{task.error || "未知错误"}</p>
          <p className="muted">请按上面的失败原因处理。直链需要能直接下载 CRX/ZIP；商店样本请用商店链接或扩展 ID；本地样本请重新上传。</p>
        </Panel>
      )}

      {running && (
        <section className="run-panel">
          <StageRail stage={task.stage} progress={task.progress} status={task.status} />
          <div className="progress-track">
            <div className="progress-fill" style={{ width: `${Math.max(4, task.progress)}%` }} />
          </div>
          <div className="run-grid">
            <LogTerminal events={events} />
            <aside className="run-aside">
              <h3>Agent 流水线</h3>
              <p>
                每个阶段交给独立的 Agent：拆包、测绘、静态审计、动态度量、定级、报告。日志实时推送。
              </p>
              <ul className="run-facts">
                <li>
                  <span>当前阶段</span>
                  <b>{task.stage}</b>
                </li>
                <li>
                  <span>进度</span>
                  <b>{task.progress}%</b>
                </li>
                <li>
                  <span>日志条数</span>
                  <b>{events.length}</b>
                </li>
              </ul>
            </aside>
          </div>
        </section>
      )}

      {task.status === "done" && result && sample && (
        <>
          <section className="score-band">
            <ScoreRing score={result.score} verdict={result.verdict} />
            <div className="score-copy">
              <div className="score-line">
                <h2>{result.verdict}</h2>
                <VerdictBadge verdict={result.verdict} />
                <span className="mode-tag">{result.agent.mode === "deepseek" ? `DeepSeek · ${result.agent.model}` : "本地规则引擎"}</span>
              </div>
              <p>{result.summary || "已完成静态审计与动态验证。展开下方发现查看证据与修复建议。"}</p>
              <div className="score-chips">
                {SEVERITY_ORDER.map((sev) =>
                  counts[sev] ? <SeverityBadge key={sev} severity={sev} count={counts[sev]} /> : null,
                )}
                <span className="chip">
                  {result.stats.file_count} 个文件 · {formatBytes(sample.size)}
                </span>
                <span className="chip">
                  签名 {sample.signature === "verified" ? "有效" : sample.signature === "invalid" ? "无效" : "未验证"}
                </span>
              </div>
            </div>
            <div className="score-actions">
              <a className="primary-btn" href={`/api/tasks/${id}/report.docx`}>
                <DownloadIcon /> 下载 Word
              </a>
              <a className="ghost-btn" href={`/api/tasks/${id}/report.md`}>
                <DownloadIcon /> Markdown
              </a>
            </div>
          </section>

          <nav className="view-tabs">
            {(
              [
                ["overview", "概览"],
                ["findings", `发现 ${findings.length}`],
                ["dynamic", `动态验证 ${result.dynamic.checks.length}`],
                ["report", "报告与覆盖"],
              ] as [Tab, string][]
            ).map(([key, label]) => (
              <button key={key} className={tab === key ? "on" : ""} onClick={() => setTab(key)}>
                {label}
              </button>
            ))}
          </nav>

          {tab === "overview" && (
            <div className="overview-grid">
              <Panel title="样本">
                <dl className="kv">
                  <div>
                    <dt>来源</dt>
                    <dd>{task.source === "webstore" ? "Chrome Web Store" : task.source_ref}</dd>
                  </div>
                  <div>
                    <dt>签名</dt>
                    <dd>
                      {sample.signature === "verified" ? "RSA-SHA256 有效" : sample.signature_note}
                    </dd>
                  </div>
                  <div>
                    <dt>签名 ID</dt>
                    <dd>
                      <code>{sample.ext_id || "未内置 key"}</code>
                    </dd>
                  </div>
                  <div>
                    <dt>运行时 ID</dt>
                    <dd>
                      <code>{sample.runtime_id || "—"}</code>
                    </dd>
                  </div>
                  <div>
                    <dt>包</dt>
                    <dd>
                      {formatBytes(sample.size)} · {sample.file_count} 文件
                    </dd>
                  </div>
                  <div>
                    <dt>商店数据</dt>
                    <dd>
                      {sample.store?.users ? `${sample.store.users} 用户 · ★ ${sample.store.rating ?? "—"}` : "—"}
                    </dd>
                  </div>
                </dl>
              </Panel>

              <Panel title="权限面" action={<span className={`scope scope-${sample.host_scope}`}>{sample.host_scope}</span>}>
                <div className="perm-block">
                  <span>主机权限</span>
                  <div className="chips">
                    {sample.host_permissions.length === 0 && <em>无</em>}
                    {sample.host_permissions.map((p) => (
                      <code key={p} className={p.includes("*") ? "danger" : ""}>
                        {p}
                      </code>
                    ))}
                  </div>
                </div>
                <div className="perm-block">
                  <span>API 权限</span>
                  <div className="chips">
                    {sample.permissions.length === 0 && <em>无</em>}
                    {sample.permissions.map((p) => (
                      <code key={p}>{p}</code>
                    ))}
                  </div>
                </div>
                <div className="perm-block">
                  <span>内容脚本范围</span>
                  <div className="chips">
                    <code className={sample.content_script_scope === "all" ? "danger" : ""}>
                      {sample.content_script_scope}
                    </code>
                    <code className={sample.csp ? "" : "danger"}>{sample.csp ? "CSP 已声明" : "CSP 缺失"}</code>
                    {sample.externally_connectable?.matches?.length ? (
                      <code className="danger">外部消息开放</code>
                    ) : (
                      <code>外部消息关闭</code>
                    )}
                  </div>
                </div>
              </Panel>

              <Panel title="入口与暴露面">
                <ul className="entry-list">
                  {sample.entry_points.slice(0, 8).map((entry) => (
                    <li key={`${entry.type}-${entry.path}`}>
                      <span>{entry.type}</span>
                      <code>{entry.path}</code>
                    </li>
                  ))}
                </ul>
                {sample.web_accessible_resources.length > 0 && (
                  <div className="war-note">
                    <b>WAR</b>
                    {sample.web_accessible_resources.slice(0, 4).map((war, index) => (
                      <code key={index}>
                        {war.resources.join(", ")} → {war.matches.join(", ")}
                      </code>
                    ))}
                  </div>
                )}
              </Panel>

              <Panel title="行为画像">
                {result.capabilities.length === 0 ? (
                  <p className="muted">没有识别到显著行为特征。</p>
                ) : (
                  <ul className="cap-list">
                    {result.capabilities.map((cap) => (
                      <li key={cap.key}>
                        <span className={`cap-level ${cap.level}`} />
                        <div>
                          <strong>{cap.label}</strong>
                          <p>{cap.description}</p>
                          <em>{cap.evidence}</em>
                        </div>
                      </li>
                    ))}
                  </ul>
                )}
                <div className="obf">
                  <span>混淆程度</span>
                  <div className="obf-bar">
                    <i style={{ width: `${Math.max(4, result.obfuscation.worst)}%` }} />
                  </div>
                  <b>{result.obfuscation.worst}/100</b>
                </div>
              </Panel>

              <Panel title="外部端点" className="span-2">
                {result.endpoints.length === 0 ? (
                  <p className="muted">未从代码中提取到外部域名。</p>
                ) : (
                  <div className="table-wrap">
                  <table className="data-table">
                    <thead>
                      <tr>
                        <th>主机</th>
                        <th>命中文件</th>
                        <th>示例 URL</th>
                      </tr>
                    </thead>
                    <tbody>
                      {result.endpoints.slice(0, 12).map((ep) => (
                        <tr key={ep.host}>
                          <td>
                            <code>{ep.host}</code>
                          </td>
                          <td>{ep.files.length}</td>
                          <td className="truncate">{ep.urls[0]}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                  </div>
                )}
              </Panel>
            </div>
          )}

          {tab === "findings" && (
            <div className="findings-view">
              <div className="filter-row">
                <button className={filter === "all" ? "on" : ""} onClick={() => setFilter("all")}>
                  全部 <b>{findings.length}</b>
                </button>
                {SEVERITY_ORDER.map((sev) => (
                  <button key={sev} className={filter === sev ? "on" : ""} onClick={() => setFilter(sev)}>
                    {SEVERITY_LABEL[sev]} <b>{counts[sev] ?? 0}</b>
                  </button>
                ))}
              </div>

              {shown.length === 0 ? (
                <Empty title="这个级别没有发现" hint="切换筛选，或查看动态验证记录。" />
              ) : (
                <div className="finding-list">
                  {shown.map((finding) => (
                    <button key={finding.id} className="finding-row" onClick={() => setSelected(finding)}>
                      <span className={`sev-bar sev-${finding.severity}`} />
                      <span className="finding-main">
                        <span className="finding-title">
                          <b>{finding.title}</b>
                          {finding.source === "dynamic" && <i className="dyn-tag">动态</i>}
                          {finding.occurrences && finding.occurrences > 1 &&
                            shown.findIndex((item) => item.rule_id === finding.rule_id) ===
                              shown.findIndex((item) => item.id === finding.id) && (
                            <i className="occ">×{finding.occurrences}</i>
                          )}
                        </span>
                        <span className="finding-meta">
                          {finding.rule_id} · {finding.category} ·{" "}
                          {finding.file ? `${finding.file}:${finding.line}` : "真实浏览器验证"}
                        </span>
                      </span>
                      <span className="finding-conf">{CONFIDENCE_LABEL[finding.confidence]}</span>
                      <SeverityBadge severity={finding.severity} />
                    </button>
                  ))}
                </div>
              )}
            </div>
          )}

          {tab === "dynamic" && (
            <div className="dynamic-view">
              <Panel
                title="浏览器实测"
                action={
                  <span className={`dyn-state ${result.dynamic.ok ? "ok" : "warn"}`}>
                    {result.dynamic.ok ? `完成 · ${result.dynamic.duration}s` : "未完成"}
                  </span>
                }
              >
                <div className="check-grid">
                  {result.dynamic.checks.map((check) => (
                    <div key={check.id} className={`check-card status-${check.status}`}>
                      <div className="check-head">
                        <strong>{check.title}</strong>
                        <span className="check-status">
                          {check.status === "confirmed"
                            ? "已确认"
                            : check.status === "blocked"
                              ? "已拦截"
                              : check.status === "error"
                                ? "异常"
                                : "未出现"}
                        </span>
                      </div>
                      {check.evidence && <p>{check.evidence}</p>}
                      {check.status === "confirmed" && <SeverityBadge severity={check.severity} />}
                    </div>
                  ))}
                </div>
                {result.dynamic.errors.length > 0 && (
                  <div className="inline-error">{result.dynamic.errors.join("；")}</div>
                )}
              </Panel>

              <div className="dynamic-lower">
                <Panel title="扩展页面截图">
                  {result.dynamic.screenshots.length === 0 ? (
                    <p className="muted">没有可打开的扩展页面（popup / options）。</p>
                  ) : (
                    result.dynamic.screenshots.map((shot) => (
                      <img
                        key={shot}
                        className="shot"
                        src={`/api/tasks/${id}/asset/${shot}`}
                        alt="扩展页面截图"
                      />
                    ))
                  )}
                </Panel>
                <Panel title="运行时网络">
                  {result.dynamic.requests.length === 0 ? (
                    <p className="muted">未捕获到网络请求。</p>
                  ) : (
                    <ul className="host-list">
                      {result.dynamic.requests.slice(0, 12).map((host) => (
                        <li key={host.host}>
                          <code>{host.host}</code>
                          <span>{host.count}</span>
                        </li>
                      ))}
                    </ul>
                  )}
                </Panel>
              </div>
            </div>
          )}

          {tab === "report" && (
            <div className="report-view">
              <div className="report-cards">
                <a className="report-card" href={`/api/tasks/${id}/report.docx`}>
                  <DownloadIcon />
                  <div>
                    <strong>Word 报告</strong>
                    <span>五章结构，可直接交付</span>
                  </div>
                </a>
                <a className="report-card" href={`/api/tasks/${id}/report.md`}>
                  <DownloadIcon />
                  <div>
                    <strong>Markdown 报告</strong>
                    <span>便于贴进 issue 或仓库</span>
                  </div>
                </a>
              </div>

              <Panel title="覆盖矩阵">
                <div className="table-wrap">
                <table className="data-table">
                  <thead>
                    <tr>
                      <th>项目</th>
                      <th>状态</th>
                    </tr>
                  </thead>
                  <tbody>
                    {result.coverage.map((item) => (
                      <tr key={item.item}>
                        <td>{item.item}</td>
                        <td>
                          <span className={`coverage ${item.status === "已覆盖" ? "on" : item.status === "未覆盖" ? "off" : ""}`}>
                            {item.status}
                          </span>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
                </div>
              </Panel>

              <Panel title="说明">
                <p className="muted">
                  静态规则存在误报，动态验证只覆盖模板化场景；涉及真实账号、支付与数据写入的验证仍需人工在授权范围内完成。
                  报告不构成对扩展作者的主观评价。
                </p>
              </Panel>
            </div>
          )}
        </>
      )}

      {selected && <FindingDrawer finding={selected} onClose={() => setSelected(null)} />}
    </div>
  );
}

function FindingDrawer({ finding, onClose }: { finding: Finding; onClose: () => void }) {
  return (
    <div className="drawer-backdrop" onClick={onClose}>
      <aside className="drawer" onClick={(event) => event.stopPropagation()}>
        <header className="drawer-head">
          <div>
            <span className="drawer-id">{finding.id}</span>
            <h2>{finding.title}</h2>
          </div>
          <button className="icon-btn" onClick={onClose} aria-label="关闭">
            <CloseIcon />
          </button>
        </header>
        <div className="drawer-tags">
          <SeverityBadge severity={finding.severity} />
          <span className="chip">{CONFIDENCE_LABEL[finding.confidence]}</span>
          <span className="chip">{finding.rule_id}</span>
          {finding.cwe && <span className="chip">{finding.cwe}</span>}
          {finding.source === "dynamic" && <span className="chip">真实浏览器</span>}
        </div>

        <section className="drawer-section">
          <h3>位置</h3>
          <code className="loc">{finding.file ? `${finding.file}:${finding.line}` : "动态度量"}</code>
        </section>

        <section className="drawer-section">
          <h3>说明</h3>
          <p>{finding.description}</p>
        </section>

        {finding.snippet && (
          <section className="drawer-section">
            <h3>证据</h3>
            <pre className="code">{finding.snippet}</pre>
          </section>
        )}

        {finding.evidence && (
          <section className="drawer-section">
            <h3>命中细节</h3>
            <p className="mono-note">{finding.evidence}</p>
          </section>
        )}

        {finding.dynamic_proof && (
          <section className="drawer-section">
            <h3>动态证据</h3>
            <pre className="code">{finding.dynamic_proof}</pre>
          </section>
        )}

        <section className="drawer-section">
          <h3>影响</h3>
          <p>{finding.impact}</p>
        </section>

        {finding.llm?.reason && (
          <section className="drawer-section">
            <h3>模型判读 · {finding.llm.verdict}</h3>
            <p>{finding.llm.reason}</p>
            {finding.llm.poc && <pre className="code">{finding.llm.poc}</pre>}
          </section>
        )}

        {finding.poc && (
          <section className="drawer-section">
            <h3>复现</h3>
            <pre className="code">{finding.poc}</pre>
          </section>
        )}

        <section className="drawer-section">
          <h3>修复</h3>
          <p>{finding.remediation}</p>
        </section>

        <footer className="drawer-foot">
          <span>复制给作者时可连同规则 ID 一起贴出</span>
          <button
            className="ghost-btn"
            onClick={() => navigator.clipboard?.writeText(`${finding.rule_id} ${finding.title}\n${finding.description}\n修复：${finding.remediation}`)}
          >
            复制摘要
          </button>
        </footer>
      </aside>
    </div>
  );
}
