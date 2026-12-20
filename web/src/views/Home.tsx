import { useEffect, useRef, useState } from "react";
import { api, formatTime, type Health, type StoreItem, type TaskSummary } from "../api";
import { ArrowIcon, Empty, SearchIcon, SeverityBadge, Spinner, UploadIcon, VerdictBadge } from "../components/ui";

type Tab = "store" | "upload" | "url";

export function Home({ health, onOpen }: { health: Health | null; onOpen: (id: string) => void }) {
  const [tab, setTab] = useState<Tab>("store");
  const [query, setQuery] = useState("");
  const [results, setResults] = useState<StoreItem[]>([]);
  const [searching, setSearching] = useState(false);
  const [searchError, setSearchError] = useState("");
  const [dragging, setDragging] = useState(false);
  const [uploading, setUploading] = useState(false);
  const [uploadError, setUploadError] = useState("");
  const [url, setUrl] = useState("");
  const [urlError, setUrlError] = useState("");
  const [tasks, setTasks] = useState<TaskSummary[]>([]);
  const [stats, setStats] = useState({ tasks: 0, done: 0, avg_score: 0 });
  const [ruleCount, setRuleCount] = useState(0);
  const fileRef = useRef<HTMLInputElement>(null);

  const loadTasks = () => {
    api.tasks(14).then((r) => setTasks(r.tasks)).catch(() => undefined);
    api.stats().then(setStats).catch(() => undefined);
  };

  useEffect(loadTasks, []);

  useEffect(() => {
    api.rules().then((r) => setRuleCount(r.count)).catch(() => undefined);
  }, []);

  const doSearch = async (event?: React.FormEvent) => {
    event?.preventDefault();
    const q = query.trim();
    if (!q) return;
    setSearching(true);
    setSearchError("");
    try {
      const r = await api.search(q);
      setResults(r.items);
      if (r.items.length === 0) setSearchError("没有搜到结果，换个关键词试试");
    } catch (err) {
      setSearchError(String(err instanceof Error ? err.message : err));
    } finally {
      setSearching(false);
    }
  };

  const analyze = async (value: string) => {
    try {
      const r = await api.scanUrl(value);
      onOpen(r.task_id);
    } catch (err) {
      setSearchError(String(err instanceof Error ? err.message : err));
    }
  };

  const upload = async (file: File) => {
    setUploading(true);
    setUploadError("");
    try {
      const r = await api.scanUpload(file);
      onOpen(r.task_id);
    } catch (err) {
      setUploadError(String(err instanceof Error ? err.message : err));
    } finally {
      setUploading(false);
    }
  };

  const submitUrl = async (event: React.FormEvent) => {
    event.preventDefault();
    if (!url.trim()) return;
    setUrlError("");
    try {
      const r = await api.scanUrl(url.trim());
      onOpen(r.task_id);
    } catch (err) {
      setUrlError(String(err instanceof Error ? err.message : err));
    }
  };

  return (
    <div className="home">
      <section className="hero">
        <div className="hero-copy">
          <span className="eyebrow">CHROME EXTENSION ATTACK SURFACE</span>
          <h1>
            丢一个插件进来，
            <br />
            <em>把它的攻击面拆开。</em>
          </h1>
          <p className="lede">
            从商店直接搜、传 CRX、贴链接都行。拆包、测绘、审代码、在真实 Chrome 里复现，
            最后给你一份能直接交给作者的 Markdown 和 Word 报告。
          </p>
          <ul className="hero-points">
            <li>
              <b>01</b> 商店搜索直连，CRX 自动下载
            </li>
            <li>
              <b>02</b> 静态规则 + DeepSeek 复核
            </li>
            <li>
              <b>03</b> 真浏览器验证 WAR / 外部消息 / CSP
            </li>
          </ul>
          <div className="hero-meta">
            <span className={`dot ${health?.chrome ? "on" : "off"}`} />
            {health?.chrome ? "Chrome 已就绪" : "未找到 Chrome"}
            <span className="sep" />
            <span className={`dot ${health?.llm?.configured ? "on" : "off"}`} />
            {health?.llm?.configured ? `DeepSeek · ${health.llm.model}` : "模型未配置（本地规则模式）"}
          </div>
        </div>

        <div className="runner">
          <div className="runner-tabs">
            <button className={tab === "store" ? "on" : ""} onClick={() => setTab("store")}>
              商店搜索
            </button>
            <button className={tab === "upload" ? "on" : ""} onClick={() => setTab("upload")}>
              上传 CRX
            </button>
            <button className={tab === "url" ? "on" : ""} onClick={() => setTab("url")}>
              链接 / ID
            </button>
          </div>

          {tab === "store" && (
            <div className="runner-body">
              <form className="searchbar" onSubmit={doSearch}>
                <SearchIcon />
                <input
                  value={query}
                  onChange={(e) => setQuery(e.target.value)}
                  placeholder="搜插件，比如 dark reader / adblock / paywall"
                  spellCheck={false}
                />
                <button type="submit" disabled={searching}>
                  {searching ? <Spinner /> : "搜索"}
                </button>
              </form>
              {searchError && <div className="inline-error">{searchError}</div>}
              <div className="store-list">
                {results.map((item) => (
                  <div className="store-row" key={item.id}>
                    <div className="store-avatar">{(item.name || "?").slice(0, 1).toUpperCase()}</div>
                    <div className="store-info">
                      <div className="store-title">
                        <strong>{item.name}</strong>
                        {item.rating && <span className="rating">★ {item.rating}</span>}
                      </div>
                      <p>{item.description || item.id}</p>
                      <code>{item.id}</code>
                    </div>
                    <button className="ghost-btn" onClick={() => analyze(item.url)}>
                      审查
                      <ArrowIcon />
                    </button>
                  </div>
                ))}
                {!searching && results.length === 0 && !searchError && (
                  <div className="store-hint">
                    <span>商店搜索走真实浏览器渲染，第一次会慢几秒。</span>
                    <button onClick={() => analyze("eimadpbcbfnmbkopoojfekhnkhdbieeh")}>
                      用 Dark Reader 试一下
                    </button>
                  </div>
                )}
              </div>
            </div>
          )}

          {tab === "upload" && (
            <div className="runner-body">
              <div
                className={`dropzone ${dragging ? "dragging" : ""} ${uploading ? "busy" : ""}`}
                onDragOver={(e) => {
                  e.preventDefault();
                  setDragging(true);
                }}
                onDragLeave={() => setDragging(false)}
                onDrop={(e) => {
                  e.preventDefault();
                  setDragging(false);
                  const file = e.dataTransfer.files?.[0];
                  if (file) upload(file);
                }}
                onClick={() => !uploading && fileRef.current?.click()}
              >
                {uploading ? (
                  <Spinner label="上传并拆包…" />
                ) : (
                  <>
                    <UploadIcon />
                    <strong>把 .crx / .zip 拖到这里</strong>
                    <span>或点击选择文件，单包上限 200 MB</span>
                  </>
                )}
                <input
                  ref={fileRef}
                  type="file"
                  accept=".crx,.zip"
                  hidden
                  onChange={(e) => {
                    const file = e.target.files?.[0];
                    if (file) upload(file);
                  }}
                />
              </div>
              {uploadError && <div className="inline-error">{uploadError}</div>}
              <p className="drop-note">
                商店下架的反付费墙、广告拦截类插件也能从本地包审。分析全程在本机，源码不上传。
              </p>
            </div>
          )}

          {tab === "url" && (
            <div className="runner-body">
              <form className="searchbar" onSubmit={submitUrl}>
                <SearchIcon />
                <input
                  value={url}
                  onChange={(e) => setUrl(e.target.value)}
                  placeholder="商店链接、32 位扩展 ID、或 .crx 直链"
                  spellCheck={false}
                />
                <button type="submit">开始</button>
              </form>
              {urlError && <div className="inline-error">{urlError}</div>}
              <div className="url-example">
                <span>示例</span>
                <code>https://chromewebstore.google.com/detail/.../eimadpbcbfnmbkopoojfekhnkhdbieeh</code>
              </div>
            </div>
          )}
        </div>
      </section>

      <section className="home-lower">
        <div className="recent">
          <div className="section-head">
            <h2>最近审查</h2>
            <span>{stats.tasks} 个样本 · 平均风险 {stats.avg_score}</span>
          </div>
          {tasks.length === 0 ? (
            <Empty title="还没有审查记录" hint="从上面的商店搜索开始，或拖一个 CRX 进来。" />
          ) : (
            <div className="task-table">
              {tasks.map((task) => (
                <button className="task-row" key={task.id} onClick={() => onOpen(task.id)}>
                  <span className={`status-dot ${task.status}`} />
                  <span className="task-name">
                    <strong>{task.sample_name || "未命名样本"}</strong>
                    <em>{task.source === "webstore" ? "商店" : task.source === "url" ? "直链" : "本地包"} · {formatTime(task.created_at)}</em>
                  </span>
                  <span className="task-score">{task.status === "done" ? task.score : "—"}</span>
                  {task.status === "done" ? (
                    <VerdictBadge verdict={task.verdict} />
                  ) : (
                    <span className={`run-state ${task.status}`}>
                      {task.status === "failed" ? "失败" : "进行中"}
                    </span>
                  )}
                  <ArrowIcon />
                </button>
              ))}
            </div>
          )}
        </div>

        <aside className="side-stats">
          <div className="stat-card">
            <span>已审查样本</span>
            <strong>{stats.tasks}</strong>
            <em>{stats.done} 个已出报告</em>
          </div>
          <div className="stat-card">
            <span>平均风险分</span>
            <strong>{stats.avg_score || "—"}</strong>
            <em>0 干净 · 100 极危险</em>
          </div>
          <div className="stat-card">
            <span>检测规则</span>
            <strong>{ruleCount || "—"}</strong>
            <em>权限 / 执行 / 消息 / 外泄 / 供应链</em>
          </div>
          <div className="stat-card accent">
            <span>动态引擎</span>
            <strong>{health?.chrome ? "Chrome" : "不可用"}</strong>
            <em>CDP 加载 + 真实页面复现</em>
          </div>
          <div className="capability-strip">
            <SeverityBadge severity="critical" />
            <SeverityBadge severity="high" />
            <SeverityBadge severity="medium" />
            <SeverityBadge severity="low" />
            <SeverityBadge severity="info" />
          </div>
        </aside>
      </section>
    </div>
  );
}
