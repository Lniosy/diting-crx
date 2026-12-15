import { useEffect, useState } from "react";
import { api, type Health } from "../api";
import { Panel, Spinner } from "../components/ui";

export function Settings({ health, refresh }: { health: Health | null; refresh: () => void }) {
  const [apiKey, setApiKey] = useState("");
  const [baseUrl, setBaseUrl] = useState("https://api.deepseek.com");
  const [model, setModel] = useState("deepseek-chat");
  const [saving, setSaving] = useState(false);
  const [testing, setTesting] = useState(false);
  const [message, setMessage] = useState("");
  const [error, setError] = useState("");
  const [prompt, setPrompt] = useState("");

  useEffect(() => {
    api
      .config()
      .then((cfg) => {
        setBaseUrl(cfg.llm.base_url || "https://api.deepseek.com");
        setModel(cfg.llm.model || "deepseek-chat");
      })
      .catch(() => undefined);
    fetch("/api/prompt")
      .then((res) => (res.ok ? res.json() : { prompt: "" }))
      .then((data) => setPrompt(data.prompt || ""))
      .catch(() => undefined);
  }, []);

  const save = async (event: React.FormEvent) => {
    event.preventDefault();
    setSaving(true);
    setError("");
    setMessage("");
    try {
      await api.saveLLM({
        api_key: apiKey || undefined,
        base_url: baseUrl,
        model,
      });
      setMessage("已保存，新任务会使用这个模型。");
      setApiKey("");
      refresh();
    } catch (err) {
      setError(String(err instanceof Error ? err.message : err));
    } finally {
      setSaving(false);
    }
  };

  const test = async () => {
    setTesting(true);
    setError("");
    setMessage("");
    try {
      const result = await api.testLLM();
      if (result.ok) setMessage(`连通：${result.reply}`);
      else setError(result.error || "连接失败");
    } catch (err) {
      setError(String(err instanceof Error ? err.message : err));
    } finally {
      setTesting(false);
    }
  };

  const clearKey = async () => {
    setError("");
    setMessage("");
    try {
      await api.saveLLM({ api_key: "" });
      setMessage("已清除本机保存的 API Key。");
      refresh();
    } catch (err) {
      setError(String(err instanceof Error ? err.message : err));
    }
  };

  const setDynamic = async (enabled: boolean) => {
    try {
      await api.setDynamic({ enabled });
      refresh();
    } catch (err) {
      setError(String(err instanceof Error ? err.message : err));
    }
  };

  const setHeadless = async (headless: boolean) => {
    try {
      await api.setDynamic({ headless });
      refresh();
    } catch (err) {
      setError(String(err instanceof Error ? err.message : err));
    }
  };

  return (
    <div className="page settings-page">
      <header className="page-head">
        <span className="eyebrow">WORKBENCH CONFIG</span>
        <h1>设置</h1>
        <p>模型、动态验证和运行环境。所有配置只存在本机 data/config.json，API Key 不会回传前端。</p>
      </header>

      <div className="settings-grid">
        <Panel
          title="DeepSeek 官方 API"
          action={
            <span className={`dyn-state ${health?.llm?.configured ? "ok" : "warn"}`}>
              {health?.llm?.configured ? `已配置 ${health.llm.key_hint}` : "未配置"}
            </span>
          }
        >
          <form className="settings-form" onSubmit={save}>
            <label>
              <span>API Key</span>
              <input
                type="password"
                value={apiKey}
                onChange={(event) => setApiKey(event.target.value)}
                placeholder={health?.llm?.configured ? "留空则保持不变" : "sk-..."}
                autoComplete="off"
              />
            </label>
            <div className="form-row">
              <label>
                <span>Base URL</span>
                <input value={baseUrl} onChange={(event) => setBaseUrl(event.target.value)} />
              </label>
              <label>
                <span>模型</span>
                <input value={model} onChange={(event) => setModel(event.target.value)} />
              </label>
            </div>
            <div className="form-actions">
              <button className="primary-btn" type="submit" disabled={saving}>
                {saving ? <Spinner /> : "保存配置"}
              </button>
              <button className="ghost-btn" type="button" onClick={test} disabled={testing || !health?.llm?.configured}>
                {testing ? <Spinner /> : "测试连接"}
              </button>
              {health?.llm?.configured && (
                <button className="ghost-btn" type="button" onClick={clearKey}>
                  清除 Key
                </button>
              )}
            </div>
            {message && <div className="inline-ok">{message}</div>}
            {error && <div className="inline-error">{error}</div>}
          </form>
          <p className="muted small">
            不填也能用：静态规则和动态验证是本地能力，模型只负责复核误报和补全复现路径。
          </p>
        </Panel>

        <Panel title="动态验证">
          <div className="toggle-row">
            <div>
              <strong>启用真实 Chrome 验证</strong>
              <p>通过 CDP 加载扩展，检查 WAR、外部消息、内容脚本与 CSP，并截图。</p>
            </div>
            <button
              className={`switch ${health?.dynamic?.enabled ? "on" : ""}`}
              onClick={() => setDynamic(!health?.dynamic?.enabled)}
              aria-label="切换动态验证"
            >
              <i />
            </button>
          </div>
          <div className="toggle-row">
            <div>
              <strong>无头模式</strong>
              <p>关闭后会弹出真实浏览器窗口，适合录屏演示或排查加载失败。</p>
            </div>
            <button
              className={`switch ${health?.dynamic?.headless ? "on" : ""}`}
              onClick={() => setHeadless(!health?.dynamic?.headless)}
              aria-label="切换无头模式"
            >
              <i />
            </button>
          </div>
        </Panel>

        <Panel title="运行环境">
          <dl className="kv">
            <div>
              <dt>版本</dt>
              <dd>{health?.version || "—"}</dd>
            </div>
            <div>
              <dt>Chrome</dt>
              <dd className="truncate">{health?.chrome || "未找到"}</dd>
            </div>
            <div>
              <dt>数据目录</dt>
              <dd className="truncate">{health?.data_dir || "—"}</dd>
            </div>
            <div>
              <dt>分析模式</dt>
              <dd>{health?.llm?.configured ? "规则 + DeepSeek 复核" : "本地规则引擎"}</dd>
            </div>
          </dl>
          <p className="muted small">
            样本、截图和报告都在数据目录里；删除任务会同时清理解包内容和报告。
          </p>
        </Panel>

        <Panel title="内置审计提示词" className="span-2">
          <p className="muted">
            模型调用使用固定的授权安全审计系统提示词：明确这是用户提交样本的防御性审查，
            要求给出可利用路径、复现步骤和修复方式，而不是泛泛的安全建议。可以在
            <code> server/llm.py </code>里调整。
          </p>
          <details className="prompt-details">
            <summary>展开完整系统提示词</summary>
            <pre className="code prompt-code">{prompt || "载入中…"}</pre>
          </details>
        </Panel>
      </div>
    </div>
  );
}
