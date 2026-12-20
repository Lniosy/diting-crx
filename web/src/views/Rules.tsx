import { useEffect, useMemo, useState } from "react";
import { api, SEVERITY_LABEL, SEVERITY_ORDER, type RuleItem, type Severity } from "../api";
import { Empty, Spinner } from "../components/ui";

export function Rules() {
  const [rules, setRules] = useState<RuleItem[]>([]);
  const [loading, setLoading] = useState(true);
  const [query, setQuery] = useState("");
  const [severity, setSeverity] = useState<Severity | "all">("all");

  useEffect(() => {
    api
      .rules()
      .then((r) => setRules(r.rules))
      .finally(() => setLoading(false));
  }, []);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    return rules.filter((rule) => {
      if (severity !== "all" && rule.severity !== severity) return false;
      if (!q) return true;
      return (
        rule.id.toLowerCase().includes(q) ||
        rule.title.toLowerCase().includes(q) ||
        rule.category.toLowerCase().includes(q) ||
        rule.description.toLowerCase().includes(q)
      );
    });
  }, [rules, query, severity]);

  const groups = useMemo(() => {
    const map = new Map<string, RuleItem[]>();
    filtered.forEach((rule) => {
      const list = map.get(rule.category) ?? [];
      list.push(rule);
      map.set(rule.category, list);
    });
    return Array.from(map.entries());
  }, [filtered]);

  return (
    <div className="page rules-page">
      <header className="page-head">
        <span className="eyebrow">DETECTION LIBRARY</span>
        <h1>检测规则</h1>
        <p>
          静态规则覆盖权限、代码执行、消息隔离，以及收费插件里只在客户端判断的会员、许可证和试用逻辑。
          清单命中会回到 manifest 原文行号。是否可利用交给动态验证和模型复核。
        </p>
      </header>

      <div className="rule-toolbar">
        <input
          className="text-input"
          placeholder="搜规则 ID、标题、分类"
          value={query}
          onChange={(event) => setQuery(event.target.value)}
        />
        <div className="filter-row">
          <button className={severity === "all" ? "on" : ""} onClick={() => setSeverity("all")}>
            全部 <b>{rules.length}</b>
          </button>
          {SEVERITY_ORDER.map((sev) => (
            <button key={sev} className={severity === sev ? "on" : ""} onClick={() => setSeverity(sev)}>
              {SEVERITY_LABEL[sev]}{" "}
              <b>{rules.filter((rule) => rule.severity === sev).length}</b>
            </button>
          ))}
        </div>
      </div>

      {loading ? (
        <Spinner label="载入规则库…" />
      ) : filtered.length === 0 ? (
        <Empty title="没有匹配的规则" hint="换个关键词或级别。" />
      ) : (
        groups.map(([category, items]) => (
          <section key={category} className="rule-group">
            <div className="section-head">
              <h2>{category}</h2>
              <span>{items.length} 条</span>
            </div>
            <div className="rule-grid">
              {items.map((rule) => (
                <article key={rule.id} className={`rule-card sev-${rule.severity}`}>
                  <div className="rule-card-head">
                    <code>{rule.id}</code>
                    <span className={`sev-text sev-${rule.severity}`}>{SEVERITY_LABEL[rule.severity]}</span>
                  </div>
                  <h3>{rule.title}</h3>
                  <p>{rule.description}</p>
                  <div className="rule-tags">
                    {rule.cwe && <span>{rule.cwe}</span>}
                    {rule.tags.slice(0, 3).map((tag) => (
                      <span key={tag}>{tag}</span>
                    ))}
                  </div>
                  <details>
                    <summary>修复方式</summary>
                    <p>{rule.remediation}</p>
                  </details>
                </article>
              ))}
            </div>
          </section>
        ))
      )}
    </div>
  );
}
