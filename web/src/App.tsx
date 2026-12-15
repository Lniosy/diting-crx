import { useEffect, useState } from "react";
import { api, type Health } from "./api";
import { Home } from "./views/Home";
import { Rules } from "./views/Rules";
import { Settings } from "./views/Settings";
import { TaskView } from "./views/Task";

type Route = { view: "home" | "rules" | "settings" | "task"; id?: string };

function parseHash(): Route {
  const raw = window.location.hash.replace(/^#\/?/, "");
  if (raw.startsWith("task/")) return { view: "task", id: raw.slice(5) };
  if (raw === "rules") return { view: "rules" };
  if (raw === "settings") return { view: "settings" };
  return { view: "home" };
}

export default function App() {
  const [route, setRoute] = useState<Route>(parseHash);
  const [health, setHealth] = useState<Health | null>(null);

  const refresh = () => {
    api.health().then(setHealth).catch(() => undefined);
  };

  useEffect(() => {
    refresh();
    const onHash = () => {
      setRoute(parseHash());
      window.scrollTo({ top: 0, behavior: "smooth" });
    };
    window.addEventListener("hashchange", onHash);
    return () => window.removeEventListener("hashchange", onHash);
  }, []);

  const go = (hash: string) => {
    window.location.hash = hash;
  };

  return (
    <div className="app">
      <header className="topbar">
        <button className="brand" onClick={() => go("#/")}>
          <span className="brand-mark">谛</span>
          <span className="brand-text">
            <strong>谛听</strong>
            <em>DITING · CRX AUDIT</em>
          </span>
        </button>

        <nav className="nav">
          <button className={route.view === "home" ? "on" : ""} onClick={() => go("#/")}>
            工作台
          </button>
          <button className={route.view === "rules" ? "on" : ""} onClick={() => go("#/rules")}>
            规则库
          </button>
          <button className={route.view === "settings" ? "on" : ""} onClick={() => go("#/settings")}>
            设置
          </button>
        </nav>

        <div className="topbar-right">
          <span className="sys-status" title={health?.chrome || "未找到 Chrome"}>
            <i className={health?.chrome ? "on" : "off"} /> Chrome
          </span>
          <span className="sys-status" title={health?.llm?.configured ? health.llm.model : "未配置 API Key"}>
            <i className={health?.llm?.configured ? "on" : "off"} /> DeepSeek
          </span>
          <a
            className="github-link"
            href="https://github.com/Lniosy/diting-crx"
            target="_blank"
            rel="noreferrer"
            aria-label="GitHub"
          >
            <svg viewBox="0 0 16 16" width="16" height="16" fill="currentColor">
              <path d="M8 0C3.58 0 0 3.58 0 8c0 3.54 2.29 6.53 5.47 7.59.4.07.55-.17.55-.38 0-.19-.01-.82-.01-1.49-2.01.37-2.53-.49-2.69-.94-.09-.23-.48-.94-.82-1.13-.28-.15-.68-.52-.01-.53.63-.01 1.08.58 1.23.82.72 1.21 1.87.87 2.33.66.07-.52.28-.87.51-1.07-1.78-.2-3.64-.89-3.64-3.95 0-.87.31-1.59.82-2.15-.08-.2-.36-1.02.08-2.12 0 0 .67-.21 2.2.82.64-.18 1.32-.27 2-.27s1.36.09 2 .27c1.53-1.04 2.2-.82 2.2-.82.44 1.1.16 1.92.08 2.12.51.56.82 1.27.82 2.15 0 3.07-1.87 3.75-3.65 3.95.29.25.54.73.54 1.48 0 1.07-.01 1.93-.01 2.2 0 .21.15.46.55.38A8.01 8.01 0 0016 8c0-4.42-3.58-8-8-8z" />
            </svg>
          </a>
        </div>
      </header>

      <main>
        {route.view === "home" && <Home health={health} onOpen={(id) => go(`#/task/${id}`)} />}
        {route.view === "task" && route.id && (
          <TaskView id={route.id} onBack={() => go("#/")} />
        )}
        {route.view === "rules" && <Rules />}
        {route.view === "settings" && <Settings health={health} refresh={refresh} />}
      </main>

      <footer className="footer">
        <span>谛听 Diting · 本地优先的 Chrome 扩展安全审查工作台</span>
        <span>
          源码不上传 · 动态验证用本机 Chrome · {health?.version ? `v${health.version}` : ""}
        </span>
      </footer>
    </div>
  );
}
