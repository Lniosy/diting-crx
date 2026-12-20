<p align="center">
  <img src="docs/screenshots/logo.svg" width="96" alt="Diting">
</p>

<h1 align="center">谛听 · Diting</h1>

<p align="center">丢一个 Chrome 扩展进来，把它的攻击面拆开。</p>

<p align="center">
  <a href="LICENSE"><img alt="License: MIT" src="https://img.shields.io/badge/license-MIT-e0443e"></a>
  <a href="https://github.com/Lniosy/diting-crx/actions/workflows/test.yml"><img alt="tests" src="https://github.com/Lniosy/diting-crx/actions/workflows/test.yml/badge.svg"></a>
  <img alt="Python 3.9+" src="https://img.shields.io/badge/Python-3.9%2B-3776AB?logo=python&logoColor=white">
  <img alt="FastAPI" src="https://img.shields.io/badge/FastAPI-0.115-009688?logo=fastapi&logoColor=white">
  <img alt="React" src="https://img.shields.io/badge/React-19-61DAFB?logo=react&logoColor=black">
  <img alt="Chrome" src="https://img.shields.io/badge/Chrome-CDP%20loadUnpacked-4285F4?logo=googlechrome&logoColor=white">
</p>

<p align="center">
  <a href="#快速开始">快速开始</a> ·
  <a href="#三种入口">三种入口</a> ·
  <a href="#接上-deepseek">DeepSeek</a> ·
  <a href="#检测能力">检测能力</a> ·
  <a href="#动态验证">动态验证</a> ·
  <a href="#项目结构">项目结构</a>
</p>

![谛听工作台](docs/screenshots/home.png)

> 白泽（Baiz）把 APK 审查拆成「拆包 → 逆向 → 审计 → 设备验证 → 报告」。
> 谛听是同一套思路的 Chrome 扩展版本：商店搜索或上传 CRX，六个 Agent 接力，
> 静态规则先扫一遍，再在**真实 Chrome**里把资源暴露、外部消息、CSP 复现出来，
> 最后输出 Markdown 和 Word 报告。

## 为什么是谛听

- **证据先行**：每条发现都带规则 ID、文件行号、代码片段；动态结论带真实浏览器证据。
- **真的跑起来**：不是「扫一遍 manifest 给个分」。用 CDP 把扩展装进 Chrome，网页能读到什么、能不能发消息、CSP 拦不拦，都实测。
- **本地优先**：样本、截图、报告都在本机 `data/`；只有你主动配置模型时，代码片段才会发给 DeepSeek。
- **没有 Key 也能用**：静态规则 + 动态验证是本地能力，模型只负责复核误报、补全复现路径和写结论。
- **灰色插件也能审**：商店下架的、本地打包的反付费墙/广告拦截类扩展，直接传 CRX。

## 快速开始

```bash
git clone https://github.com/Lniosy/diting-crx.git
cd diting
./start.sh          # macOS / Linux
# Windows: start.bat
```

打开 <http://127.0.0.1:8787>。

要求：

| 依赖 | 说明 |
| --- | --- |
| Python 3.9+ | 后端、规则引擎、报告 |
| Google Chrome | 动态验证。没有 Chrome 也能跑静态部分。Windows 会同时查找用户目录安装的 Chrome，也可用 `DITING_CHROME` 指定路径 |
| Node.js 18+ | 只在重新构建前端时需要；仓库已带 `web/dist` |

首次运行 `start.sh` 会按需创建 `.venv` 并安装依赖。也可以手动：

```bash
python3 -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt
python -m uvicorn server.main:app --host 127.0.0.1 --port 8787
```

## 三种入口

### 1. 商店搜索

输入关键词，后台用真实浏览器渲染 Chrome Web Store 搜索结果，点「审查」自动下载 CRX 并开始分析。

### 2. 上传 CRX / ZIP

拖进去就行。商店下架的扩展、自己打包的样本都走这里。

### 3. 商店链接或扩展 ID

`https://chromewebstore.google.com/detail/.../<id>`、32 位 ID、`.crx` / `.zip` 直链都认。直链会按 URL 下载，不会因为路径里碰巧有扩展 ID 就改去商店拉另一个包。

## 接上 DeepSeek

打开「设置」，填 [DeepSeek 官方 API](https://platform.deepseek.com/) 的 Key，点「保存配置」→「测试连接」。

- 默认 `https://api.deepseek.com`，模型 `deepseek-chat`
- Key 只写在本机 `data/config.json`（权限 600），接口不会回传明文
- 不配置也能跑完整流水线，只是没有模型复核和自然语言结论

内置的系统提示词在 [`server/llm.py`](server/llm.py)。它把任务固定为「用户提交样本的授权防御性审查」，
要求模型给出可利用路径、复现步骤和修复方式，而不是泛泛的安全建议；输出强制 JSON，
由平台合并回发现列表。你可以在设置页展开查看全文。

## 工作流

![任务详情](docs/screenshots/task.png)

| 阶段 | Agent | 产出 |
| --- | --- | --- |
| 拆包 | 拆包 Agent | CRX2/CRX3/ZIP 解析、RSA 验签、扩展 ID、文件清单、清单归一化 |
| 测绘 | 测绘 Agent | 权限面、入口、WAR、`externally_connectable`、外部端点、行为画像 |
| 静态审计 | 静态审计 Agent | 61 条规则，命中回到原始行号取证据 |
| 动态验证 | 动态验证 Agent | 真实 Chrome 加载扩展，实测 WAR / 外部消息 / 内容脚本 / CSP / 付费墙行为 |
| 定级 | 定级 Agent | 静态 + 动态合并去重，DeepSeek 复核误报，重新打分 |
| 报告 | 报告 Agent | 五章 Markdown + Word，含证据、复现、修复和覆盖缺口 |

每一次 Agent 输出都会实时推到前端；刷新页面任务还在跑。

## 检测能力

静态规则 61 条，覆盖 8 类：

| 类别 | 例子 |
| --- | --- |
| 权限面 | 全站主机权限、`debugger`、`nativeMessaging`、`webRequest` 全量拦截、Cookie/历史/剪贴板 |
| 代码执行 | `eval`、`new Function`、`executeScript({code})`、远程 `importScripts`、下载-执行链 |
| 消息隔离 | `onMessage` 缺 sender 校验、`postMessage("*")`、`onMessageExternal`、MAIN world |
| 数据外泄 | 表单采集、键盘监听、剪贴板读取、Webhook 回传、裸 IP 端点、页面内容编码外发 |
| 供应链 | 非商店 `update_url`、CDN 脚本、远程配置、旧版 jQuery |
| 对抗分析 | `_0x` 混淆、`atob+eval`、反调试、动态属性调用 |
| 行为画像 | **反付费墙**、广告拦截、指纹 API、页面自动化（能力，不是漏洞） |
| 计费授权 | 本地会员标记、客户端许可证、本地试用期、结账地址、消息直接打开付费功能 |

行为画像单独展示：比如识别到 `.paywall` / `.subscribe-wall` 选择器或动态移除订阅遮挡层，
会记为「付费墙绕过」能力；当测试页命中扩展的注入范围时，动态验证会塞一个 `.paywall`
元素进去，观察它是否被移除。
它不参与漏洞定级，但对判断插件性质很有用。

## 动态验证

这部分是整个项目最值得看的地方。实现方式：

1. 启动本机 Chrome，带 `--enable-unsafe-extension-debugging`
2. 通过 CDP `Extensions.loadUnpacked` 把解包目录装进浏览器（Chrome 137+）
3. 把 CRX 签名公钥写回 `manifest.key`，让运行时扩展 ID 与商店 ID 一致，测完还原
4. 起一个本地 HTTP 测试页，不依赖外网
5. 逐项实测：

| 检查 | 方法 | 能证明什么 |
| --- | --- | --- |
| 内容脚本注入 | CDP 隔离世界 + 脚本错误栈 | 扩展真的在每个页面执行 |
| WAR 暴露 | 网页 `fetch("chrome-extension://…")` | 任意网站能不能读到扩展内部文件 |
| 外部消息 | 网页 `chrome.runtime.sendMessage(id, …)` | 任意网站能不能驱动扩展 |
| CSP | 扩展页注入 inline `<script>` | CSP 到底拦不拦 |
| 付费墙行为 | 注入 `.paywall` 遮罩并观察 DOM | 插件是否真的移除订阅墙 |
| 运行时网络 | 浏览器请求事件 | 扩展在页面打开时联系了谁 |

失败也会留证据：Chrome 拒绝加载（例如 MV3 声明 `unsafe-eval`）、页面超时、扩展未注入，
都会变成一条明确的检查记录，而不是静默跳过。

![动态验证](docs/screenshots/dynamic.png)

## 报告

每次任务生成两份：

- `report.md`：五章结构，适合贴 issue、PR 或仓库
- `report.docx`：带标题层级、表格、代码块和扩展页截图，可直接交付

五章分别是：任务与范围 / 样本与攻击面 / 漏洞发现 / 动态验证记录 / 修复建议与覆盖缺口。
「覆盖缺口」会明确写出哪些没测（参数级污点追踪、真实登录态、商店吊销状态），
避免把「没测」写成「没问题」。

## 项目结构

```
diting/
├── server/
│   ├── main.py        FastAPI：API、SSE、静态工作台
│   ├── pipeline.py    六阶段编排与事件流
│   ├── crx.py         CRX2/CRX3 解析、验签、安全解包
│   ├── manifest.py    MV2/MV3 清单归一化
│   ├── rules.py       61 条规则
│   ├── static.py      扫描、去重、评分、行为画像
│   ├── dynamic.py     CDP 动态验证
│   ├── webstore.py    商店搜索 / 元数据 / CRX 下载
│   ├── llm.py         DeepSeek 客户端与内置审计提示词
│   ├── report.py      Markdown + Word
│   └── db.py          SQLite 任务与事件
├── web/               React + Vite 工作台
├── tests/             22 个单元/集成测试 + 恶意扩展夹具
├── scripts/e2e.py     命令行跑一遍完整流水线
└── start.sh
```

## 测试

```bash
python3 -m unittest discover -s tests -v
```

覆盖：

- CRX2 / CRX3 签名、篡改检测、扩展 ID、ZIP 路径穿越
- 清单归一化（MV2/MV3、WAR、externally_connectable、MAIN world）
- 静态规则命中、评分、去重、密钥脱敏
- 完整流水线：拆包 → 静态 → 报告，校验 Markdown 与 DOCX
- 动态验证：本地夹具实测 WAR / 外部消息 / CSP / 付费墙（无 Chrome 时自动跳过）

也可以不开服务直接跑：

```bash
python3 scripts/e2e.py tests/fixtures/evil-ext
```

## 已知边界

- 静态规则一定有误报；报告里用「已确认 / 较可能 / 待复核」区分，动态证据优先。
- 动态验证只覆盖清单声明的表面。特定站点注入、登录态越权、参数级污点追踪需要人工。
- 商店下载走 Google 的 update 接口，频率高时会被限流；失败会重试并落错误，不会假装成功。
- 商店搜索/下载需要能正常访问 Google。DNS 被劫持或网络受限时会先做 6 秒连通性预检，
  直接提示改用上传，不会让页面干等几分钟。
- 扩展 ID 依赖 CRX 签名公钥；纯 ZIP 没有签名，只能用运行时 ID。
- 只支持 Chrome / Chromium 系；Firefox `xpi` 不在范围内。

## 授权使用

本工具用于审查**你拥有或已获授权**的扩展，以及公开分发的商店样本。
动态验证只在你本机的临时浏览器配置里运行，不会登录你的账号，也不会修改线上数据。
请遵守目标平台的服务条款与当地法律。

## License

[MIT](LICENSE)

---

如果它帮你省掉了一次手工拆包，点个 Star 就够了。
