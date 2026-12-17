# AntiMW Lite 代码导读

这份导读对应 `app/` 下的课程实验代码。程序使用 Flask 提供可视化界面，扫描逻辑由 Python 核心模块执行；浏览器只负责上传输入和展示服务端结果。检测只使用项目附带的无害测试样本和规则，不运行样本，也不会删除用户原文件。

## 代码目录

| 路径 | 职责 | 主要输入与输出 |
| --- | --- | --- |
| `app/main.py` | 命令行入口和依赖装配；提供 `scan` 与 `web` 两种子命令 | CLI 参数 → 配置、检测器、扫描器或 Web 服务 |
| `app/config.py` | 读取 JSON 配置和 SHA-256 名单，并检查字段格式 | 配置文件 → `ScanSettings`、哈希集合 |
| `app/models.py` | 定义扫描记录和启发式结果的数据结构 | 检测证据 → `ScanRecord` / `HeuristicResult` |
| `app/scanner.py` | 核心扫描协调器：遍历、检测、判定、隔离和报告 | 文件路径 → 每文件记录与任务汇总 |
| `app/ai_analysis.py` | 可选 DeepSeek 证据解释器；只解释已有发现，不参与判定 | `ScanRecord` 证据 → AI 风险摘要、原因和建议 |
| `app/decision.py` | 按固定优先级将证据转换为 clean、suspicious、malicious 或 error | 哈希命中、YARA、分数、错误 → 最终判定 |
| `app/detectors/hash_detector.py` | 用 SHA-256 对比白名单和黑名单 | 摘要 → deny / allow / 无匹配 |
| `app/detectors/yara_detector.py` | 编译本地 YARA 规则并扫描文件 | 文件 → 命中的规则名称 |
| `app/detectors/heuristic_detector.py` | 检查双扩展名、可执行头、熵和可疑名称 | 文件名与有限字节样本 → 特征列表和分数 |
| `app/quarantine.py` | 复制命中样本并复核隔离副本 SHA-256 | 可疑/恶意文件 → `.sample` 副本和 JSON 元数据 |
| `app/reporting.py` | 将所有判定追加到 JSON Lines 文件 | `ScanRecord` → 一行 JSON |
| `app/web.py` | Flask 页面、状态、上传扫描和安全演示 API | HTTP 请求 ↔ 扫描器与 JSON 响应 |
| `app/templates/index.html` | 控制台结构、输入控件、指标、结果、活动表格 | HTML 节点 ID 和翻译键供 JavaScript 更新 |
| `app/static/app.js` | 中英文切换、拖放上传、请求 API 和渲染结果 | 用户操作 → HTTP API；API JSON → 可视化结果 |
| `app/static/app.css` | 颜色、布局、组件样式和窄屏响应式规则 | HTML 类名 → 页面呈现 |
| `rules/basic.yar` | EICAR 和课程模拟标记的文本匹配规则 | 文件内容 → 规则命中 |
| `data/config.json` | 文件大小、读取块大小、样本大小和启发式阈值 | 启动参数 → `ScanSettings` |
| `data/deny_hashes.json` / `data/allow_hashes.json` | SHA-256 精确匹配名单 | 文件摘要 → 白/黑名单结果 |
| `tests/` | 判定、扫描器和 Web API 的回归测试 | 断言返回值、报告、隔离副本及输入保留行为 |
| `Dockerfile` / `compose.yaml` | 构建 Linux 镜像并以受限容器运行 Web 实验 | 项目源代码 → 本机 `127.0.0.1:8080` 服务 |
| `scripts/create_eicar_sample.py` | 生成无害 EICAR 文本测试样本 | 测试字符串 → `samples/eicar.com.txt` |

## 一次文件扫描的数据流

```text
浏览器选择文件 / 安全样本套件
  → app.js 发送 POST /api/scan 或 POST /api/demo
  → app/web.py 保存临时上传文件并调用 WebScanner.scan()
  → app/scanner.py 安全遍历并检查大小
  → 一次分块读取计算 SHA-256，同时保留有限大小的样本前缀
  → hash_detector + yara_detector + heuristic_detector 产生证据
  → decision.py 按优先级产生最终判定
  → 如果启用 AI 且结果为 suspicious / malicious，只发送结构化证据给 DeepSeek
  → AI 返回解释、风险等级和建议；失败时不改变本地判定
  → suspicious / malicious 时复制到隔离目录并校验副本摘要
  → reporting.py 追加 JSONL 记录
  → web.py 返回本次记录和汇总，app.js 更新结果卡片与最近活动
```

上传临时目录会在请求完成后清理。隔离目录存放的是独立副本，原始样本不被删除或改写。`/api/status` 从 JSONL 读取历史，汇总计数并为顶部指标和活动表格提供数据。

### AI 分析边界

`app/ai_analysis.py` 是辅助解释层，不是第二个判定引擎。它默认关闭；只有显式设置 `ANTIMW_AI_ENABLED=1` 且存在 `DEEPSEEK_API_KEY` 时才会调用 API。请求只包含文件名、大小、SHA-256、哈希名单结果、YARA 命中、启发式标记、分数和已经确定的本地 verdict，不包含文件原文、字节样本或绝对路径。AI 结果写入 `ScanRecord.ai_analysis`，网络失败以 `unavailable` 记录，不能把 `clean` 改成 `malicious`，也不能把已发现的 `malicious` 改成 `clean`。

## 判定算法

核心规则在 `app/decision.py`，从上到下执行，前一条命中就返回：

1. 如果存在读取或检测错误，判为 `error`，避免把未完整检查的文件报告为干净。
2. 如果 SHA-256 命中 deny 名单，或任意 YARA 规则命中，判为 `malicious`。
3. 如果命中 allow 名单，判为 `clean`。白名单不会覆盖上一步的明确恶意证据。
4. 如果启发式分数达到配置阈值，判为 `suspicious`。
5. 其余情况判为 `clean`。

启发式只提供解释性较弱的风险线索，不单独判定恶意。每项特征的分值和原始标记会写入扫描记录，便于在控制台和 JSONL 中查看为什么得到该分数。

## 关键安全处理

- 扫描器拒绝符号链接根目录，遍历时也不跟随符号链接，避免扫描范围意外扩张。
- 单文件大小和每次上传数量均有上限；哈希分块处理，启发式仅读取有限字节。
- 可疑和恶意文件只复制到隔离区，并对复制品重新计算 SHA-256；复制失败会记为错误。
- 上传文件名经过安全化处理，同批同名文件会重命名；上传临时目录在请求结束后移除。
- Compose 将容器设为只读根文件系统、非 root 用户、移除 Linux capabilities、限制资源；AI 关闭时不产生对外请求，AI 开启时仅访问配置的 DeepSeek API；样本目录以只读方式挂载。
- Docker 隔离降低实验风险，但不等于真实恶意软件动态分析沙箱；不要导入或执行真实恶意软件。

## 测试在验证什么

- `tests/test_decision.py` 检查证据优先级、白名单行为和错误判定。
- `tests/test_scanner.py` 检查干净文件不被改动、命中样本只被复制隔离、超大文件跳过、符号链接不跟随和伪装扩展名启发式，并用本地替身验证 AI 只补充解释字段、不改变 YARA 产生的恶意判定。
- `tests/test_web.py` 使用 Flask 测试客户端验证健康状态、上传扫描和安全样本演示流程。

在 `antimw-lite/` 目录运行：

```bash
python -m unittest discover -s tests -v
```

容器启动、停止和测试样本说明见 `README.md`。
