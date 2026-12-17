// 缓存页面节点，避免每次渲染都重复查找 DOM。
const elements = {
  activityBody: document.querySelector("#activityBody"),
  activityCount: document.querySelector("#activityCount"),
  busyLayer: document.querySelector("#busyLayer"),
  clearButton: document.querySelector("#clearButton"),
  demoButton: document.querySelector("#demoButton"),
  dropZone: document.querySelector("#dropZone"),
  emptyResult: document.querySelector("#emptyResult"),
  fileInput: document.querySelector("#fileInput"),
  fileList: document.querySelector("#fileList"),
  limitLabel: document.querySelector("#limitLabel"),
  metricFiles: document.querySelector("#metricFiles"),
  metricFindings: document.querySelector("#metricFindings"),
  metricAi: document.querySelector("#metricAi"),
  metricQuarantine: document.querySelector("#metricQuarantine"),
  metricScans: document.querySelector("#metricScans"),
  metricYara: document.querySelector("#metricYara"),
  refreshButton: document.querySelector("#refreshButton"),
  resultBadge: document.querySelector("#resultBadge"),
  resultContent: document.querySelector("#resultContent"),
  resultRecords: document.querySelector("#resultRecords"),
  resultSummary: document.querySelector("#resultSummary"),
  resultTimestamp: document.querySelector("#resultTimestamp"),
  scanButton: document.querySelector("#scanButton"),
  selection: document.querySelector("#selection"),
  selectionCount: document.querySelector("#selectionCount"),
  toast: document.querySelector("#toast"),
};

// 前端只保存本次选择和界面状态；持久扫描记录由后端 JSONL 管理。
let selectedFiles = [];
let toastTimer;
let currentLanguage = "zh";
const languageOverride = new URLSearchParams(window.location.search).get("lang");
if (languageOverride === "en" || languageOverride === "zh") {
  currentLanguage = languageOverride;
}
try {
  if (!languageOverride) {
    currentLanguage = localStorage.getItem("antimw-language") === "en" ? "en" : "zh";
  }
} catch {
  // The language selector remains usable when browser storage is disabled.
}
let latestResult = null;
let latestActivity = [];

// 中英文资源表：页面文案通过 data-i18n 键查找，避免散落条件判断。
const messages = {
  zh: {
    brandSubtitle: "实验控制台", engineOnline: "引擎在线", refresh: "刷新数据", overview: "运行概览",
    scanTasks: "扫描任务", scannedFiles: "已检文件", findings: "发现项", quarantineCopies: "隔离副本",
    scanWorkspace: "扫描工作区", newScan: "新建扫描", educationOnly: "教育环境 · 仅限合成样本",
    dropFiles: "拖入文件或点击选择", maxFiles: "最多 20 个文件", clear: "清空", startScan: "开始扫描",
    runSafeSuite: "运行安全样本套件", currentResult: "本次结果", waitingForScan: "等待扫描", notRun: "未运行",
    noResults: "暂无扫描结果", resultHint: "完成扫描后显示判定与检测依据", detectionPipeline: "检测链",
    pipelineOrder: "当前容器内执行顺序", ready: "就绪", safeWalk: "安全遍历", heuristics: "启发式",
    decisionQuarantine: "判定与隔离", recentActivity: "最近活动", jsonRecords: "JSON Lines 扫描记录",
    time: "时间", file: "文件", verdict: "判定", evidence: "检测依据", action: "操作", noRecords: "暂无记录",
    scanning: "正在扫描", clean: "干净", suspicious: "可疑", malicious: "恶意", skipped: "已跳过", error: "错误",
    files: "文件", task: "任务", countFiles: "个文件", countRecords: "条记录", summaryClean: "干净",
    summarySuspicious: "可疑", summaryMalicious: "恶意", hashList: "哈希名单", yara: "YARA", noMatches: "未发现匹配项",
    quarantineCopy: "已复制隔离", reportOnly: "仅报告", skippedSize: "超过限制", errorRecorded: "已记录错误",
    quarantineFailed: "隔离失败", operation: "操作", refreshDone: "数据已刷新", statusReadFailed: "状态读取失败",
    connectFailed: "无法连接扫描引擎", scanFailed: "扫描失败", selectFiles: "请选择至少一个文件",
    maxUploadFiles: "一次最多扫描 20 个文件", payloadTooLarge: "上传内容超过 55 MB 限制", suiteMissing: "安全样本套件不存在",
    heur_double_extension_executable: "双扩展名可执行文件", heur_executable_extension_without_header: "扩展名与文件头不符",
    heur_executable_header_extension_mismatch: "可执行文件头伪装", heur_high_entropy_sample: "高熵内容",
    heur_misleading_document_extension: "文档扩展名伪装", heur_suspicious_filename: "可疑文件名",
    aiAnalysis: "AI 分析", aiUnavailable: "AI 分析不可用", aiRisk: "AI 风险", aiEnabled: "已启用", aiDisabled: "未启用", aiMissingKey: "缺少 key",
  },
  en: {
    brandSubtitle: "Lab Console", engineOnline: "Engine online", refresh: "Refresh data", overview: "Runtime overview",
    scanTasks: "Scan tasks", scannedFiles: "Files scanned", findings: "Findings", quarantineCopies: "Quarantine copies",
    scanWorkspace: "Scan workspace", newScan: "New scan", educationOnly: "Educational use · synthetic samples only",
    dropFiles: "Drop files or click to browse", maxFiles: "Up to 20 files", clear: "Clear", startScan: "Start scan",
    runSafeSuite: "Run safe sample suite", currentResult: "Current result", waitingForScan: "Waiting for a scan", notRun: "Not run",
    noResults: "No scan results", resultHint: "Verdicts and evidence appear after a scan", detectionPipeline: "Detection pipeline",
    pipelineOrder: "Execution order inside this container", ready: "Ready", safeWalk: "Safe walk", heuristics: "Heuristics",
    decisionQuarantine: "Decision & quarantine", recentActivity: "Recent activity", jsonRecords: "JSON Lines scan records",
    time: "Time", file: "File", verdict: "Verdict", evidence: "Evidence", action: "Action", noRecords: "No records",
    scanning: "Scanning", clean: "Clean", suspicious: "Suspicious", malicious: "Malicious", skipped: "Skipped", error: "Error",
    files: "Files", task: "Task", countFiles: "files", countRecords: "records", summaryClean: "Clean",
    summarySuspicious: "Suspicious", summaryMalicious: "Malicious", hashList: "Hash list", yara: "YARA", noMatches: "No matches found",
    quarantineCopy: "Copied to quarantine", reportOnly: "Report only", skippedSize: "Size limit", errorRecorded: "Error recorded",
    quarantineFailed: "Quarantine failed", operation: "Action", refreshDone: "Data refreshed", statusReadFailed: "Could not read status",
    connectFailed: "Could not connect to the scanner", scanFailed: "Scan failed", selectFiles: "Select at least one file",
    maxUploadFiles: "A maximum of 20 files can be scanned at once", payloadTooLarge: "Upload exceeds the 55 MB limit", suiteMissing: "Safe sample suite is missing",
    heur_double_extension_executable: "Double-extension executable", heur_executable_extension_without_header: "Executable extension without matching header",
    heur_executable_header_extension_mismatch: "Executable header extension mismatch", heur_high_entropy_sample: "High-entropy content",
    heur_misleading_document_extension: "Misleading document extension", heur_suspicious_filename: "Suspicious filename",
    aiAnalysis: "AI analysis", aiUnavailable: "AI analysis unavailable", aiRisk: "AI risk", aiEnabled: "Enabled", aiDisabled: "Disabled", aiMissingKey: "Missing key",
  },
};

function t(key) {
  // 先查当前语言，再回退英文，最后返回 key 便于发现遗漏翻译。
  return messages[currentLanguage][key] || messages.en[key] || key;
}

function localizedServerError(message) {
  // 将后端当前使用的中文校验消息映射到资源键，界面两种语言都可读。
  const known = {
    "请选择至少一个文件": "selectFiles", "一次最多扫描 20 个文件": "maxUploadFiles",
    "上传内容超过 55 MB 限制": "payloadTooLarge", "安全样本套件不存在": "suiteMissing",
  };
  return known[message] ? t(known[message]) : message;
}

function translatePage() {
  // 切换语言时同时更新可访问性属性、选择器状态及已渲染数据。
  document.documentElement.lang = currentLanguage === "zh" ? "zh-CN" : "en";
  document.querySelectorAll("[data-i18n]").forEach((node) => {
    node.textContent = t(node.dataset.i18n);
  });
  document.querySelectorAll("[data-i18n-aria]").forEach((node) => {
    const key = node.dataset.i18nAria;
    if (node.hasAttribute("title")) node.setAttribute("title", t(key));
    if (node.hasAttribute("aria-label")) node.setAttribute("aria-label", t(key));
  });
  document.querySelectorAll(".language-option").forEach((button) => {
    const active = button.dataset.lang === currentLanguage;
    button.classList.toggle("active", active);
    button.setAttribute("aria-pressed", String(active));
  });
  renderFiles();
  if (latestResult) renderResult(latestResult);
  renderActivity(latestActivity);
}

function formatBytes(bytes) {
  // 统一用 B、KB 或 MB 展示上传文件大小。
  if (!Number.isFinite(bytes)) return "-";
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
}

function formatTime(value) {
  // 使用当前语言对应的浏览器区域设置格式化 UTC 时间戳。
  if (!value) return "-";
  return new Intl.DateTimeFormat(currentLanguage === "zh" ? "zh-CN" : "en", {
    month: "2-digit",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
  }).format(new Date(value));
}

function showToast(message) {
  // 新提示会替换旧提示，并在短暂显示后自动隐藏。
  clearTimeout(toastTimer);
  elements.toast.textContent = message;
  elements.toast.classList.add("visible");
  toastTimer = setTimeout(() => elements.toast.classList.remove("visible"), 3200);
}

function setBusy(isBusy) {
  // 扫描过程中禁用触发按钮，避免用户重复提交相同操作。
  elements.busyLayer.hidden = !isBusy;
  elements.scanButton.disabled = isBusy || selectedFiles.length === 0;
  elements.demoButton.disabled = isBusy;
}

function icon(name) {
  // 从 HTML 内的 SVG sprite 引用图标，避免动态拼接不可信 SVG 内容。
  const svg = document.createElementNS("http://www.w3.org/2000/svg", "svg");
  const use = document.createElementNS("http://www.w3.org/2000/svg", "use");
  use.setAttribute("href", `#icon-${name}`);
  svg.append(use);
  return svg;
}

function setFiles(files) {
  // 客户端最多保留 20 个选择项；后端仍会再次校验数量和大小。
  selectedFiles = Array.from(files).slice(0, 20);
  renderFiles();
  elements.dropZone.hidden = selectedFiles.length > 0;
  elements.selection.hidden = selectedFiles.length === 0;
  elements.scanButton.disabled = selectedFiles.length === 0;
}

function renderFiles() {
  // 用 textContent 写入文件名，避免将文件名作为 HTML 解释。
  elements.fileList.replaceChildren();
  elements.selectionCount.textContent = `${selectedFiles.length} ${t("countFiles")}`;
  for (const file of selectedFiles) {
    const item = document.createElement("li");
    item.append(icon("file"));
    const name = document.createElement("span");
    name.textContent = file.name;
    const size = document.createElement("small");
    size.textContent = formatBytes(file.size);
    item.append(name, size);
    elements.fileList.append(item);
  }
}

function clearFiles() {
  // 清理 input 值，确保用户可以重新选择同一个文件。
  elements.fileInput.value = "";
  setFiles([]);
}

function aggregateVerdict(records) {
  // 多文件扫描的总状态取最严重一项，显示顺序为恶意到干净。
  const priority = ["malicious", "suspicious", "error", "skipped", "clean"];
  return priority.find((verdict) => records.some((record) => record.verdict === verdict)) || "error";
}

function evidenceFor(record) {
  // 把后端结构化证据转为可读短句，不在前端重新做检测判断。
  const evidence = [];
  if (record.hash_match) evidence.push(`${t("hashList")}: ${record.hash_match}`);
  if (record.yara_matches?.length) evidence.push(`${t("yara")}: ${record.yara_matches.join(", ")}`);
  for (const flag of record.heuristic_flags || []) {
    const [key, score] = flag.split(":");
    evidence.push(`${t(`heur_${key}`)} +${score || 0}`);
  }
  if (record.errors?.length) evidence.push(...record.errors.map(localizedServerError));
  return evidence.length ? evidence.join(currentLanguage === "zh" ? "；" : "; ") : t("noMatches");
}

function actionLabel(action) {
  // 将内部动作代码翻译成适合界面展示的本地化描述。
  if (!action) return "-";
  if (action.startsWith("copied_to_quarantine")) return t("quarantineCopy");
  const labels = {
    report_only: t("reportOnly"),
    skipped: t("skipped"),
    skipped_size_limit: t("skippedSize"),
    error_recorded: t("errorRecorded"),
    quarantine_failed: t("quarantineFailed"),
  };
  return labels[action] || action;
}

function aiAnalysisLabel(analysis) {
  // AI 只展示解释结果；最终 verdict 始终来自本地确定性检测器。
  if (!analysis) return "";
  if (analysis.status !== "ok") return `${t("aiAnalysis")}: ${t("aiUnavailable")}`;
  const risk = analysis.risk || "unknown";
  const summary = analysis.summary || t("aiUnavailable");
  return `${t("aiAnalysis")} (${t("aiRisk")}: ${risk}) ${summary}`;
}

function renderResult(payload) {
  // 渲染本次 API 返回的汇总和逐文件结果，并缓存以支持语言重绘。
  latestResult = payload;
  const records = payload.records || [];
  const counts = payload.summary?.counts || {};
  const verdict = aggregateVerdict(records);
  elements.resultTimestamp.textContent = `${t("task")} ${String(payload.summary?.scan_id || "").slice(0, 8)}`;
  elements.resultBadge.className = `verdict-badge ${verdict}`;
  elements.resultBadge.textContent = t(verdict);
  elements.emptyResult.hidden = true;
  elements.resultContent.hidden = false;

  const summaryItems = [
    [t("files"), records.length],
    [t("summaryClean"), counts.clean || 0],
    [t("summarySuspicious"), counts.suspicious || 0],
    [t("summaryMalicious"), counts.malicious || 0],
  ];
  elements.resultSummary.replaceChildren();
  for (const [label, value] of summaryItems) {
    const item = document.createElement("div");
    const name = document.createElement("span");
    name.textContent = label;
    const number = document.createElement("strong");
    number.textContent = value;
    item.append(name, number);
    elements.resultSummary.append(item);
  }

  elements.resultRecords.replaceChildren();
  for (const record of records) {
    const item = document.createElement("div");
    item.className = "record-item";
    const top = document.createElement("div");
    top.className = "record-top";
    const name = document.createElement("strong");
    name.textContent = record.path;
    const badge = document.createElement("span");
    badge.className = `verdict-badge ${record.verdict}`;
    badge.textContent = t(record.verdict);
    top.append(name, badge);
    const details = document.createElement("div");
    details.className = "record-details";
    const evidence = document.createElement("div");
    evidence.textContent = evidenceFor(record);
    const hash = document.createElement("div");
    hash.textContent = record.sha256 ? `SHA-256 ${record.sha256}` : "SHA-256 -";
    const action = document.createElement("div");
    action.textContent = `${t("operation")} ${actionLabel(record.action)} · ${formatBytes(record.size)}`;
    details.append(evidence, hash, action);
    const ai = aiAnalysisLabel(record.ai_analysis);
    if (ai) {
      const aiLine = document.createElement("div");
      aiLine.textContent = ai;
      details.append(aiLine);
    }
    item.append(top, details);
    elements.resultRecords.append(item);
  }
}

function renderActivity(records) {
  // 绘制最近活动表格；所有动态字段均作为文本节点插入。
  latestActivity = records;
  elements.activityBody.replaceChildren();
  elements.activityCount.textContent = `${records.length} ${t("countRecords")}`;
  if (!records.length) {
    const row = document.createElement("tr");
    row.className = "empty-row";
    const cell = document.createElement("td");
    cell.colSpan = 5;
    cell.textContent = t("noRecords");
    row.append(cell);
    elements.activityBody.append(row);
    return;
  }
  for (const record of records) {
    const row = document.createElement("tr");
    const values = [
      formatTime(record.timestamp),
      record.path,
      t(record.verdict),
      evidenceFor(record),
      actionLabel(record.action),
    ];
    values.forEach((value, index) => {
      const cell = document.createElement("td");
      if (index === 2) {
        const verdict = document.createElement("span");
        verdict.className = `table-verdict ${record.verdict}`;
        verdict.textContent = value;
        cell.append(verdict);
      } else {
        cell.textContent = value;
      }
      row.append(cell);
    });
    elements.activityBody.append(row);
  }
}

async function refreshStatus() {
  // GET /api/status：刷新仪表数字、YARA 状态和最近记录。
  try {
    const response = await fetch("/api/status", { cache: "no-store" });
    if (!response.ok) throw new Error(t("statusReadFailed"));
    const data = await response.json();
    elements.metricScans.textContent = data.scans;
    elements.metricFiles.textContent = data.files;
    elements.metricFindings.textContent = data.findings;
    elements.metricQuarantine.textContent = data.quarantined;
    elements.metricYara.textContent = data.yara === "ready"
      ? (currentLanguage === "zh" ? "已加载" : "Loaded")
      : (currentLanguage === "zh" ? "不可用" : "Unavailable");
    const aiLabels = { enabled: t("aiEnabled"), disabled: t("aiDisabled"), missing_key: t("aiMissingKey") };
    elements.metricAi.textContent = aiLabels[data.ai] || data.ai || t("aiDisabled");
    elements.limitLabel.textContent = `≤ ${data.max_file_mb} MB`;
    renderActivity(data.recent || []);
  } catch (error) {
    showToast(localizedServerError(error.message || t("connectFailed")));
  }
}

async function submit(endpoint, formData) {
  // 统一处理扫描 POST：显示忙碌层、解析 JSON、更新结果并报告错误。
  setBusy(true);
  try {
    const options = { method: "POST" };
    if (formData) options.body = formData;
    const response = await fetch(endpoint, options);
    const payload = await response.json();
    if (!response.ok) throw new Error(localizedServerError(payload.error || t("scanFailed")));
    renderResult(payload);
    await refreshStatus();
    return true;
  } catch (error) {
    showToast(localizedServerError(error.message || t("scanFailed")));
    return false;
  } finally {
    setBusy(false);
  }
}

// 事件连接用户操作与 API：上传、演示扫描、刷新、语言切换和拖放。
elements.fileInput.addEventListener("change", () => setFiles(elements.fileInput.files));
elements.clearButton.addEventListener("click", clearFiles);
elements.scanButton.addEventListener("click", async () => {
  const form = new FormData();
  selectedFiles.forEach((file) => form.append("files", file));
  if (await submit("/api/scan", form)) clearFiles();
});
elements.demoButton.addEventListener("click", () => submit("/api/demo"));
elements.refreshButton.addEventListener("click", async () => {
  await refreshStatus();
  showToast(t("refreshDone"));
});

document.querySelectorAll(".language-option").forEach((button) => {
  button.addEventListener("click", () => {
    currentLanguage = button.dataset.lang === "en" ? "en" : "zh";
    try {
      localStorage.setItem("antimw-language", currentLanguage);
    } catch {
      // Keep the current choice for this page session.
    }
    translatePage();
  });
});

for (const eventName of ["dragenter", "dragover"]) {
  elements.dropZone.addEventListener(eventName, (event) => {
    event.preventDefault();
    elements.dropZone.classList.add("dragging");
  });
}
for (const eventName of ["dragleave", "drop"]) {
  elements.dropZone.addEventListener(eventName, (event) => {
    event.preventDefault();
    elements.dropZone.classList.remove("dragging");
  });
}
elements.dropZone.addEventListener("drop", (event) => setFiles(event.dataTransfer.files));

translatePage();
refreshStatus();
