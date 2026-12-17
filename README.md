# AntiMW Lite

AntiMW Lite is a small course-project scanner designed for macOS users who run Linux through Docker Desktop. It demonstrates a controlled anti-malware workflow without claiming to be a commercial security product.

For a Chinese module-by-module explanation, detection algorithm, and end-to-end data flow, see [CODE_GUIDE.md](CODE_GUIDE.md).

## Features

- SHA-256 allow/deny list checks
- Compiled YARA rules, including harmless EICAR and simulated marker rules
- Simple, explainable file-name, header, and entropy heuristics
- Read-only source scanning; symbolic links are never followed
- Size limits and chunked hashing
- Copy-only quarantine with hash verification and metadata
- One JSON Lines record for every clean, suspicious, malicious, skipped, or failed file
- Optional DeepSeek evidence explanation for suspicious or malicious results; it never changes the local verdict
- Non-root, read-only Docker container

## Visual console on macOS

Install and start Docker Desktop, then run:

```bash
cd antimw-lite
python3 scripts/create_eicar_sample.py
docker compose up -d --build
```

Open <http://127.0.0.1:8080>. The local console supports drag-and-drop file uploads, a four-file safe demonstration suite, scan evidence, quarantine counts, and recent JSON Lines activity. The suite covers EICAR/YARA, a simulated ransomware marker, a deny-listed SHA-256, and misleading double-extension heuristics. None of these fixtures contains executable malware. The long-running container appears in Docker Desktop as `antimw-lite-antimw-1`.

Stop the console with:

```bash
docker compose down
```

The service binds only to localhost. With AI disabled, the application does not make outbound requests. Uploaded temporary files are removed after each scan; suspicious or malicious content is preserved only as a verified quarantine copy.

## Optional DeepSeek analysis

AI analysis is disabled by default. When enabled, the scanner sends only structured evidence—file name, size, SHA-256, hash-list result, YARA matches, heuristic flags, score, and the local verdict—to DeepSeek. It never sends the file contents, and the deterministic local verdict remains authoritative.

Configure the key in the shell or in an untracked local `.env` file, then rebuild/start the service:

```bash
export ANTIMW_AI_ENABLED=1
export DEEPSEEK_API_KEY='your-key-here'
docker compose up -d --build
```

You can copy `.env.example` as a naming reference. Never commit a real key. If the API is unavailable, the scan still completes and the report records that the advisory explanation was unavailable. Enabling this option allows outbound requests from the container to the configured DeepSeek endpoint.

The image is multi-architecture because it uses the official Python 3.12 slim image. Docker Desktop automatically selects Apple Silicon (`arm64`) or Intel (`amd64`).

## Command-line scan in Docker

The same image can still run as a one-off CLI scanner:

```bash
docker compose run --rm --no-deps antimw \
  scan /scan \
  --rules /app/rules \
  --config /app/data/config.json \
  --deny-hashes /app/data/deny_hashes.json \
  --allow-hashes /app/data/allow_hashes.json \
  --report /output/results.jsonl \
  --quarantine /quarantine
```

Exit code `1` is expected when a safe fixture is detected because it means the scan completed with a finding.

## Run without Docker

Python 3.12 or newer is recommended:

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python -m app.main scan samples \
  --rules rules \
  --config data/config.json \
  --deny-hashes data/deny_hashes.json \
  --allow-hashes data/allow_hashes.json \
  --report reports/results.jsonl \
  --quarantine quarantine
```

If `yara-python` is absent, the host command prints a warning and still runs hash and heuristic checks. The Docker image installs YARA support and is the reference environment.

## Tests and quality tools

The functional tests use only Python's standard library:

```bash
python -m unittest discover -s tests -v
```

Optional course evidence can be generated after installing `requirements-dev.txt`:

```bash
ruff check .
bandit -r app
pip-audit -r requirements.txt
```

## Exit codes

- `0`: scan completed with no suspicious or malicious findings
- `1`: scan completed and findings were reported
- `2`: configuration, startup, or scan failure

Per-file read and detector errors are recorded in JSON Lines so one bad file does not erase the rest of the scan.

## Safety limits

This software is for an educational demonstration only. Use the included synthetic fixtures and the official EICAR test string. Do not download, execute, or distribute live malware. Docker isolation reduces risk but is not a malware-analysis sandbox.

## 中文说明

本项目是课程作业级别的反恶意软件原型。运行 `docker compose up -d --build` 后可通过 <http://127.0.0.1:8080> 使用可视化控制台。内置安全样本套件覆盖 EICAR、模拟勒索标记、SHA-256 黑名单和双扩展名启发式检测，但不包含可执行恶意代码。发现可疑内容时只复制到隔离目录，不会执行文件。不要使用真实恶意软件。
