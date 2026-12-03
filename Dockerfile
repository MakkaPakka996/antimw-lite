# 使用精简 Python 基础镜像，容器内运行 Linux 版课程扫描器。
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /app

# 先复制依赖清单，便于依赖不变时复用 Docker 构建缓存。
COPY requirements.txt ./
RUN pip install --no-cache-dir --requirement requirements.txt \
    && groupadd --gid 10001 scanner \
    && useradd --uid 10001 --gid scanner --no-create-home --shell /usr/sbin/nologin scanner

# 仅将运行所需的应用代码、配置和 YARA 规则放入镜像。
COPY --chown=scanner:scanner app ./app
COPY --chown=scanner:scanner data ./data
COPY --chown=scanner:scanner rules ./rules

# 使用无登录权限的非 root 用户执行 Web 或 CLI 扫描。
USER 10001:10001
ENTRYPOINT ["python", "-m", "app.main"]
CMD ["--help"]
