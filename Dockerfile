# Clean Linux runtime. Executes inside THIS container, not on the Docker host.
# Set --build-arg PIP_INDEX_URL=... when the default PyPI is unreachable.
ARG PIP_INDEX_URL=https://pypi.org/simple
FROM python:3.12-slim AS build
ARG PIP_INDEX_URL
WORKDIR /src
COPY pyproject.toml LICENSE ./
COPY ai_ops_agent ./ai_ops_agent
RUN pip install --no-cache-dir build && python -m build --wheel

# Keep runtime independent of Dockerfile.test, including with the legacy builder.
FROM python:3.12-slim AS runtime
ARG PIP_INDEX_URL
LABEL org.opencontainers.image.source="https://github.com/hewenze11/ai-ops-agent"
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
RUN groupadd --gid 10001 aiops \
    && useradd --uid 10001 --gid 10001 --create-home --shell /bin/sh aiops \
    && mkdir -p /etc/ai-ops-agent /var/lib/ai-ops-agent \
    && chown 10001:10001 /var/lib/ai-ops-agent \
    && chmod 700 /var/lib/ai-ops-agent
COPY --from=build /src/dist/*.whl /tmp/wheels/
RUN pip install --no-cache-dir /tmp/wheels/*.whl && rm -rf /tmp/wheels
WORKDIR /home/aiops
USER 10001:10001
ENTRYPOINT ["ai-ops-agent"]
CMD ["--config", "/etc/ai-ops-agent/config.json"]
