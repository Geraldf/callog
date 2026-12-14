# Alternative zum LXC: Docker (z. B. in der bestehenden Docker-VM).
# Wegen SIP/UDP und NAT unbedingt mit network_mode: host betreiben (siehe docker-compose.yml).
FROM python:3.12-slim
WORKDIR /app
COPY pyproject.toml ./
COPY calllog ./calllog
RUN pip install --no-cache-dir . && useradd --system calllog && mkdir -p /data && chown calllog /data
USER calllog
ENV CALLLOG_CONFIG=/config/config.toml
CMD ["calllog"]
