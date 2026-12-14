FROM python:3.12-slim

WORKDIR /app

# nginx (front door) + envsubst (fills the port into the nginx config)
RUN apt-get update \
    && apt-get install -y --no-install-recommends nginx gettext-base \
    && rm -rf /var/lib/apt/lists/*

# Install MCP dependencies
COPY requirements-mcp.txt .

RUN pip install --no-cache-dir \
    --trusted-host pypi.org \
    --trusted-host files.pythonhosted.org \
    -r requirements-mcp.txt

# Copy MCP code
COPY mcp_server/ ./mcp_server/

# nginx config template and the script that starts nginx + the bridge
COPY nginx.conf.template /etc/nginx/nginx.conf.template
COPY start.sh /start.sh
# strip Windows line endings if the file was edited on Windows
RUN sed -i 's/\r$//' /start.sh && chmod +x /start.sh

# non-root user; start.sh fixes the log volume ownership then drops to this user
RUN useradd --system --create-home --uid 10001 appuser \
    && mkdir -p /app/logs \
    && chown -R appuser:appuser /app /var/log/nginx /var/lib/nginx

# nginx listens on PORT (public). The bridge listens only on 127.0.0.1:BRIDGE_PORT.
ENV PORT=8000
ENV BRIDGE_PORT=8001
ENV BRIDGE_HOST=127.0.0.1

EXPOSE 8000

# nosemgrep: home.runner.work._temp.rules.dockerfile.security.missing-user
CMD ["/start.sh"]
# FROM python:3.12-slim

# WORKDIR /app

# # Install MCP dependencies
# COPY requirements-mcp.txt .

# RUN pip install --no-cache-dir \
#     --trusted-host pypi.org \
#     --trusted-host files.pythonhosted.org \
#     -r requirements-mcp.txt

# # Copy MCP code
# COPY mcp_server/ ./mcp_server/

# ENV PORT=8000

# EXPOSE 8000

# CMD ["python", "-m", "mcp_server.server"]