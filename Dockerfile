FROM python:3.12-slim

WORKDIR /app

# Install MCP dependencies
COPY requirements-mcp.txt .

RUN pip install --no-cache-dir \
    --trusted-host pypi.org \
    --trusted-host files.pythonhosted.org \
    -r requirements-mcp.txt

# Copy MCP code
COPY mcp_server/ ./mcp_server/

ENV PORT=8000

EXPOSE 8000

CMD ["python", "-m", "mcp_server.server"]