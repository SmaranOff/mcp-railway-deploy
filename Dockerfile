FROM python:3.12-slim

# Set working directory inside the container
WORKDIR /app

# Copy only MCP dependencies
COPY requirements-mcp.txt .

# Install MCP SDK
# Trusted hosts are a temporary workaround for the SSL certificate issue
RUN pip install --no-cache-dir \
    --trusted-host pypi.org \
    --trusted-host files.pythonhosted.org \
    -r requirements-mcp.txt

# Copy only the MCP server code
COPY mcp_server/ ./mcp_server/

# Create shared directory
RUN mkdir -p /app/mcp_shared

# MCP server port
EXPOSE 8000

# Start the MCP server
CMD ["python", "-m", "mcp_server.filesystem_server"]