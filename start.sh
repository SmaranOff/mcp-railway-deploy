#!/bin/bash
# Starts the bridge (on 127.0.0.1) and nginx (on the public PORT).
# If either one stops, the container stops so Railway restarts it.
set -u

export PORT="${PORT:-8000}"
export BRIDGE_PORT="${BRIDGE_PORT:-8001}"
export BRIDGE_HOST="${BRIDGE_HOST:-127.0.0.1}"
export LOG_DIR="${LOG_DIR:-/app/logs}"
mkdir -p "$LOG_DIR"

# Fill the ports and log folder into the nginx config
envsubst '${PORT} ${BRIDGE_PORT} ${LOG_DIR}' \
    < /etc/nginx/nginx.conf.template > /etc/nginx/nginx.conf
nginx -t || exit 1

# Rotate the nginx access log every 24 hours and delete old ones
(
    while true; do
        sleep 86400
        mv "$LOG_DIR/nginx-access.log" "$LOG_DIR/nginx-access.log.$(date -u +%F)" 2>/dev/null
        nginx -s reopen 2>/dev/null
        find "$LOG_DIR" -name 'nginx-access.log.*' -mtime "+${LOG_RETENTION_DAYS:-90}" -delete
    done
) &

python -m mcp_server.server &
nginx -g 'daemon off;' &

# Wait until either process exits, then stop everything
wait -n
code=$?
kill 0 2>/dev/null
exit "$code"