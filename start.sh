#!/bin/bash
# Starts the bridge (on 127.0.0.1) and nginx (on the public PORT).
# If either one stops, the container stops so Railway restarts it.
set -u

# Running as root: fix ownership of the log volume, then re-run this script as appuser
if [ "$(id -u)" = "0" ]; then
    LOG_DIR="${LOG_DIR:-/app/logs}"
    mkdir -p "$LOG_DIR"
    chown -R appuser:appuser "$LOG_DIR"
    exec setpriv --reuid=appuser --regid=appuser --init-groups "$0" "$@"
fi

export PORT="${PORT:-8000}"
export BRIDGE_PORT="${BRIDGE_PORT:-8001}"
export BRIDGE_HOST="${BRIDGE_HOST:-127.0.0.1}"
export LOG_DIR="${LOG_DIR:-/app/logs}"
mkdir -p "$LOG_DIR"

# Fill the ports and log folder into a temporary nginx config
envsubst '${PORT} ${BRIDGE_PORT} ${LOG_DIR}' \
    < /etc/nginx/nginx.conf.template > /tmp/nginx.conf
nginx -c /tmp/nginx.conf -t || exit 1

# Rotate the nginx access log every 24 hours and delete old ones
(
    while true; do
        sleep 86400
        mv "$LOG_DIR/nginx-access.log" "$LOG_DIR/nginx-access.log.$(date -u +%F)" 2>/dev/null
        nginx -c /tmp/nginx.conf -s reopen 2>/dev/null
        find "$LOG_DIR" -name 'nginx-access.log.*' -mtime "+${LOG_RETENTION_DAYS:-90}" -delete
    done
) &

python -m mcp_server.server &
nginx -c /tmp/nginx.conf -g 'daemon off;' &

# Wait until either process exits, then stop everything
wait -n
code=$?
kill 0 2>/dev/null
exit "$code"