"""One JSON log line per tool call.

Every line goes to stdout (so it still shows in Railway's log view) and, when
LOG_DIR is set, also to a file in that folder:

    <LOG_DIR>/audit.log                 today's lines
    <LOG_DIR>/audit.log.YYYY-MM-DD      one file per past day (UTC)

Old daily files are deleted after LOG_RETENTION_DAYS (default 90).
A problem with the log folder never breaks a request.
"""
import json
import logging
import os
import sys
from datetime import datetime, timezone
from logging.handlers import TimedRotatingFileHandler

LOG_DIR = os.getenv("LOG_DIR", "").strip()
LOG_RETENTION_DAYS = int(os.getenv("LOG_RETENTION_DAYS", "90"))

_file_logger = None
if LOG_DIR:
    try:
        os.makedirs(LOG_DIR, exist_ok=True)
        _handler = TimedRotatingFileHandler(
            os.path.join(LOG_DIR, "audit.log"),
            when="midnight",
            utc=True,
            backupCount=LOG_RETENTION_DAYS,
            encoding="utf-8",
        )
        _handler.setFormatter(logging.Formatter("%(message)s"))
        _file_logger = logging.getLogger("audit_file")
        _file_logger.setLevel(logging.INFO)
        _file_logger.propagate = False
        _file_logger.addHandler(_handler)
        print(f"Audit log folder: {LOG_DIR}", file=sys.stderr)
    except OSError as error:
        print(f"WARNING: cannot write audit logs to {LOG_DIR}: {error}", file=sys.stderr)
        _file_logger = None


def log_call(*, tool, auth_type, owner, customer=None, ip=None, status="ok", login_ip=None):
    line = json.dumps({
        "ts": datetime.now(timezone.utc).isoformat(),
        "tool": tool,
        "auth": auth_type,        # "api_key", "auth0" or "shared_key"
        "owner": owner,           # key owner or Auth0 subject
        "customer": customer,
        "ip": ip,                 # X-Real-IP; the vendor's IP for hosted connectors
        "login_ip": login_ip,     # the person's IP when they signed in to Auth0
        "status": status,
    })
    print(line, file=sys.stdout, flush=True)
    if _file_logger is not None:
        try:
            _file_logger.info(line)
        except Exception as error:  # noqa: BLE001 - logging must never break a request
            print(f"WARNING: audit file write failed: {error!r}", file=sys.stderr)