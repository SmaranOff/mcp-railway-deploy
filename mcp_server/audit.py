"""One JSON log line per tool call, written to stdout so it shows in Railway logs."""
import json
import sys
from datetime import datetime, timezone


def log_call(*, tool, auth_type, owner, customer=None, ip=None, status="ok"):
    print(json.dumps({
        "ts": datetime.now(timezone.utc).isoformat(),
        "tool": tool,
        "auth": auth_type,        # "api_key" or "auth0"
        "owner": owner,           # key owner or Auth0 subject
        "customer": customer,
        "ip": ip,                 # X-Real-IP; the vendor's IP for hosted connectors
        "status": status,
    }), file=sys.stdout, flush=True)
