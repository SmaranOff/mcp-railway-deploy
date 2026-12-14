"""Employee MCP server.

Claude and ChatGPT connect here (MCP over HTTPS at /mcp).

There is NO hand-written tool code in this file. At startup it downloads the
OpenAPI spec of the Employee Leave REST API (api.py) and FastMCP turns every
endpoint into an MCP tool automatically (FastMCP.from_openapi). A tool call is
forwarded to the REST API, which runs the real business logic.

To add or change a tool: change the REST API (api.py) and redeploy both
services. Nothing here needs to change, except TOOL_SCOPES if the new
endpoint should be usable by ChatGPT sign-ins.

Ways in:
  * Personal API key (Claude):  "emk_<id>_<secret>", one per person, checked
    against the api_keys table (only a hash is stored there).
  * Auth0 access token (ChatGPT): verified, and limited by TOOL_SCOPES.
  * Shared API key (legacy): works only while ALLOW_SHARED_KEY=true. Turn it
    off once everyone has a personal key.
Every tool call and every rejected request writes one JSON log line to stdout.
"""

import asyncio
import hashlib
import hmac
import html
import ipaddress
import json
import os
import secrets
import sys
import time
from pathlib import Path
from urllib.parse import parse_qs

import jwt
import uvicorn
from dotenv import load_dotenv  # pip install python-dotenv
from fastmcp import FastMCP
from jwt import PyJWKClient
from starlette.responses import HTMLResponse, JSONResponse

# The Dockerfile runs "python -m mcp_server.server", so the helper modules are
# imported through the package; the fallback covers "python server.py".
try:
    from mcp_server.audit import log_call
    from mcp_server.keystore import activate_key, ip_allowed_for_key, verify_key
except ImportError:
    from audit import log_call
    from keystore import activate_key, ip_allowed_for_key, verify_key

# Lets a tool call see the HTTP request that triggered it, so the caller's own
# credential can be forwarded to the backend.
try:
    from fastmcp.server.dependencies import get_http_request
except ImportError:
    get_http_request = None

# FastMCP 4 uses httpx2; FastMCP 2.x / 3.x use httpx. Use whichever is present.
try:
    import httpx2 as http_lib
except ImportError:
    import httpx as http_lib

# The route-mapping classes moved between FastMCP versions.
try:
    from fastmcp.server.providers.openapi import MCPType, RouteMap
except ImportError:
    from fastmcp.server.openapi import MCPType, RouteMap

# ---------------------------------------------------------------------------
# Configuration
# On a hosting platform, set these as environment variables in its dashboard.
# A local .env.docker is still read for testing, but override=False means
# real environment variables always win over the file.
# ---------------------------------------------------------------------------
HERE = Path(__file__).resolve().parent
for env_file in (HERE / ".env.docker", HERE.parent / ".env.docker"):
    if env_file.is_file():
        load_dotenv(env_file, override=False)
        print(f"Loaded env file: {env_file}", file=sys.stderr)
        break

# While true, the old shared MCP_API_KEY still works next to personal keys.
# Set to "false" (and delete MCP_API_KEY) once everyone has a personal key.
ALLOW_SHARED_KEY = os.getenv("ALLOW_SHARED_KEY", "true").lower() == "true"

REQUIRED_ENV = [
    "BACKEND_URL",       # base URL of the REST API, e.g. http://127.0.0.1:8001
    "SPEC_API_KEY",      # lets this server read the REST API's /openapi.json
    "CLIENT_IP_SIGNING_SECRET",  # signs the client IP passed to the backend
]
if ALLOW_SHARED_KEY:
    REQUIRED_ENV.append("MCP_API_KEY")  # legacy shared key Claude uses today
missing = [name for name in REQUIRED_ENV if not os.getenv(name)]
if missing:
    sys.exit(f"Missing required environment variables: {', '.join(missing)}")

MCP_API_KEY = os.getenv("MCP_API_KEY", "")
if MCP_API_KEY and len(MCP_API_KEY) < 32:
    sys.exit("MCP_API_KEY must be at least 32 characters long.")

# Database settings for the personal-key table (limited DB user, see schema.sql)
_missing_key_db = [
    name
    for name in ("KEYS_DB_HOST", "KEYS_DB_USER", "KEYS_DB_PASSWORD", "KEYS_DB_NAME")
    if not os.getenv(name)
]
if _missing_key_db:
    print(
        f"WARNING: {', '.join(_missing_key_db)} not set; personal API keys "
        "cannot be checked and will be refused.",
        file=sys.stderr,
    )

BACKEND_URL = os.environ["BACKEND_URL"].rstrip("/")
SPEC_API_KEY = os.environ["SPEC_API_KEY"]  # spec only; opens no business endpoint
CLIENT_IP_SIGNING_SECRET = os.environ["CLIENT_IP_SIGNING_SECRET"]
if len(CLIENT_IP_SIGNING_SECRET) < 32:
    sys.exit("CLIENT_IP_SIGNING_SECRET must be at least 32 characters long.")

# ---------------------------------------------------------------------------
# Auth0 configuration (used for ChatGPT sign-in)
# AUTH0_DOMAIN   e.g. dev-fh2j2jni6pqz30vl.us.auth0.com   (no https://)
# AUTH0_AUDIENCE the API identifier(s); comma-separated if more than one.
#                Must equal the MCP URL, e.g. https://<railway-url>/mcp
# PUBLIC_URL     the server's public base URL, WITHOUT /mcp and trailing slash
# ENFORCE_SCOPES set to "false" to switch scope checks off (emergency rollback)
# ---------------------------------------------------------------------------
AUTH0_DOMAIN = os.getenv("AUTH0_DOMAIN", "")
AUTH0_AUDIENCE = os.getenv("AUTH0_AUDIENCE", "")
AUDIENCES = [a.strip() for a in AUTH0_AUDIENCE.split(",") if a.strip()]
PUBLIC_URL = os.getenv("PUBLIC_URL", "").rstrip("/")
# Custom claim that the Auth0 post-login Action fills with the IP address the
# person signed in from. Must match the claim name used in the Action.
LOGIN_IP_CLAIM = os.getenv("LOGIN_IP_CLAIM", "https://mcp-gateway.example/login_ip")
# When true, a personal key is refused until its owner has opened /activate in
# a browser (so the key is tied to a recorded IP). Off by default.
REQUIRE_ACTIVATION = os.getenv("REQUIRE_ACTIVATION", "false").lower() == "true"
# With REQUIRE_ACTIVATION=true, a key also stops working this many hours after its
# last activation (the person opens /activate again to renew it). 0 = no time limit.
ACTIVATION_MAX_AGE_HOURS = float(os.getenv("ACTIVATION_MAX_AGE_HOURS", "0"))
ENFORCE_SCOPES = os.getenv("ENFORCE_SCOPES", "true").lower() != "false"

if not (AUTH0_DOMAIN and AUDIENCES and PUBLIC_URL):
    print(
        "WARNING: Auth0 not fully configured; only API keys will work.",
        file=sys.stderr,
    )

# Scopes that Auth0 users (ChatGPT) can be granted.
# Which of these a given person actually receives is decided in Auth0 by the
# roles assigned to that user (RBAC), not by this list.
SCOPES_SUPPORTED = ["read:employees", "read:leave_balances"]

# Which scope each tool needs when the caller signed in through Auth0.
# Keys are the REST API's operation_ids (= the generated tool names).
# Callers using an API key (Claude) are not subject to this map.
# Tools that are not listed here are denied for Auth0 users.
TOOL_SCOPES = {
    "list_employees": "read:employees",
    "get_employee_leave_balance": "read:leave_balances",
    "search_employees": "read:employees",
    "find_employees_low_on_leave": "read:leave_balances",
    "get_leave_summary": "read:leave_balances",
}

_jwks = (
    PyJWKClient(f"https://{AUTH0_DOMAIN}/.well-known/jwks.json")
    if AUTH0_DOMAIN
    else None
)


def verify_auth0_jwt(token: str) -> dict | None:
    """Return the token's claims if it is a valid Auth0 JWT for this API,
    otherwise None."""
    if not _jwks or not AUDIENCES:
        return None
    try:
        signing_key = _jwks.get_signing_key_from_jwt(token).key
        return jwt.decode(
            token,
            signing_key,
            algorithms=["RS256"],
            audience=AUDIENCES,
            issuer=f"https://{AUTH0_DOMAIN}/",
            options={"require": ["exp", "iss", "aud"]},
        )
    except jwt.PyJWTError as error:
        print(f"JWT rejected: {error}", file=sys.stderr)
        return None


def check_personal_key(key: str) -> dict | None:
    """Look the key up in the database. If the database cannot be reached the
    key is refused (never allowed)."""
    try:
        return verify_key(key)
    except Exception as error:  # noqa: BLE001
        print(f"Personal key check failed: {error!r}", file=sys.stderr)
        return None


def token_scopes(claims: dict) -> set[str]:
    """Collect granted scopes from the 'scope' string and 'permissions' list."""
    granted = set((claims.get("scope") or "").split())
    granted |= set(claims.get("permissions") or [])
    return granted


def denied_tool(claims: dict, body: bytes) -> str | None:
    """Look at a JSON-RPC request body. Return the name of the first tool call
    the token is NOT allowed to make, or None if everything is allowed."""
    try:
        payload = json.loads(body)
    except ValueError:
        return None  # not JSON: let the MCP layer reject it

    granted = token_scopes(claims)
    messages = payload if isinstance(payload, list) else [payload]

    for message in messages:
        if not isinstance(message, dict) or message.get("method") != "tools/call":
            continue  # initialize, tools/list, notifications, etc. are allowed
        params = message.get("params")
        tool = params.get("name") if isinstance(params, dict) else None
        needed = TOOL_SCOPES.get(tool)
        if needed is None or needed not in granted:
            print(
                f"Scope check failed: tool={tool!r} needs={needed!r} "
                f"granted={sorted(granted)}",
                file=sys.stderr,
            )
            return tool or "<unknown>"
    return None


def tool_names(body: bytes) -> list[str]:
    """Names of the tools called in a JSON-RPC request body (for the log)."""
    try:
        payload = json.loads(body)
    except ValueError:
        return []
    messages = payload if isinstance(payload, list) else [payload]
    names = []
    for message in messages:
        if isinstance(message, dict) and message.get("method") == "tools/call":
            params = message.get("params")
            if isinstance(params, dict) and params.get("name"):
                names.append(str(params["name"]))
    return names


async def read_body(receive) -> bytes:
    """Read the full request body from an ASGI receive channel."""
    chunks = []
    while True:
        message = await receive()
        if message["type"] == "http.disconnect":
            break
        chunks.append(message.get("body", b""))
        if not message.get("more_body", False):
            break
    return b"".join(chunks)


# ---------------------------------------------------------------------------
# Key activation page (/activate)
# The person opens this page in their own browser and pastes their key. The
# browser connects to us directly, so X-Real-IP is the person's own address.
# It is stored on the key's row and shown as login_ip in every later log line.
# ---------------------------------------------------------------------------
ACTIVATE_HEADERS = {
    "Cache-Control": "no-store",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Content-Security-Policy": (
        "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'"
    ),
}


def activation_ok(found: dict) -> bool:
    """Is this personal key allowed to be used right now, given the activation rules?"""
    if not REQUIRE_ACTIVATION:
        return True
    if found.get("ip_mode") == "CALL":
        return True  # CALL keys are checked on every call by the backend instead
    if not found.get("login_ip"):
        return False  # never activated
    if ACTIVATION_MAX_AGE_HOURS > 0:
        age = found.get("activation_age_seconds")
        if age is None or age > ACTIVATION_MAX_AGE_HOURS * 3600:
            return False  # activation has expired
    return True


def activation_page(message: str = "", ok: bool = False) -> str:
    colour = "#0a6b2d" if ok else "#a12a2a"
    note = (
        f'<p style="color:{colour};font-weight:600">{html.escape(message)}</p>'
        if message
        else ""
    )
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Activate your access key</title>
<style>
body{{font-family:system-ui,sans-serif;max-width:30rem;margin:4rem auto;padding:0 1rem;color:#1a1a1a}}
input{{width:100%;padding:.6rem;margin:.4rem 0 1rem;box-sizing:border-box;font-size:1rem}}
button{{padding:.6rem 1.2rem;font-size:1rem;cursor:pointer}}
</style></head><body><main>
<h1>Activate your access key</h1>
<p>Paste the key you were given. This links your key to the network address you are
connecting from now, and only works from a network your administrator has approved.</p>
{note}
<form method="post" action="/activate">
<label>Access key<input type="password" name="key" autocomplete="off" required></label>
<button type="submit">Activate</button>
</form></main></body></html>"""


def activate_with_key(key: str, ip: str) -> tuple[bool, str]:
    """Check the key and record the browser IP on it. The message never says
    whether a key exists, was revoked or has expired."""
    try:
        ipaddress.ip_address(ip)
    except ValueError:
        return False, "Could not determine your network address. Please try again."
    found = check_personal_key(key)
    if not found:
        return False, "That key was not accepted."
    try:
        approved = ip_allowed_for_key(found["key_id"], ip)
    except Exception as error:  # noqa: BLE001
        print(f"Whitelist lookup failed: {error!r}", file=sys.stderr)
        return False, "Activation failed. Please try again later."
    if not approved:
        # Tell the admin which address was tried, so they can verify it with the customer
        log_call(
            tool="activate",
            auth_type="api_key",
            owner=found["owner"],
            customer=found["customer"],
            ip=ip,
            login_ip=None,
            status="activation_denied",
        )
        return False, (
            f"Your network address ({ip}) is not approved for this key. "
            "Ask your administrator to approve it."
        )
    try:
        activate_key(found["key_id"], ip)
    except Exception as error:  # noqa: BLE001
        print(f"Activation failed: {error!r}", file=sys.stderr)
        return False, "Activation failed. Please try again later."
    log_call(
        tool="activate",
        auth_type="api_key",
        owner=found["owner"],
        customer=found["customer"],
        ip=ip,
        login_ip=ip,
        status="activated",
    )
    return True, f"Activated. Your key is now linked to {ip}."


async def handle_activate(scope, receive, send) -> None:
    headers = {k.lower(): v for k, v in scope["headers"]}
    ip = headers.get(b"x-real-ip", b"").decode(errors="ignore").strip() or (
        (scope.get("client") or ("",))[0]
    )
    if scope["method"] == "POST":
        body = await read_body(receive)  # small: nginx caps request bodies at 1 MB
        fields = parse_qs(body.decode(errors="ignore"))
        key = (fields.get("key") or [""])[0].strip()
        ok, message = await asyncio.to_thread(activate_with_key, key, ip)
        page = activation_page(message, ok)
        status = 200 if ok else 400
    elif scope["method"] == "GET":
        page, status = activation_page(), 200
    else:
        page, status = "Method not allowed", 405
    response = HTMLResponse(page, status_code=status, headers=ACTIVATE_HEADERS)
    await response(scope, receive, send)


# ---------------------------------------------------------------------------
# Build the tools from the REST API's OpenAPI spec
# ---------------------------------------------------------------------------
def load_openapi_spec(attempts: int = 10, delay: float = 3.0) -> dict:
    """Download the spec from the REST API. Retries, because on a fresh deploy
    the REST API may still be starting."""
    url = f"{BACKEND_URL}/openapi.json"
    last_error = None
    for attempt in range(1, attempts + 1):
        try:
            response = http_lib.get(
                url, headers={"X-Spec-Key": SPEC_API_KEY}, timeout=10.0
            )
            response.raise_for_status()
            return response.json()
        except Exception as error:  # noqa: BLE001 - any failure means "retry"
            last_error = error
            print(
                f"Waiting for the REST API ({attempt}/{attempts}): {error!r}",
                file=sys.stderr,
            )
            time.sleep(delay) # nosemgrep
    sys.exit(f"Could not load the OpenAPI spec from {url}: {last_error!r}")


openapi_spec = load_openapi_spec()

if get_http_request is None:
    sys.exit(
        "This FastMCP version cannot hand tool calls the caller's request, so the "
        "caller's credential cannot be forwarded to the backend."
    )


def caller_credential() -> str | None:
    """The credential (personal key or Auth0 token) of whoever triggered the
    tool call that is running right now."""
    try:
        request = get_http_request()
    except Exception:  # noqa: BLE001 - no HTTP request in this context
        return None
    auth = request.headers.get("authorization", "")
    if auth[:7].lower() == "bearer ":
        return auth[7:].strip() or None
    return request.headers.get("x-api-key") or None


def caller_ip() -> str | None:
    """The client IP of the connection behind the running tool call: X-Real-IP,
    which Railway's edge sets (it replaces anything the client sent) and nginx passes
    on. No fallback to the socket address, which is nginx, not the client. If there
    is no usable IP the backend refuses the call."""
    try:
        request = get_http_request()
    except Exception:  # noqa: BLE001
        return None
    return request.headers.get("x-real-ip", "").strip() or None


def sign_client_ip(ip: str, credential: str) -> str:
    """<ip>|<unix time>|<hmac>. The signature covers the IP, the time and a
    fingerprint of the credential, so the backend can tell the value came from
    this server, is fresh, and belongs to the key being used."""
    timestamp = str(int(time.time()))
    fingerprint = hashlib.sha256(credential.encode()).hexdigest()
    mac = hmac.new(
        CLIENT_IP_SIGNING_SECRET.encode(),
        f"{ip}|{timestamp}|{fingerprint}".encode(),
        hashlib.sha256,
    ).hexdigest()
    return f"{ip}|{timestamp}|{mac}"


async def attach_caller_credential(request) -> None:
    """Runs before every call to the backend. The backend gets the caller's own
    credential, never a master key. With no credential the call goes out
    without one and the backend refuses it."""
    credential = caller_credential()
    if credential:
        request.headers["Authorization"] = f"Bearer {credential}"
        ip = caller_ip()
        if ip:
            request.headers["X-Client-IP-Assertion"] = sign_client_ip(ip, credential)


# Every call a generated tool makes goes through this client. It has no master
# key; the hook above adds the caller's own credential. The timeout also
# applies to tool calls.
backend_client = http_lib.AsyncClient(
    base_url=BACKEND_URL,
    timeout=10.0,
    event_hooks={"request": [attach_caller_credential]},
)

mcp = FastMCP.from_openapi(
    openapi_spec=openapi_spec,
    client=backend_client,
    name="Employee Server",
    # Every endpoint becomes a tool (spelled out so older FastMCP versions,
    # which turned some GET endpoints into "resources", behave the same way).
    # To keep an endpoint OFF the tool list, add a RouteMap before this one:
    #   RouteMap(methods=["DELETE"], pattern=r".*", mcp_type=MCPType.EXCLUDE)
    route_maps=[RouteMap(methods="*", pattern=r".*", mcp_type=MCPType.TOOL)],
    # Do not show callers the REST API's raw error details
    mask_error_details=True,
)

# Startup report: which tools exist, and which ones ChatGPT sign-ins can use
_operation_ids = sorted(
    {
        operation["operationId"]
        for path_item in openapi_spec.get("paths", {}).values()
        for method, operation in path_item.items()
        if method in {"get", "post", "put", "patch", "delete"}
        and isinstance(operation, dict)
        and operation.get("operationId")
    }
)
print(f"Tools generated from the REST API: {_operation_ids}", file=sys.stderr)
for _name in _operation_ids:
    if _name not in TOOL_SCOPES:
        print(
            f"WARNING: tool '{_name}' has no entry in TOOL_SCOPES, so ChatGPT "
            "sign-ins cannot use it (API keys still can).",
            file=sys.stderr,
        )


@mcp.custom_route("/health", methods=["GET"])
async def health(request):
    """Liveness check used by the hosting platform."""
    return JSONResponse({"status": "ok"})


# ---------------------------------------------------------------------------
# Authentication, authorization and audit logging
# Pure ASGI middleware (not BaseHTTPMiddleware) so streaming responses work.
#
# Ways in:
#   1. Personal API key (Claude): "Authorization: Bearer emk_..." or
#      "x-api-key: emk_...". Looked up in the api_keys table. Full access to
#      every tool; revoke it to cut that person off immediately.
#   2. Auth0 access token (ChatGPT): "Authorization: Bearer <jwt>". The token
#      is verified, and each tool call is allowed only if the token carries
#      the scope listed for that tool in TOOL_SCOPES.
#   3. Shared API key (legacy, only while ALLOW_SHARED_KEY=true).
# ---------------------------------------------------------------------------
class AuthMiddleware:
    """Checks who is calling, enforces Auth0 scopes, and logs every tool call."""

    def __init__(self, app, api_key: str):
        self.app = app
        self.api_key = api_key.encode()

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        path = scope["path"]

        # Public liveness check (no data, no auth)
        if path == "/health":
            await self.app(scope, receive, send)
            return

        # Public OAuth discovery document (must NOT require auth)
        if path.startswith("/.well-known/oauth-protected-resource"):
            response = JSONResponse(
                {
                    "resource": f"{PUBLIC_URL}/mcp",
                    "authorization_servers": [f"https://{AUTH0_DOMAIN}/"],
                    "scopes_supported": SCOPES_SUPPORTED,
                    "bearer_methods_supported": ["header"],
                }
            )
            await response(scope, receive, send)
            return

        # Public key-activation page (the key itself is the credential)
        if path == "/activate":
            await handle_activate(scope, receive, send)
            return

        headers = {k.lower(): v for k, v in scope["headers"]}

        # Client address: Railway's edge sets X-Real-IP. For Claude/ChatGPT
        # connectors this is the vendor's server, not the person.
        ip = headers.get(b"x-real-ip", b"").decode(errors="ignore") or (
            (scope.get("client") or ("",))[0]
        )

        supplied = headers.get(b"x-api-key", b"")
        auth = headers.get(b"authorization", b"")
        if auth[:7].lower() == b"bearer ":
            supplied = auth[7:].strip()

        identity = None  # who is calling
        needs_activation = False  # valid key, but not (or no longer) activated
        claims = None    # set only for Auth0 callers
        if supplied:
            if supplied.startswith(b"emk_"):  # personal API key (Claude)
                found = await asyncio.to_thread(
                    check_personal_key, supplied.decode(errors="ignore")
                )
                if found and not activation_ok(found):
                    needs_activation = True
                    log_call(
                        tool=None,
                        auth_type="api_key",
                        owner=found["owner"],
                        customer=found["customer"],
                        ip=ip,
                        status="not_activated",
                    )
                elif found:
                    identity = {
                        "auth": "api_key",
                        "owner": found["owner"],
                        "customer": found["customer"],
                        "login_ip": found.get("login_ip"),
                    }
            elif (
                ALLOW_SHARED_KEY
                and self.api_key
                and secrets.compare_digest(supplied, self.api_key)
            ):
                identity = {"auth": "shared_key", "owner": "shared-key", "customer": None}
            elif supplied.count(b".") == 2:  # looks like a JWT (ChatGPT)
                claims = await asyncio.to_thread(
                    verify_auth0_jwt, supplied.decode(errors="ignore")
                )
                if claims is not None:
                    login_ip = claims.get(LOGIN_IP_CLAIM)
                    identity = {
                        "auth": "auth0",
                        "owner": claims.get("sub", "unknown"),
                        "customer": None,
                        "login_ip": str(login_ip)[:64] if login_ip else None,
                    }

        if identity is None and needs_activation:
            response = JSONResponse(
                {
                    "error": "key_not_activated",
                    "message": f"Open {PUBLIC_URL}/activate in a browser and activate this key.",
                },
                status_code=403,
            )
            await response(scope, receive, send)
            return

        if identity is None:
            log_call(tool=None, auth_type=None, owner=None, ip=ip, status="unauthorized")
            response = JSONResponse(
                {"error": "unauthorized"},
                status_code=401,
                headers={
                    "WWW-Authenticate": (
                        f'Bearer resource_metadata="{PUBLIC_URL}'
                        '/.well-known/oauth-protected-resource", '
                        f'scope="{" ".join(SCOPES_SUPPORTED)}"'
                    )
                },
            )
            await response(scope, receive, send)
            return

        if scope["method"] == "POST":
            body = await read_body(receive)

            # Per-tool scope enforcement for Auth0 callers (API-key callers skip it)
            if claims is not None and ENFORCE_SCOPES:
                blocked = denied_tool(claims, body)
                if blocked is not None:
                    log_call(
                        tool=blocked,
                        auth_type=identity["auth"],
                        owner=identity["owner"],
                        customer=identity["customer"],
                        ip=ip,
                        login_ip=identity.get("login_ip"),
                        status="forbidden",
                    )
                    response = JSONResponse(
                        {
                            "error": "insufficient_scope",
                            "message": f"Your sign-in is not allowed to use '{blocked}'.",
                        },
                        status_code=403,
                        headers={"WWW-Authenticate": 'Bearer error="insufficient_scope"'},
                    )
                    await response(scope, receive, send)
                    return

            # One log line per tool call ("allowed" = authenticated and
            # forwarded to the tool, not that the tool itself succeeded)
            for tool in tool_names(body):
                log_call(
                    tool=tool,
                    auth_type=identity["auth"],
                    owner=identity["owner"],
                    customer=identity["customer"],
                    ip=ip,
                    login_ip=identity.get("login_ip"),
                    status="allowed",
                )

            # Hand the body we consumed back to the MCP app
            replayed = False

            async def replay():
                nonlocal replayed
                if not replayed:
                    replayed = True
                    return {"type": "http.request", "body": body, "more_body": False}
                return await receive()

            await self.app(scope, replay, send)
            return

        await self.app(scope, receive, send)


# The MCP endpoint is served at /mcp. Lifespan events pass straight through
# the middleware to FastMCP's own app, which needs them to start.
mcp_app = mcp.http_app(path="/mcp")
app = AuthMiddleware(mcp_app, MCP_API_KEY)


if __name__ == "__main__":
    # Behind nginx the bridge listens only on 127.0.0.1:BRIDGE_PORT, so nothing
    # can reach it without going through nginx. Without those variables it
    # falls back to the old behaviour (0.0.0.0 and PORT).
    uvicorn.run(
        app,
        host=os.getenv("BRIDGE_HOST", "0.0.0.0"),
        port=int(os.getenv("BRIDGE_PORT", os.getenv("PORT", "8000"))),
    )