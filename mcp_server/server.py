"""Employee MCP server.

Claude and ChatGPT connect here (MCP over HTTPS at /mcp).

There is NO hand-written tool code in this file. At startup it downloads the
OpenAPI spec of the Employee Leave REST API (api.py) and FastMCP turns every
endpoint into an MCP tool automatically (FastMCP.from_openapi). A tool call is
forwarded to the REST API, which runs the real business logic.

To add or change a tool: change the REST API (api.py) and redeploy both
services. Nothing here needs to change, except TOOL_SCOPES if the new
endpoint should be usable by ChatGPT sign-ins.
"""

import asyncio
import json
import os
import secrets
import sys
import time
from pathlib import Path

import jwt
import uvicorn
from dotenv import load_dotenv  # pip install python-dotenv
from fastmcp import FastMCP
from jwt import PyJWKClient
from starlette.responses import JSONResponse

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

REQUIRED_ENV = [
    "MCP_API_KEY",       # key Claude uses to call this server
    "BACKEND_URL",       # base URL of the REST API, e.g. http://127.0.0.1:8001
    "INTERNAL_API_KEY",  # key this server uses to call the REST API
]
missing = [name for name in REQUIRED_ENV if not os.getenv(name)]
if missing:
    sys.exit(f"Missing required environment variables: {', '.join(missing)}")

if len(os.environ["MCP_API_KEY"]) < 32:
    sys.exit("MCP_API_KEY must be at least 32 characters long.")

BACKEND_URL = os.environ["BACKEND_URL"].rstrip("/")
INTERNAL_API_KEY = os.environ["INTERNAL_API_KEY"]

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
ENFORCE_SCOPES = os.getenv("ENFORCE_SCOPES", "true").lower() != "false"

if not (AUTH0_DOMAIN and AUDIENCES and PUBLIC_URL):
    print(
        "WARNING: Auth0 not fully configured; only the API key will work.",
        file=sys.stderr,
    )

# Scopes that Auth0 users (ChatGPT) can be granted.
# Which of these a given person actually receives is decided in Auth0 by the
# roles assigned to that user (RBAC), not by this list.
SCOPES_SUPPORTED = ["read:employees", "read:leave_balances"]

# Which scope each tool needs when the caller signed in through Auth0.
# Keys are the REST API's operation_ids (= the generated tool names).
# Callers using the static API key (Claude) are not subject to this map.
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
                url, headers={"X-Internal-Key": INTERNAL_API_KEY}, timeout=10.0
            )
            response.raise_for_status()
            return response.json()
        except Exception as error:  # noqa: BLE001 - any failure means "retry"
            last_error = error
            print(
                f"Waiting for the REST API ({attempt}/{attempts}): {error!r}",
                file=sys.stderr,
            )
            time.sleep(delay)
    sys.exit(f"Could not load the OpenAPI spec from {url}: {last_error!r}")


openapi_spec = load_openapi_spec()

# Every call a generated tool makes goes through this client, which adds the
# internal key. The timeout also applies to tool calls.
backend_client = http_lib.AsyncClient(
    base_url=BACKEND_URL,
    headers={"X-Internal-Key": INTERNAL_API_KEY},
    timeout=10.0,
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
            "sign-ins cannot use it (the API key still can).",
            file=sys.stderr,
        )


@mcp.custom_route("/health", methods=["GET"])
async def health(request):
    """Liveness check used by the hosting platform."""
    return JSONResponse({"status": "ok"})


# ---------------------------------------------------------------------------
# Authentication and authorization
# Pure ASGI middleware (not BaseHTTPMiddleware) so streaming responses work.
#
# Two ways in:
#   1. Static API key (Claude): "Authorization: Bearer <key>" or
#      "x-api-key: <key>". Full access to every tool.
#   2. Auth0 access token (ChatGPT): "Authorization: Bearer <jwt>". The token
#      is verified, and each tool call is allowed only if the token carries
#      the scope listed for that tool in TOOL_SCOPES.
# ---------------------------------------------------------------------------
class AuthMiddleware:
    """Accepts either the static API key (Claude) or an Auth0 JWT (ChatGPT)."""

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

        headers = {k.lower(): v for k, v in scope["headers"]}
        supplied = headers.get(b"x-api-key", b"")
        auth = headers.get(b"authorization", b"")
        if auth[:7].lower() == b"bearer ":
            supplied = auth[7:].strip()

        authorized = False
        claims = None  # set only for Auth0 callers
        if supplied:
            if secrets.compare_digest(supplied, self.api_key):
                authorized = True  # Claude: full access
            elif supplied.count(b".") == 2:  # looks like a JWT
                claims = await asyncio.to_thread(
                    verify_auth0_jwt, supplied.decode(errors="ignore")
                )
                authorized = claims is not None  # ChatGPT

        if not authorized:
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

        # Per-tool scope enforcement for Auth0 callers (API-key callers skip it)
        if claims is not None and ENFORCE_SCOPES and scope["method"] == "POST":
            body = await read_body(receive)
            blocked = denied_tool(claims, body)

            if blocked is not None:
                response = JSONResponse(
                    {
                        "error": "insufficient_scope",
                        "message": f"Your sign-in is not allowed to use '{blocked}'.",
                    },
                    status_code=403,
                    headers={
                        "WWW-Authenticate": 'Bearer error="insufficient_scope"'
                    },
                )
                await response(scope, receive, send)
                return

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
app = AuthMiddleware(mcp_app, os.environ["MCP_API_KEY"])


if __name__ == "__main__":
    # Hosting platforms usually provide the port in the PORT variable
    uvicorn.run(app, host="0.0.0.0", port=int(os.getenv("PORT", "8000")))
