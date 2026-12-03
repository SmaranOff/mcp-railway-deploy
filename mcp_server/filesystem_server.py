import asyncio
import json
import os
import secrets
import sys
from pathlib import Path

import jwt
import pymysql
import uvicorn
from dotenv import load_dotenv  # pip install python-dotenv
from jwt import PyJWKClient
from mcp.server.mcpserver import MCPServer
from mcp.server.transport_security import TransportSecuritySettings
from mcp.types import ToolAnnotations
from pymysql.cursors import DictCursor
from starlette.responses import JSONResponse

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
    "MCP_API_KEY",
    "MYSQL_HOST",
    "MYSQL_USER",
    "MYSQL_PASSWORD",
    "MYSQL_DATABASE",
]
missing = [name for name in REQUIRED_ENV if not os.getenv(name)]
if missing:
    sys.exit(f"Missing required environment variables: {', '.join(missing)}")

if len(os.environ["MCP_API_KEY"]) < 32:
    sys.exit("MCP_API_KEY must be at least 32 characters long.")

mcp = MCPServer("Employee Server")

READ_ONLY = ToolAnnotations(readOnlyHint=True, openWorldHint=False)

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
SCOPES_SUPPORTED = ["read:employees", "read:leave_balances", "manage:files"]

# Which scope each tool needs when the caller signed in through Auth0.
# Callers using the static API key (Claude) are not subject to this map.
# Tools that are not listed here are denied for Auth0 users.
# Only users whose Auth0 role includes "manage:files" can use the file tools.
TOOL_SCOPES = {
    "list_employees": "read:employees",
    "get_employee_leave_balance": "read:leave_balances",
    "list_files": "manage:files",
    "read_file": "manage:files",
    "create_file": "manage:files",
    "update_file": "manage:files",
    "delete_file": "manage:files",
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
        return None  # not JSON: let the MCP SDK reject it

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
# Database
# ---------------------------------------------------------------------------
def get_db_connection():
    return pymysql.connect(
        host=os.environ["MYSQL_HOST"],
        port=int(os.getenv("MYSQL_PORT", "3306")),
        user=os.environ["MYSQL_USER"],
        password=os.environ["MYSQL_PASSWORD"],
        database=os.environ["MYSQL_DATABASE"],
        cursorclass=DictCursor,
        connect_timeout=5,
        # Many managed MySQL services require TLS. Set MYSQL_SSL_CA to the
        # path of the provider's CA certificate if yours does.
        ssl_ca=os.getenv("MYSQL_SSL_CA") or None,
    )


# ---------------------------------------------------------------------------
# Employee tools (read-only). The file tools further down are optional.
# ---------------------------------------------------------------------------
@mcp.tool(annotations=READ_ONLY)
def get_employee_leave_balance(employee_id: str) -> str:
    """Retrieve an employee's casual, sick and earned leave balances."""
    employee_id = employee_id.strip()

    if not employee_id:
        return "Employee ID cannot be empty."

    connection = None

    try:
        connection = get_db_connection()

        with connection.cursor() as cursor:
            cursor.execute(
                """
                SELECT
                    e.employee_id,
                    e.employee_name,
                    l.casual_leave,
                    l.sick_leave,
                    l.earned_leave
                FROM employees e
                JOIN leave_balances l
                    ON e.employee_id = l.employee_id
                WHERE e.employee_id = %s
                """,
                (employee_id,),
            )
            employee = cursor.fetchone()

        if employee is None:
            return f"No leave balance found for employee: {employee_id}"

        total_leaves = (
            employee["casual_leave"]
            + employee["sick_leave"]
            + employee["earned_leave"]
        )

        return (
            f"Employee ID: {employee['employee_id']}\n"
            f"Employee Name: {employee['employee_name']}\n\n"
            f"Casual Leave: {employee['casual_leave']}\n"
            f"Sick Leave: {employee['sick_leave']}\n"
            f"Earned Leave: {employee['earned_leave']}\n"
            f"Total Available Leaves: {total_leaves}"
        )

    except pymysql.MySQLError as error:
        print(f"MySQL error: {error}", file=sys.stderr)
        return "Unable to retrieve leave balance due to a database error."

    finally:
        if connection:
            connection.close()


@mcp.tool(annotations=READ_ONLY)
def list_employees() -> str:
    """List all employees with their IDs and leave balances."""
    connection = None

    try:
        connection = get_db_connection()

        with connection.cursor() as cursor:
            cursor.execute(
                """
                SELECT
                    e.employee_id,
                    e.employee_name,
                    l.casual_leave,
                    l.sick_leave,
                    l.earned_leave
                FROM employees e
                LEFT JOIN leave_balances l
                    ON e.employee_id = l.employee_id
                ORDER BY e.employee_id
                """
            )
            rows = cursor.fetchall()

        if not rows:
            return "No employees found."

        return "\n".join(
            f"{r['employee_id']} | {r['employee_name']} | "
            f"casual={r['casual_leave']}, sick={r['sick_leave']}, "
            f"earned={r['earned_leave']}"
            for r in rows
        )

    except pymysql.MySQLError as error:
        # Log details server-side; do not leak them to callers
        print(f"MySQL error: {error}", file=sys.stderr)
        return "Unable to list employees due to a database error."

    finally:
        if connection:
            connection.close()


# ---------------------------------------------------------------------------
# File tools (optional)
# Off by default because they let callers read, change and delete files on the
# server. Set ENABLE_FILE_TOOLS=true to turn them on. Callers who signed in
# through Auth0 (ChatGPT) cannot use them unless granted "manage:files";
# callers with the API key (Claude) can.
# Note: on most cloud hosts the disk is wiped on every redeploy unless you
# attach a persistent volume and point MCP_SHARED_DIR at it.
# ---------------------------------------------------------------------------
if os.getenv("ENABLE_FILE_TOOLS", "false").lower() == "true":
    BASE_DIR = Path(os.getenv("MCP_SHARED_DIR", HERE.parent / "mcp_shared")).resolve()
    BASE_DIR.mkdir(parents=True, exist_ok=True)

    def get_safe_path(filename: str) -> Path:
        """Resolve a filename and prevent access outside the shared directory."""
        file_path = (BASE_DIR / filename).resolve()

        if not file_path.is_relative_to(BASE_DIR):
            raise ValueError("Access outside the shared directory is not allowed.")

        return file_path

    @mcp.tool(annotations=READ_ONLY)
    def list_files() -> str:
        """List all files in the permitted shared directory."""
        files = [item.name for item in BASE_DIR.iterdir() if item.is_file()]

        if not files:
            return "No files found."

        return "\n".join(files)

    @mcp.tool(annotations=READ_ONLY)
    def read_file(filename: str) -> str:
        """Read the contents of an existing file."""
        file_path = get_safe_path(filename)

        if not file_path.is_file():
            return f"File not found: {filename}"

        return file_path.read_text(encoding="utf-8")

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=False))
    def create_file(filename: str, content: str) -> str:
        """Create a new file with the provided content."""
        file_path = get_safe_path(filename)

        if file_path.exists():
            return f"File already exists: {filename}"

        file_path.parent.mkdir(parents=True, exist_ok=True)
        file_path.write_text(content, encoding="utf-8")

        return f"File created successfully: {filename}"

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=True))
    def update_file(filename: str, content: str) -> str:
        """Replace the complete contents of an existing file."""
        file_path = get_safe_path(filename)

        if not file_path.is_file():
            return f"File not found: {filename}"

        file_path.write_text(content, encoding="utf-8")

        return f"File updated successfully: {filename}"

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=True))
    def delete_file(filename: str) -> str:
        """Delete an existing file."""
        file_path = get_safe_path(filename)

        if not file_path.is_file():
            return f"File not found: {filename}"

        file_path.unlink()

        return f"File deleted successfully: {filename}"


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


# The MCP endpoint is served at /mcp.
# SDK 2.x rejects any Host header other than localhost unless told otherwise
# (421 "Invalid Host header"). This server is public and every request must
# carry an API key or Auth0 token, so the Host check is switched off.
security = TransportSecuritySettings(enable_dns_rebinding_protection=False)
app = AuthMiddleware(
    mcp.streamable_http_app(transport_security=security),
    os.environ["MCP_API_KEY"],
)


if __name__ == "__main__":
    # Hosting platforms usually provide the port in the PORT variable
    uvicorn.run(app, host="0.0.0.0", port=int(os.getenv("PORT", "8000")))
# import os
# import sys
# from pathlib import Path

# import pymysql
# from dotenv import load_dotenv  # pip install python-dotenv
# from mcp.server.mcpserver import MCPServer
# from pymysql.cursors import DictCursor

# # ---------------------------------------------------------------------------
# # Load environment variables from .env.docker
# # Looks next to this file first, then one folder up.
# # override=True makes these values win over any placeholder already set
# # (for example "your_mysql_user" coming from an MCP client config).
# # ---------------------------------------------------------------------------
# HERE = Path(__file__).resolve().parent
# ENV_CANDIDATES = [HERE / ".env.docker", HERE.parent / ".env.docker"]

# for env_file in ENV_CANDIDATES:
#     if env_file.is_file():
#         load_dotenv(env_file, override=True)
#         print(f"Loaded env file: {env_file}", file=sys.stderr)
#         break
# else:
#     print(
#         f"WARNING: .env.docker not found in: {[str(p) for p in ENV_CANDIDATES]}",
#         file=sys.stderr,
#     )

# mcp = MCPServer("Filesystem Server")

# BASE_DIR = Path(__file__).resolve().parent.parent / "mcp_shared"
# BASE_DIR.mkdir(exist_ok=True)


# def get_safe_path(filename: str) -> Path:
#     """
#     Resolve a filename and prevent access outside mcp_shared.
#     """
#     file_path = (BASE_DIR / filename).resolve()

#     if not file_path.is_relative_to(BASE_DIR.resolve()):
#         raise ValueError("Access outside the shared directory is not allowed.")

#     return file_path


# @mcp.tool()
# def list_files() -> str:
#     """List all files in the permitted shared directory."""
#     files = [item.name for item in BASE_DIR.iterdir() if item.is_file()]

#     if not files:
#         return "No files found."

#     return "\n".join(files)


# @mcp.tool()
# def read_file(filename: str) -> str:
#     """Read the contents of an existing file."""
#     file_path = get_safe_path(filename)

#     if not file_path.is_file():
#         return f"File not found: {filename}"

#     return file_path.read_text(encoding="utf-8")


# @mcp.tool()
# def create_file(filename: str, content: str) -> str:
#     """Create a new file with the provided content."""
#     file_path = get_safe_path(filename)

#     if file_path.exists():
#         return f"File already exists: {filename}"

#     file_path.parent.mkdir(parents=True, exist_ok=True)
#     file_path.write_text(content, encoding="utf-8")

#     return f"File created successfully: {filename}"


# @mcp.tool()
# def update_file(filename: str, content: str) -> str:
#     """Replace the complete contents of an existing file."""
#     file_path = get_safe_path(filename)

#     if not file_path.is_file():
#         return f"File not found: {filename}"

#     file_path.write_text(content, encoding="utf-8")

#     return f"File updated successfully: {filename}"


# @mcp.tool()
# def delete_file(filename: str) -> str:
#     """Delete an existing file."""
#     file_path = get_safe_path(filename)

#     if not file_path.is_file():
#         return f"File not found: {filename}"

#     file_path.unlink()

#     return f"File deleted successfully: {filename}"


# def get_db_connection():
#     user = os.getenv("MYSQL_USER")
#     password = os.getenv("MYSQL_PASSWORD")

#     # Fail early with a clear message if credentials are missing or placeholders
#     if not user or not password or user == "your_mysql_user":
#         raise RuntimeError(
#             f"MySQL credentials not loaded correctly (user={user!r}). "
#             "Check that .env.docker exists and has MYSQL_USER / MYSQL_PASSWORD."
#         )

#     return pymysql.connect(
#         host=os.getenv("MYSQL_HOST", "127.0.0.1"),
#         port=int(os.getenv("MYSQL_PORT", "3306")),
#         user=user,
#         password=password,
#         database=os.getenv("MYSQL_DATABASE", "employee_db"),
#         cursorclass=DictCursor,
#         connect_timeout=5,
#     )


# @mcp.tool()
# def get_employee_leave_balance(employee_id: str) -> str:
#     """
#     Retrieve an employee's casual, sick and earned leave balances.
#     """
#     employee_id = employee_id.strip()

#     if not employee_id:
#         return "Employee ID cannot be empty."

#     connection = None

#     try:
#         connection = get_db_connection()

#         with connection.cursor() as cursor:
#             query = """
#                 SELECT
#                     e.employee_id,
#                     e.employee_name,
#                     l.casual_leave,
#                     l.sick_leave,
#                     l.earned_leave
#                 FROM employees e
#                 JOIN leave_balances l
#                     ON e.employee_id = l.employee_id
#                 WHERE e.employee_id = %s
#             """
#             cursor.execute(query, (employee_id,))
#             employee = cursor.fetchone()

#         if employee is None:
#             return f"No leave balance found for employee: {employee_id}"

#         total_leaves = (
#             employee["casual_leave"]
#             + employee["sick_leave"]
#             + employee["earned_leave"]
#         )

#         return (
#             f"Employee ID: {employee['employee_id']}\n"
#             f"Employee Name: {employee['employee_name']}\n\n"
#             f"Casual Leave: {employee['casual_leave']}\n"
#             f"Sick Leave: {employee['sick_leave']}\n"
#             f"Earned Leave: {employee['earned_leave']}\n"
#             f"Total Available Leaves: {total_leaves}"
#         )

#     except RuntimeError as error:
#         print(f"Config error: {error}", file=sys.stderr)
#         return f"Configuration error: {error}"

#     except pymysql.MySQLError as error:
#         # stdout is reserved for MCP messages in stdio mode
#         print(f"MySQL error: {error}", file=sys.stderr)
#         return "Unable to retrieve leave balance due to a database error."

#     finally:
#         if connection:
#             connection.close()


# @mcp.tool()
# def list_employees() -> str:
#     """List all employees with their IDs and leave balances."""

#     connection = None

#     try:
#         connection = get_db_connection()

#         with connection.cursor() as cursor:
#             cursor.execute(
#                 """
#                 SELECT
#                     e.employee_id,
#                     e.employee_name,
#                     l.casual_leave,
#                     l.sick_leave,
#                     l.earned_leave
#                 FROM employees e
#                 LEFT JOIN leave_balances l
#                     ON e.employee_id = l.employee_id
#                 ORDER BY e.employee_id
#                 """
#             )
#             rows = cursor.fetchall()

#         if not rows:
#             return "No employees found."

#         lines = []
#         for r in rows:
#             lines.append(
#                 f"{r['employee_id']} | {r['employee_name']} | "
#                 f"casual={r['casual_leave']}, sick={r['sick_leave']}, "
#                 f"earned={r['earned_leave']}"
#             )

#         return "\n".join(lines)

#     except RuntimeError as error:
#         print(f"Config error: {error}", file=sys.stderr)
#         return f"Configuration error: {error}"

#     except pymysql.MySQLError as error:
#         print(f"MySQL error: {error}", file=sys.stderr)
#         return f"Database error: {error}"

#     finally:
#         if connection:
#             connection.close()


# if __name__ == "__main__":
#     # Choose transport by environment variable
#     if os.getenv("MCP_TRANSPORT", "http") == "stdio":
#         mcp.run(transport="stdio")  # Claude Desktop
#     else:
#         mcp.run(transport="streamable-http", host="0.0.0.0", port=8000)  # Q&A app