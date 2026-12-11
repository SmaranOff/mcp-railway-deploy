"""Employee Leave REST API (FastAPI).

This is the ONLY place the business logic and SQL live. The MCP server
(server.py) reads this API's OpenAPI spec at startup and turns every endpoint
into an MCP tool automatically (FastMCP.from_openapi), so there is no
hand-written tool code to keep in sync.

How the tools are described to the AI:
  * tool name        = the endpoint's operation_id
  * tool description = the endpoint's docstring
  * tool inputs      = path/query parameters, with their descriptions
Write them for the AI, not just for developers.

Who may call what:
  * Business endpoints need the CALLER'S OWN credential, forwarded by the MCP
    server:  Authorization: Bearer <personal key "emk_..." | Auth0 token>
    The backend checks it itself, so the MCP server holds no master key.
  * /openapi.json needs the spec-only key:  X-Spec-Key: <SPEC_API_KEY>
    (it can read the API description and nothing else)
  * An API key is only accepted when BOTH checks pass: the key is valid (active,
    unexpired) AND an IP address in that key's own allowed list (table api_allowed_ips)
    is behind the request. A bad key gets 401, a good key without an approved IP gets 403.
      - ip_mode CALL:       the IP of this very call (the MCP server passes it on in a
                            signed header, X-Client-IP-Assertion, never from the body).
      - ip_mode ACTIVATION: the IP the person activated the key from in a browser. The
                            activation must still be valid and that IP must still be in
                            the list, so removing an IP takes effect immediately.
    This API has read-only endpoints.
  * Every access decision (allowed or denied) writes one JSON audit line from
    this service: to stdout, and also to LOG_DIR/audit.log when LOG_DIR is set.
  * Legacy: while ALLOW_INTERNAL_KEY=true the old shared X-Internal-Key is
    still accepted, so the rollout can be done without downtime. Set it to
    "false" (and delete INTERNAL_API_KEY) when the switch-over is finished.
"""

import hashlib
import hmac
import ipaddress
import json
import logging
import os
import secrets
import sys
import time
from datetime import datetime, timezone
from logging.handlers import TimedRotatingFileHandler
from pathlib import Path
from typing import Literal

import jwt  # pip install "pyjwt[crypto]"
import pymysql
import uvicorn
from dotenv import load_dotenv  # pip install python-dotenv
from fastapi import (
    Depends,
    FastAPI,
    Header,
    HTTPException,
    Path as PathParam,
    Query,
    Request,
)
from jwt import PyJWKClient
from pydantic import BaseModel
from pymysql.cursors import DictCursor

# ---------------------------------------------------------------------------
# Configuration (set these as environment variables on the hosting platform)
# ---------------------------------------------------------------------------
HERE = Path(__file__).resolve().parent
for env_file in (HERE / ".env.docker", HERE.parent / ".env.docker", HERE / ".env"):
    if env_file.is_file():
        load_dotenv(env_file, override=False)
        print(f"Loaded env file: {env_file}", file=sys.stderr)
        break

# While true, the old shared X-Internal-Key is still accepted (rollout only).
ALLOW_INTERNAL_KEY = os.getenv("ALLOW_INTERNAL_KEY", "true").lower() == "true"

REQUIRED_ENV = [
    "SPEC_API_KEY",  # lets the MCP server read /openapi.json, nothing else
    "MYSQL_HOST",
    "MYSQL_USER",
    "MYSQL_PASSWORD",
    "MYSQL_DATABASE",
]
if ALLOW_INTERNAL_KEY:
    REQUIRED_ENV.append("INTERNAL_API_KEY")
missing = [name for name in REQUIRED_ENV if not os.getenv(name)]
if missing:
    sys.exit(f"Missing required environment variables: {', '.join(missing)}")

# Per-key IP whitelist. The MCP server signs the client IP it observed with this
# shared secret; the backend only trusts an IP that carries a valid signature.
# Set ENFORCE_IP_WHITELIST=false ONLY during the rollout (see the deploy notes).
ENFORCE_IP_WHITELIST = os.getenv("ENFORCE_IP_WHITELIST", "true").lower() == "true"
CLIENT_IP_SIGNING_SECRET = os.getenv("CLIENT_IP_SIGNING_SECRET", "")
CLIENT_IP_MAX_AGE_SECONDS = int(os.getenv("CLIENT_IP_MAX_AGE_SECONDS", "60"))
# ACTIVATION keys stop working this many hours after their last activation (0 = no limit).
ACTIVATION_MAX_AGE_HOURS = float(os.getenv("ACTIVATION_MAX_AGE_HOURS", "0"))
if ENFORCE_IP_WHITELIST and len(CLIENT_IP_SIGNING_SECRET) < 32:
    sys.exit("CLIENT_IP_SIGNING_SECRET (32+ characters) is required while ENFORCE_IP_WHITELIST=true.")
if not ENFORCE_IP_WHITELIST:
    print("WARNING: ENFORCE_IP_WHITELIST=false, per-key IP checks are OFF.", file=sys.stderr)

SPEC_API_KEY = os.environ["SPEC_API_KEY"]
if len(SPEC_API_KEY) < 32:
    sys.exit("SPEC_API_KEY must be at least 32 characters long.")

INTERNAL_API_KEY = os.getenv("INTERNAL_API_KEY", "")
if INTERNAL_API_KEY and len(INTERNAL_API_KEY) < 32:
    sys.exit("INTERNAL_API_KEY must be at least 32 characters long.")

# Auth0 settings, the same values the MCP server uses, so the backend can
# verify ChatGPT users' tokens itself.
AUTH0_DOMAIN = os.getenv("AUTH0_DOMAIN", "")
# Custom claim holding the IP the person signed in from (set by an Auth0 Action;
# must match the bridge's LOGIN_IP_CLAIM).
LOGIN_IP_CLAIM = os.getenv("LOGIN_IP_CLAIM", "https://mcp-gateway.example/login_ip")
AUDIENCES = [a.strip() for a in os.getenv("AUTH0_AUDIENCE", "").split(",") if a.strip()]
if not (AUTH0_DOMAIN and AUDIENCES):
    print(
        "WARNING: AUTH0_DOMAIN / AUTH0_AUDIENCE not set; Auth0 tokens will be refused.",
        file=sys.stderr,
    )

_jwks = (
    PyJWKClient(f"https://{AUTH0_DOMAIN}/.well-known/jwks.json")
    if AUTH0_DOMAIN
    else None
)

# The built-in /docs and /openapi.json routes are switched off. The spec is
# served from our own key-protected /openapi.json route further down.
app = FastAPI(
    title="Employee Leave API",
    version="1.0.0",
    description="Employee records and leave balances.",
    docs_url=None,
    redoc_url=None,
    openapi_url=None,
)


# ---------------------------------------------------------------------------
# Audit log: one JSON line per access decision, written by THIS service.
# Goes to stdout (Railway's log view) and, when LOG_DIR is set, also to
#   <LOG_DIR>/audit.log              today
#   <LOG_DIR>/audit.log.YYYY-MM-DD   one file per past day (UTC)
# Old daily files are deleted after LOG_RETENTION_DAYS (default 90).
# Secrets are never logged: not keys, not tokens, not the query string.
# A problem with the log folder never breaks a request.
# ---------------------------------------------------------------------------
LOG_DIR = os.getenv("LOG_DIR", "").strip()
LOG_RETENTION_DAYS = int(os.getenv("LOG_RETENTION_DAYS", "90"))

_audit_file = None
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
        _audit_file = logging.getLogger("backend_audit_file")
        _audit_file.setLevel(logging.INFO)
        _audit_file.propagate = False
        _audit_file.addHandler(_handler)
        print(f"Audit log folder: {LOG_DIR}", file=sys.stderr)
    except OSError as error:
        print(f"WARNING: cannot write audit logs to {LOG_DIR}: {error}", file=sys.stderr)
        _audit_file = None


def audit_log(**fields) -> None:
    line = json.dumps({"ts": datetime.now(timezone.utc).isoformat(), "layer": "backend", **fields})
    print(line, flush=True)
    if _audit_file is not None:
        try:
            _audit_file.info(line)
        except Exception as error:  # noqa: BLE001 - logging must never break a request
            print(f"WARNING: audit file write failed: {error!r}", file=sys.stderr)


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
# Authentication
# ---------------------------------------------------------------------------
def _same(a: str, b: str) -> bool:
    return secrets.compare_digest(a.encode(), b.encode())


def verify_personal_key(presented: str) -> dict | None:
    """Check a personal API key ("emk_<id>_<secret>") against the api_keys
    table. Only a hash is stored. Returns the caller's identity, or None."""
    parts = presented.split("_", 2)
    if len(parts) != 3 or parts[0] != "emk":
        return None
    key_id = parts[1]

    connection = None
    try:
        connection = get_db_connection()
        with connection.cursor() as cursor:
            cursor.execute(
                "SELECT key_id, owner, customer, key_hash, activated_ip, ip_mode, "
                "TIMESTAMPDIFF(SECOND, activated_at, UTC_TIMESTAMP()) AS activation_age "
                "FROM api_keys "
                "WHERE key_id = %s AND revoked_at IS NULL "
                "AND (expires_at IS NULL OR expires_at > UTC_TIMESTAMP())",
                (key_id,),
            )
            row = cursor.fetchone()
        if not row:
            return None
        given = hashlib.sha256(presented.encode()).hexdigest()
        if not hmac.compare_digest(given, row["key_hash"]):
            return None
        return {
            "auth": "api_key",
            "key_id": row["key_id"],
            "owner": row["owner"],
            "customer": row["customer"],
            "login_ip": row["activated_ip"],  # browser IP recorded at activation
            "ip_mode": row["ip_mode"],
            "activation_age_seconds": row["activation_age"],
        }
    except pymysql.MySQLError as error:
        # Fail closed: if the key table cannot be read, nobody gets in
        print(f"MySQL error while checking a key: {error}", file=sys.stderr)
        return None
    finally:
        if connection:
            connection.close()


def verify_auth0_jwt(token: str) -> dict | None:
    """Verify an Auth0 access token (signature, audience, issuer, expiry)."""
    if not _jwks or not AUDIENCES:
        return None
    try:
        signing_key = _jwks.get_signing_key_from_jwt(token).key
        claims = jwt.decode(
            token,
            signing_key,
            algorithms=["RS256"],
            audience=AUDIENCES,
            issuer=f"https://{AUTH0_DOMAIN}/",
            options={"require": ["exp", "iss", "aud"]},
        )
    except jwt.PyJWTError as error:
        print(f"Backend rejected a token: {error}", file=sys.stderr)
        return None
    login_ip = claims.get(LOGIN_IP_CLAIM)
    return {
        "auth": "auth0",
        "owner": claims.get("sub", "unknown"),
        "customer": None,
        "login_ip": str(login_ip)[:64] if login_ip else None,
    }


def _route_info(request: Request) -> dict:
    """Which endpoint is being called. Uses the route template (for example
    /employees/{employee_id}/leave-balance) so employee IDs never enter the log."""
    route = request.scope.get("route")
    return {
        "method": request.method,
        "endpoint": getattr(route, "path", "unknown"),
        "tool": getattr(route, "operation_id", None),
    }


def verify_client_ip(request: Request, credential: str) -> str | None:
    """The client IP the MCP server observed, if its signed assertion is genuine,
    fresh and bound to THIS credential. Anything else returns None.
    Header format:  <ip>|<unix time>|<hmac>   (HMAC-SHA256 over ip|time|credential-fingerprint)"""
    raw = request.headers.get("x-client-ip-assertion", "")
    if not raw or not CLIENT_IP_SIGNING_SECRET:
        return None
    parts = raw.split("|")
    if len(parts) != 3:
        return None
    ip_text, ts_text, mac = parts
    try:
        timestamp = int(ts_text)
        ip = ipaddress.ip_address(ip_text)
    except ValueError:
        return None
    if abs(time.time() - timestamp) > CLIENT_IP_MAX_AGE_SECONDS:
        return None
    fingerprint = hashlib.sha256(credential.encode()).hexdigest()
    expected = hmac.new(
        CLIENT_IP_SIGNING_SECRET.encode(),
        f"{ip_text}|{ts_text}|{fingerprint}".encode(),
        hashlib.sha256,
    ).hexdigest()
    if not hmac.compare_digest(expected, mac):
        return None
    ip = getattr(ip, "ipv4_mapped", None) or ip  # ::ffff:1.2.3.4 -> 1.2.3.4
    return str(ip)


def load_allowed_ips(key_id: str) -> list[str] | None:
    """The ACTIVE allowed addresses/ranges of ONE key. None if the table cannot
    be read (the caller then denies the request)."""
    connection = None
    try:
        connection = get_db_connection()
        with connection.cursor() as cursor:
            cursor.execute(
                "SELECT allowed_ip FROM api_allowed_ips "
                "WHERE key_id = %s AND status = 'ACTIVE'",
                (key_id,),
            )
            return [row["allowed_ip"] for row in cursor.fetchall()]
    except pymysql.MySQLError as error:
        print(f"MySQL error while loading allowed IPs: {error}", file=sys.stderr)
        return None
    finally:
        if connection:
            connection.close()


def check_key_ip(key_id: str, observed_ip: str | None) -> str | None:
    """Is this IP allowed for THIS key (and only this key)?
    Returns None when allowed, otherwise the reason it is refused."""
    if observed_ip is None:
        return "client_ip_unverified"
    entries = load_allowed_ips(key_id)
    if entries is None:
        return "ip_check_unavailable"
    if not entries:
        return "no_allowed_ips"  # default deny
    try:
        ip = ipaddress.ip_address(observed_ip)
    except ValueError:
        return "client_ip_unverified"
    ip = getattr(ip, "ipv4_mapped", None) or ip
    for entry in entries:
        try:
            network = ipaddress.ip_network(entry.strip(), strict=False)
        except ValueError:
            print(f"Ignoring invalid allowed_ip {entry!r} on key {key_id}", file=sys.stderr)
            continue
        if ip.version == network.version and ip in network:
            return None
    return "ip_not_allowed"


def authorize_key(caller: dict, observed_ip: str | None) -> str | None:
    """The IP rule for a key that already passed the key check.
    Returns None when allowed, otherwise the reason it is refused."""
    if caller.get("ip_mode") == "CALL":
        # direct connections: the IP of this very call must be approved
        return check_key_ip(caller["key_id"], observed_ip)

    # ACTIVATION keys: the IP was checked when the person activated the key in a
    # browser. Calls come from the vendor's servers, so their IP proves nothing.
    # Here we confirm the activation is still valid and its IP is still approved.
    activated_ip = caller.get("login_ip")
    if not activated_ip:
        return "not_activated"
    if ACTIVATION_MAX_AGE_HOURS > 0:
        age = caller.get("activation_age_seconds")
        if age is None or age > ACTIVATION_MAX_AGE_HOURS * 3600:
            return "activation_expired"
    return check_key_ip(caller["key_id"], activated_ip)


def require_caller(
    request: Request,
    authorization: str | None = Header(default=None),
    x_internal_key: str | None = Header(default=None),
) -> dict:
    """Every business endpoint depends on this. Returns who is calling, and
    writes one audit line for the decision.
    API keys need a valid key AND an allowed client IP; neither alone is enough."""
    info = _route_info(request)

    # Legacy shared key (rollout only)
    if (
        ALLOW_INTERNAL_KEY
        and INTERNAL_API_KEY
        and x_internal_key
        and _same(x_internal_key, INTERNAL_API_KEY)
    ):
        caller = {
            "auth": "internal_key",
            "owner": "mcp-server",
            "customer": None,
            "login_ip": None,
        }
        audit_log(status="allowed", **caller, **info)
        return caller

    reason = "no_credential"
    if authorization and authorization[:7].lower() == "bearer ":
        token = authorization[7:].strip()
        caller = None
        if token.startswith("emk_"):
            reason = "invalid_or_revoked_key"
            caller = verify_personal_key(token)  # check 1: key valid, active, unexpired
            if caller:
                observed_ip = verify_client_ip(request, token)
                if ENFORCE_IP_WHITELIST:
                    denial = authorize_key(caller, observed_ip)  # check 2: approved IP
                    if denial:
                        audit_log(
                            status="denied",
                            reason=denial,
                            auth="api_key",
                            owner=caller["owner"],
                            customer=caller["customer"],
                            key_id=caller["key_id"],
                            observed_ip=observed_ip,
                            login_ip=caller.get("login_ip"),
                            **info,
                        )
                        raise HTTPException(status_code=403, detail="Forbidden")
                audit_log(status="allowed", **caller, observed_ip=observed_ip, **info)
                return caller
        elif token.count(".") == 2:
            reason = "invalid_token"
            caller = verify_auth0_jwt(token)
            if caller:
                audit_log(status="allowed", **caller, **info)
                return caller
        else:
            reason = "unrecognized_credential"

    audit_log(
        status="denied",
        reason=reason,
        auth=None,
        owner=None,
        customer=None,
        login_ip=None,
        **info,
    )
    raise HTTPException(status_code=401, detail="Unauthorized")


def require_spec_access(
    request: Request,
    x_spec_key: str | None = Header(default=None),
    x_internal_key: str | None = Header(default=None),
) -> None:
    """Guards /openapi.json only: the spec-only key (or, during the rollout,
    the old shared key)."""
    info = _route_info(request)
    if x_spec_key and _same(x_spec_key, SPEC_API_KEY):
        audit_log(status="allowed", auth="spec_key", owner="mcp-server", customer=None, **info)
        return
    if (
        ALLOW_INTERNAL_KEY
        and INTERNAL_API_KEY
        and x_internal_key
        and _same(x_internal_key, INTERNAL_API_KEY)
    ):
        audit_log(status="allowed", auth="internal_key", owner="mcp-server", customer=None, **info)
        return
    audit_log(
        status="denied",
        reason="no_or_wrong_spec_key",
        auth=None,
        owner=None,
        customer=None,
        **info,
    )
    raise HTTPException(status_code=401, detail="Unauthorized")


# ---------------------------------------------------------------------------
# Response models (these become the tools' output schemas)
# ---------------------------------------------------------------------------
Number = int | float


class EmployeeLeave(BaseModel):
    employee_id: str
    employee_name: str
    casual_leave: Number | None = None
    sick_leave: Number | None = None
    earned_leave: Number | None = None


class EmployeeLeaveDetail(EmployeeLeave):
    total_leaves: Number


class LeaveTypeSummary(BaseModel):
    total_days: Number
    average_days: Number


class LeaveSummary(BaseModel):
    employee_count: int
    casual: LeaveTypeSummary
    sick: LeaveTypeSummary
    earned: LeaveTypeSummary


# ---------------------------------------------------------------------------
# Utility routes (hidden from the spec, so they never become tools)
# ---------------------------------------------------------------------------
@app.get("/health", include_in_schema=False)
def health() -> dict:
    """Liveness check. No authentication, no database access."""
    return {"status": "ok"}


@app.get(
    "/openapi.json",
    include_in_schema=False,
    dependencies=[Depends(require_spec_access)],
)
def openapi_spec() -> dict:
    """The OpenAPI spec the MCP server reads to build its tools."""
    return app.openapi()


# ---------------------------------------------------------------------------
# Business endpoints. Each one becomes one MCP tool, named by operation_id.
# ---------------------------------------------------------------------------
@app.get(
    "/employees",
    operation_id="list_employees",
    summary="List all employees with their leave balances",
    response_model=list[EmployeeLeave],
    dependencies=[Depends(require_caller)],
)
def list_employees():
    """List every employee with their employee ID, name and current casual,
    sick and earned leave balances. Use this to look up an employee's ID from
    their name, or to compare leave balances across employees."""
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

        return [
            EmployeeLeave(
                employee_id=str(r["employee_id"]),
                employee_name=r["employee_name"],
                casual_leave=r["casual_leave"],
                sick_leave=r["sick_leave"],
                earned_leave=r["earned_leave"],
            )
            for r in rows
        ]

    except pymysql.MySQLError as error:
        # Log details server-side; do not leak them to callers
        print(f"MySQL error: {error}", file=sys.stderr)
        raise HTTPException(status_code=503, detail="Database error") from error

    finally:
        if connection:
            connection.close()


@app.get(
    "/employees/{employee_id}/leave-balance",
    operation_id="get_employee_leave_balance",
    summary="Get one employee's leave balances",
    response_model=EmployeeLeaveDetail,
    dependencies=[Depends(require_caller)],
)
def get_employee_leave_balance(
    employee_id: str = PathParam(
        description="The employee's ID, exactly as returned by list_employees."
    ),
):
    """Get one employee's casual, sick and earned leave balances, plus the
    total, by employee ID. If you only have the employee's name, call
    list_employees first to find the ID."""
    employee_id = employee_id.strip()
    if not employee_id:
        raise HTTPException(status_code=400, detail="Employee ID cannot be empty")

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
            row = cursor.fetchone()

        if row is None:
            raise HTTPException(status_code=404, detail="Employee not found")

        casual = row["casual_leave"] or 0
        sick = row["sick_leave"] or 0
        earned = row["earned_leave"] or 0

        return EmployeeLeaveDetail(
            employee_id=str(row["employee_id"]),
            employee_name=row["employee_name"],
            casual_leave=casual,
            sick_leave=sick,
            earned_leave=earned,
            total_leaves=casual + sick + earned,
        )

    except pymysql.MySQLError as error:
        print(f"MySQL error: {error}", file=sys.stderr)
        raise HTTPException(status_code=503, detail="Database error") from error

    finally:
        if connection:
            connection.close()


# ---------------------------------------------------------------------------
# Small helpers used by the endpoints below
# ---------------------------------------------------------------------------
# Leave type (as the AI sends it) -> database column. The column name that goes
# into SQL always comes from this dictionary, never from user input.
LEAVE_COLUMNS = {
    "casual": "casual_leave",
    "sick": "sick_leave",
    "earned": "earned_leave",
}
LeaveType = Literal["casual", "sick", "earned"]


def run_query(sql: str, params: tuple = ()) -> list[dict]:
    """Run one SELECT and return all rows. Database errors become a generic 503."""
    connection = None
    try:
        connection = get_db_connection()
        with connection.cursor() as cursor:
            cursor.execute(sql, params)
            return cursor.fetchall()
    except pymysql.MySQLError as error:
        # Log details server-side; do not leak them to callers
        print(f"MySQL error: {error}", file=sys.stderr)
        raise HTTPException(status_code=503, detail="Database error") from error
    finally:
        if connection:
            connection.close()


def to_employee_leave(row: dict) -> EmployeeLeave:
    return EmployeeLeave(
        employee_id=str(row["employee_id"]),
        employee_name=row["employee_name"],
        casual_leave=row["casual_leave"],
        sick_leave=row["sick_leave"],
        earned_leave=row["earned_leave"],
    )


# ---------------------------------------------------------------------------
# More endpoints (each one also becomes an MCP tool)
# ---------------------------------------------------------------------------
@app.get(
    "/employees/search",
    operation_id="search_employees",
    summary="Find employees by name",
    response_model=list[EmployeeLeave],
    dependencies=[Depends(require_caller)],
)
def search_employees(
    name: str = Query(
        description="Full or partial employee name. Not case-sensitive. At least 2 characters."
    ),
):
    """Find employees whose name contains the given text, and return their
    employee IDs and leave balances (at most 25 matches). Use this whenever you
    only have an employee's name and need their ID."""
    text = name.strip()
    if len(text) < 2:
        raise HTTPException(status_code=400, detail="Name must be at least 2 characters")

    # Escape LIKE wildcards so the text is matched literally
    escaped = text.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")

    rows = run_query(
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
        WHERE e.employee_name LIKE %s
        ORDER BY e.employee_name
        LIMIT 25
        """,
        (f"%{escaped}%",),
    )
    return [to_employee_leave(r) for r in rows]


@app.get(
    "/leave/low-balance",
    operation_id="find_employees_low_on_leave",
    summary="Find employees running low on one type of leave",
    response_model=list[EmployeeLeave],
    dependencies=[Depends(require_caller)],
)
def find_employees_low_on_leave(
    leave_type: LeaveType = Query(
        description="Which leave to check: casual, sick or earned."
    ),
    max_days: float = Query(
        ge=0,
        le=365,
        description="Return employees who have this many days or fewer left of that leave type.",
    ),
):
    """List employees whose balance of one leave type (casual, sick or earned)
    is at or below a number of days, lowest balance first (at most 100 rows).
    Use this to answer questions like "who is almost out of casual leave?"."""
    column = LEAVE_COLUMNS[leave_type]  # safe: chosen from our own dictionary

    rows = run_query(
        f"""
        SELECT
            e.employee_id,
            e.employee_name,
            l.casual_leave,
            l.sick_leave,
            l.earned_leave
        FROM employees e
        JOIN leave_balances l
            ON e.employee_id = l.employee_id
        WHERE l.{column} <= %s
        ORDER BY l.{column}, e.employee_id
        LIMIT 100
        """,
        (max_days,),
    )
    return [to_employee_leave(r) for r in rows]


@app.get(
    "/leave/summary",
    operation_id="get_leave_summary",
    summary="Company-wide leave totals and averages",
    response_model=LeaveSummary,
    dependencies=[Depends(require_caller)],
)
def get_leave_summary():
    """Get company-wide leave statistics: how many employees have a leave
    balance on record, and the total and average days remaining for casual,
    sick and earned leave. Use this for overview questions rather than
    listing every employee."""
    rows = run_query(
        """
        SELECT
            COUNT(*)                                   AS employee_count,
            COALESCE(SUM(casual_leave), 0)             AS casual_total,
            ROUND(COALESCE(AVG(casual_leave), 0), 2)   AS casual_avg,
            COALESCE(SUM(sick_leave), 0)               AS sick_total,
            ROUND(COALESCE(AVG(sick_leave), 0), 2)     AS sick_avg,
            COALESCE(SUM(earned_leave), 0)             AS earned_total,
            ROUND(COALESCE(AVG(earned_leave), 0), 2)   AS earned_avg
        FROM leave_balances
        """
    )
    r = rows[0]
    return LeaveSummary(
        employee_count=r["employee_count"],
        casual=LeaveTypeSummary(total_days=r["casual_total"], average_days=r["casual_avg"]),
        sick=LeaveTypeSummary(total_days=r["sick_total"], average_days=r["sick_avg"]),
        earned=LeaveTypeSummary(total_days=r["earned_total"], average_days=r["earned_avg"]),
    )


if __name__ == "__main__":
    # Hosting platforms usually provide the port in the PORT variable.
    # On Railway's private network you may need HOST=:: (see the deploy notes).
    uvicorn.run(
        app,
        host=os.getenv("HOST", "0.0.0.0"),
        port=int(os.getenv("PORT", "8001")),
    )