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

Every endpoint except /health needs the header:  X-Internal-Key: <INTERNAL_API_KEY>
"""

import os
import secrets
import sys
from pathlib import Path

import pymysql
import uvicorn
from dotenv import load_dotenv  # pip install python-dotenv
from fastapi import Depends, FastAPI, Header, HTTPException, Path as PathParam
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

REQUIRED_ENV = [
    "INTERNAL_API_KEY",
    "MYSQL_HOST",
    "MYSQL_USER",
    "MYSQL_PASSWORD",
    "MYSQL_DATABASE",
]
missing = [name for name in REQUIRED_ENV if not os.getenv(name)]
if missing:
    sys.exit(f"Missing required environment variables: {', '.join(missing)}")

INTERNAL_API_KEY = os.environ["INTERNAL_API_KEY"]
if len(INTERNAL_API_KEY) < 32:
    sys.exit("INTERNAL_API_KEY must be at least 32 characters long.")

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
# Authentication: shared internal key (service-to-service)
# ---------------------------------------------------------------------------
def require_internal_key(x_internal_key: str | None = Header(default=None)) -> None:
    supplied = (x_internal_key or "").encode()
    if not secrets.compare_digest(supplied, INTERNAL_API_KEY.encode()):
        raise HTTPException(status_code=401, detail="Unauthorized")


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
    dependencies=[Depends(require_internal_key)],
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
    dependencies=[Depends(require_internal_key)],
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
    dependencies=[Depends(require_internal_key)],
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


if __name__ == "__main__":
    # Hosting platforms usually provide the port in the PORT variable.
    # On Railway's private network you may need HOST=:: (see the deploy notes).
    uvicorn.run(
        app,
        host=os.getenv("HOST", "0.0.0.0"),
        port=int(os.getenv("PORT", "8001")),
    )
