"""Per-person API keys: create, verify, revoke.

Key format:  emk_<key_id>_<secret>
Only a SHA-256 hash is stored. SHA-256 is fine because keys are long and random
(this is not a password-hashing problem).

Bridge runtime uses KEYS_DB_* env vars (limited DB user).
The admin CLI uses KEYS_ADMIN_DB_* env vars (full rights on api_keys).
"""
import hashlib
import hmac
import os
import secrets

import pymysql

KEY_PREFIX = "emk"


def _conn(role: str = "bridge"):
    p = "KEYS_DB_" if role == "bridge" else "KEYS_ADMIN_DB_"
    return pymysql.connect(
        host=os.environ[p + "HOST"],
        port=int(os.environ.get(p + "PORT", "3306")),
        user=os.environ[p + "USER"],
        password=os.environ[p + "PASSWORD"],
        database=os.environ[p + "NAME"],
        cursorclass=pymysql.cursors.DictCursor,
        autocommit=True,
    )


def _hash(key: str) -> str:
    return hashlib.sha256(key.encode()).hexdigest()


# ---------- runtime (bridge) ----------

def verify_key(presented: str):
    """Return {"key_id", "owner", "customer"} if the key is valid, else None."""
    if not presented or not presented.startswith(KEY_PREFIX + "_"):
        return None
    parts = presented.split("_", 2)
    if len(parts) != 3:
        return None
    key_id = parts[1]
    with _conn("bridge") as conn, conn.cursor() as cur:
        cur.execute(
            "SELECT key_id, owner, customer, key_hash, activated_ip, "
            "TIMESTAMPDIFF(SECOND, activated_at, UTC_TIMESTAMP()) AS activation_age "
            "FROM api_keys "
            "WHERE key_id=%s AND revoked_at IS NULL "
            "AND (expires_at IS NULL OR expires_at > UTC_TIMESTAMP())",
            (key_id,),
        )
        row = cur.fetchone()
        if not row or not hmac.compare_digest(_hash(presented), row["key_hash"]):
            return None
        cur.execute(
            "UPDATE api_keys SET last_used_at = UTC_TIMESTAMP() WHERE key_id=%s",
            (key_id,),
        )
    return {
        "key_id": row["key_id"],
        "owner": row["owner"],
        "customer": row["customer"],
        "login_ip": row["activated_ip"],  # browser IP recorded at activation, or None
        "activation_age_seconds": row["activation_age"],  # None if never activated
    }


def activate_key(key_id: str, ip: str) -> None:
    """Record the browser IP a person activated their key from.
    The bridge's DB user needs UPDATE on activated_ip and activated_at only."""
    with _conn("bridge") as conn, conn.cursor() as cur:
        cur.execute(
            "UPDATE api_keys SET activated_ip=%s, activated_at=UTC_TIMESTAMP() "
            "WHERE key_id=%s",
            (ip, key_id),
        )


# ---------- admin (run from your machine) ----------

def create_key(owner: str, customer: str = None, expires_days: int = None) -> str:
    key_id = secrets.token_hex(4)
    full_key = f"{KEY_PREFIX}_{key_id}_{secrets.token_urlsafe(32)}"
    with _conn("admin") as conn, conn.cursor() as cur:
        if expires_days:
            cur.execute(
                "INSERT INTO api_keys (key_id, owner, customer, key_hash, expires_at) "
                "VALUES (%s,%s,%s,%s, DATE_ADD(UTC_TIMESTAMP(), INTERVAL %s DAY))",
                (key_id, owner, customer, _hash(full_key), expires_days),
            )
        else:
            cur.execute(
                "INSERT INTO api_keys (key_id, owner, customer, key_hash) VALUES (%s,%s,%s,%s)",
                (key_id, owner, customer, _hash(full_key)),
            )
    return full_key  # show once, never stored


def _revoke(where_sql: str, arg) -> int:
    with _conn("admin") as conn, conn.cursor() as cur:
        return cur.execute(
            f"UPDATE api_keys SET revoked_at = UTC_TIMESTAMP() "
            f"WHERE {where_sql} AND revoked_at IS NULL",
            (arg,),
        )


def revoke_key(key_id: str) -> int:
    return _revoke("key_id=%s", key_id)


def revoke_owner(owner: str) -> int:
    return _revoke("owner=%s", owner)


def revoke_customer(customer: str) -> int:
    return _revoke("customer=%s", customer)


def list_keys():
    with _conn("admin") as conn, conn.cursor() as cur:
        cur.execute(
            "SELECT key_id, owner, customer, created_at, expires_at, revoked_at, last_used_at "
            "FROM api_keys ORDER BY created_at DESC"
        )
        return cur.fetchall()