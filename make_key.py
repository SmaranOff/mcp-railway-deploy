import hashlib, secrets, sys

owner, customer, days = sys.argv[1], sys.argv[2], sys.argv[3]
key_id = secrets.token_hex(4)
key = f"emk_{key_id}_{secrets.token_urlsafe(32)}"
key_hash = hashlib.sha256(key.encode()).hexdigest()

print("\nGive this key to the user (it cannot be recovered later):\n")
print(key)
print("\nRun this in the MySQL console:\n")
print(
    "INSERT INTO api_keys (key_id, owner, customer, key_hash, expires_at) "
    f"VALUES ('{key_id}', '{owner}', '{customer}', '{key_hash}', "
    f"DATE_ADD(UTC_TIMESTAMP(), INTERVAL {days} DAY));"
)