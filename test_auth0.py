import requests

domain = "dev-fh2j2jni6pqz30vl.us.auth0.com"

response = requests.post(
    f"https://{domain}/oauth/token",
    json={
        "client_id": "VbI3nw5SfjXFRLeldhiY0adQ3sdRJXdf",
        "client_secret": "lS5wXIwUmunplXhKakzkDm7wb-IY30WTswt1otgDteqvHCtK7Imthd1sNVnxdRjk",
        "audience": "https://employee-mcp-api",
        "grant_type": "client_credentials"
    },
)

print(response.json())