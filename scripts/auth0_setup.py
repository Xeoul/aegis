"""Sets up an Auth0 tenant as Aegis's identity provider, through the Management API.

Creates (or updates, so it's safe to re-run):

* the **Aegis-JIT API** (audience ``aegis-jit``), so Auth0 issues RS256 JWT access tokens;
* the **Aegis-JIT Dashboard** application: a public single-page client using the
  authorization code flow with PKCE, no secret;
* the **post-login Action** in ``deploy/auth0/post-login.js``: it adds the ``email`` claim
  and, when the dashboard asks for step-up, requires MFA and records it in the token;
* **OTP MFA** (authenticator apps), and sign-ups turned off on the password database, so the
  only people who can sign in are the ones provisioned here or by an administrator;
* with ``--demo-users``, the ten demo people from ``seed_data.py``, each with the demo
  password and the demo authenticator key already enrolled (the same ones as the Keycloak
  realm in ``deploy/keycloak``). Demo only: anyone with the repo can sign in as them.

Needs a Machine-to-Machine application authorized for the Auth0 Management API:

    export AUTH0_DOMAIN=your-tenant.us.auth0.com
    export AUTH0_MGMT_CLIENT_ID=... AUTH0_MGMT_CLIENT_SECRET=...
    python scripts/auth0_setup.py --callback http://localhost:8000/ui/ --demo-users

It prints the ``AEGIS_*`` settings to run Aegis against the tenant.
"""

import argparse
import base64
import json
import os
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from seed_data import USERS, email_for

API_NAME = "Aegis-JIT API"
AUDIENCE = "aegis-jit"
CLIENT_NAME = "Aegis-JIT Dashboard"
ACTION_NAME = "aegis-claims"
ACTION_FILE = Path(__file__).resolve().parent.parent / "deploy" / "auth0" / "post-login.js"
AMR_CLAIM = "https://aegis-jit/amr"
DATABASE = "Username-Password-Authentication"
# Shared with deploy/keycloak/aegis-realm.json and scripts/oidc_e2e.py. Demo only. Auth0's
# default password policy wants upper case and digits, so the password differs slightly.
DEMO_PASSWORD = os.getenv("DEMO_PASSWORD", "Aegis-demo-2026")
DEMO_TOTP_SECRET = base64.b32encode(b"aegis-demo-totp-key!").decode()


class Auth0:
    def __init__(self, domain: str, client_id: str, client_secret: str) -> None:
        self.base = f"https://{domain}/api/v2"
        body = {
            "grant_type": "client_credentials",
            "client_id": client_id,
            "client_secret": client_secret,
            "audience": f"https://{domain}/api/v2/",
        }
        self.token = self._send("POST", f"https://{domain}/oauth/token", body, auth=False)["access_token"]

    def _send(self, method: str, url: str, body: object = None, *, auth: bool = True) -> dict:
        headers = {"content-type": "application/json"}
        if auth:
            headers["authorization"] = f"Bearer {self.token}"
        data = None if body is None else json.dumps(body).encode()
        req = urllib.request.Request(url, data=data, method=method, headers=headers)  # noqa: S310  # nosec B310 (https URLs only)
        for attempt in range(6):
            try:
                with urllib.request.urlopen(req, timeout=30) as resp:  # noqa: S310  # nosec B310
                    raw = resp.read()
                return json.loads(raw) if raw else {}
            except urllib.error.HTTPError as exc:
                # Free tenants allow a few Management API calls a second; wait and retry.
                if exc.code == 429 and attempt < 5:
                    time.sleep(float(exc.headers.get("retry-after") or 2**attempt))
                    continue
                sys.exit(f"{method} {url.split('/api/v2')[-1]} failed ({exc.code}): {exc.read().decode()[:300]}")
        raise AssertionError("unreachable")

    def __call__(self, method: str, path: str, body: object = None) -> dict:
        return self._send(method, self.base + path, body)

    def get(self, path: str, **params: str) -> list:
        query = f"?{urllib.parse.urlencode(params)}" if params else ""
        return self._send("GET", self.base + path + query)  # type: ignore[return-value]


def ensure_api(a0: Auth0) -> None:
    settings = {
        "name": API_NAME,
        "signing_alg": "RS256",
        "token_lifetime": 3600,  # nosec B105 (seconds, not a password)
        "token_lifetime_for_web": 3600,  # nosec B105
        "skip_consent_for_verifiable_first_party_clients": True,
        "allow_offline_access": False,
    }
    existing = next((r for r in a0.get("/resource-servers") if r["identifier"] == AUDIENCE), None)
    if existing:
        a0("PATCH", f"/resource-servers/{existing['id']}", settings)
    else:
        a0("POST", "/resource-servers", {**settings, "identifier": AUDIENCE})
    print(f"API: {API_NAME} (audience {AUDIENCE})")


def ensure_client(a0: Auth0, callbacks: list[str]) -> str:
    origins = sorted({f"{urllib.parse.urlsplit(c).scheme}://{urllib.parse.urlsplit(c).netloc}" for c in callbacks})
    settings = {
        "app_type": "spa",
        "token_endpoint_auth_method": "none",  # nosec B105 (public PKCE client: no secret)
        "grant_types": ["authorization_code"],
        "oidc_conformant": True,
        "jwt_configuration": {"alg": "RS256"},
        "callbacks": callbacks,
        "allowed_logout_urls": callbacks,
        "web_origins": origins,
        "allowed_origins": origins,
    }
    existing = next((c for c in a0.get("/clients", fields="name,client_id") if c.get("name") == CLIENT_NAME), None)
    if existing:
        a0("PATCH", f"/clients/{existing['client_id']}", settings)
        client_id = existing["client_id"]
    else:
        client_id = a0("POST", "/clients", {**settings, "name": CLIENT_NAME})["client_id"]
    print(f"Application: {CLIENT_NAME} ({client_id}), callbacks {', '.join(callbacks)}")
    return client_id


def ensure_connections(a0: Auth0, client_id: str) -> None:
    """Password sign-in only, for provisioned people: no self sign-up, no social logins."""
    for conn in a0.get("/connections", fields="id,name,options"):
        enable = conn["name"] == DATABASE
        if enable:
            a0("PATCH", f"/connections/{conn['id']}", {"options": {**conn["options"], "disable_signup": True}})
        a0("PATCH", f"/connections/{conn['id']}/clients", [{"client_id": client_id, "status": enable}])
    print(f"Sign-in: {DATABASE} only, sign-ups off")


def ensure_mfa(a0: Auth0) -> None:
    a0("PUT", "/guardian/factors/otp", {"enabled": True})
    print("MFA: authenticator apps (OTP), required on step-up")


def ensure_action(a0: Auth0) -> None:
    code = ACTION_FILE.read_text()
    found = a0("GET", f"/actions/actions?actionName={ACTION_NAME}").get("actions", [])
    if found:
        action_id = found[0]["id"]
        a0("PATCH", f"/actions/actions/{action_id}", {"code": code})
    else:
        action_id = a0(
            "POST",
            "/actions/actions",
            {
                "name": ACTION_NAME,
                "code": code,
                "runtime": "node22",
                "supported_triggers": [{"id": "post-login", "version": "v3"}],
            },
        )["id"]
    for _ in range(30):  # a new version is built before it can be deployed
        if a0("GET", f"/actions/actions/{action_id}").get("status") == "built":
            break
        time.sleep(2)
    a0("POST", f"/actions/actions/{action_id}/deploy")
    a0(
        "PATCH",
        "/actions/triggers/post-login/bindings",
        {"bindings": [{"ref": {"type": "action_id", "value": action_id}, "display_name": ACTION_NAME}]},
    )
    print(f"Login Action: {ACTION_NAME}, deployed and bound to post-login")


def ensure_demo_users(a0: Auth0) -> None:
    for name, *_ in USERS:
        email = email_for(name)
        found = a0.get("/users-by-email", email=email)
        if found:
            user_id = found[0]["user_id"]
            a0("PATCH", f"/users/{urllib.parse.quote(user_id)}", {"password": DEMO_PASSWORD})
        else:
            user_id = a0(
                "POST",
                "/users",
                {
                    "connection": DATABASE,
                    "email": email,
                    "name": name,
                    "password": DEMO_PASSWORD,
                    "email_verified": True,
                },
            )["user_id"]
        path = f"/users/{urllib.parse.quote(user_id)}/authentication-methods"
        if not any(m.get("type") == "totp" for m in a0.get(path)):
            a0("POST", path, {"type": "totp", "name": "Demo authenticator", "totp_secret": DEMO_TOTP_SECRET})
    print(f"Demo users: {len(USERS)}, with the demo password and authenticator key (see docs/DEPLOY.md)")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--callback", action="append", default=[], help="dashboard URL to allow (repeatable)")
    parser.add_argument("--demo-users", action="store_true", help="create the demo people (demo tenants only)")
    args = parser.parse_args()
    domain = os.environ["AUTH0_DOMAIN"]
    a0 = Auth0(domain, os.environ["AUTH0_MGMT_CLIENT_ID"], os.environ["AUTH0_MGMT_CLIENT_SECRET"])
    ensure_api(a0)
    client_id = ensure_client(a0, args.callback or ["http://localhost:8000/ui/"])
    ensure_connections(a0, client_id)
    ensure_mfa(a0)
    ensure_action(a0)
    if args.demo_users:
        ensure_demo_users(a0)
    print("\nRun Aegis against this tenant with:")
    print("  AEGIS_AUTH_MODE=oidc")
    print(f"  AEGIS_OIDC_ISSUER=https://{domain}/")
    print(f"  AEGIS_OIDC_JWKS_URL=https://{domain}/.well-known/jwks.json")
    print(f"  AEGIS_OIDC_CLIENT_ID={client_id}")
    print(f"  AEGIS_OIDC_AUDIENCE={AUDIENCE}")
    print(f"  AEGIS_OIDC_AMR_CLAIM={AMR_CLAIM}")


if __name__ == "__main__":
    main()
