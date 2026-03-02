"""
LDAP Injection Training Lab - FastAPI Application
==================================================
WARNING: This application is INTENTIONALLY VULNERABLE.
         It is designed for educational / penetration testing training ONLY.
         Do NOT deploy in production or expose to untrusted networks.
"""

import os
import time

from fastapi import FastAPI, Form, Request
from fastapi.responses import HTMLResponse
from fastapi.templating import Jinja2Templates
from ldap3 import ALL, SUBTREE, Connection, Server

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------
LDAP_HOST = os.getenv("LDAP_HOST", "openldap")
LDAP_PORT = int(os.getenv("LDAP_PORT", "389"))
LDAP_BASE_DN = os.getenv("LDAP_BASE_DN", "dc=vulnlab,dc=local")
LDAP_ADMIN_DN = os.getenv("LDAP_ADMIN_DN", "cn=admin,dc=vulnlab,dc=local")
LDAP_ADMIN_PASSWORD = os.getenv("LDAP_ADMIN_PASSWORD", "adminpassword")
SEARCH_BASE = f"ou=users,{LDAP_BASE_DN}"

# ---------------------------------------------------------------------------
# App & Templates
# ---------------------------------------------------------------------------
app = FastAPI(title="LDAP Injection Lab")
templates = Jinja2Templates(directory="templates")


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
def get_ldap_connection() -> Connection:
    """Return a bound LDAP connection. Retries a few times on startup while
    the OpenLDAP container is still initialising."""
    last_err: Exception | None = None
    for attempt in range(10):
        try:
            server = Server(LDAP_HOST, port=LDAP_PORT, get_info=ALL)
            conn = Connection(
                server, LDAP_ADMIN_DN, LDAP_ADMIN_PASSWORD, auto_bind=True
            )
            return conn
        except Exception as exc:
            last_err = exc
            time.sleep(2)
    raise last_err  # type: ignore[misc]


def _attr(attrs: dict, key: str, default: str = "") -> str:
    """Safely extract the first value of an LDAP attribute dict entry."""
    vals = attrs.get(key)
    if vals:
        return str(vals[0])
    return default


# ---------------------------------------------------------------------------
# Page Routes
# ---------------------------------------------------------------------------
@app.get("/", response_class=HTMLResponse)
async def index(request: Request):
    return templates.TemplateResponse("index.html", {"request": request})


@app.get("/challenge/1", response_class=HTMLResponse)
async def challenge1_page(request: Request):
    return templates.TemplateResponse("challenge1.html", {"request": request})


@app.get("/challenge/2", response_class=HTMLResponse)
async def challenge2_page(request: Request):
    return templates.TemplateResponse("challenge2.html", {"request": request})


# ---------------------------------------------------------------------------
# API – Challenge 1: Authentication Bypass
# ---------------------------------------------------------------------------
@app.post("/api/login")
async def login(username: str = Form(...), password: str = Form(...)):
    """
    VULNERABLE ENDPOINT
    User input is concatenated directly into the LDAP search filter
    without any sanitisation or escaping.
    """
    conn = None
    search_filter = "N/A"
    try:
        conn = get_ldap_connection()

        # ────────────────────────────────────────────────────────────
        # VULNERABLE: Direct string concatenation in LDAP filter
        # ────────────────────────────────────────────────────────────
        search_filter = f"(&(uid={username})(userPassword={password}))"

        conn.search(
            search_base=SEARCH_BASE,
            search_filter=search_filter,
            search_scope=SUBTREE,
            attributes=["uid", "cn", "mail"],
        )

        if conn.entries:
            attrs = conn.entries[0].entry_attributes_as_dict
            return {
                "success": True,
                "message": f"Login successful! Welcome, {_attr(attrs, 'cn', 'Unknown')}",
                "user": {
                    "uid": _attr(attrs, "uid"),
                    "cn": _attr(attrs, "cn"),
                    "mail": _attr(attrs, "mail"),
                },
                "filter_used": search_filter,
            }
        else:
            return {
                "success": False,
                "message": "Invalid credentials.",
                "filter_used": search_filter,
            }

    except Exception as exc:
        return {
            "success": False,
            "message": f"LDAP Error: {exc}",
            "filter_used": search_filter,
        }
    finally:
        if conn:
            conn.unbind()


# ---------------------------------------------------------------------------
# API – Challenge 2: Information Disclosure / Data Exfiltration
# ---------------------------------------------------------------------------
@app.post("/api/search")
async def search_users(query: str = Form(...)):
    """
    VULNERABLE ENDPOINT
    User input is concatenated directly into the LDAP search filter.
    The compound filter structure allows injection of extra conditions.
    """
    conn = None
    search_filter = "N/A"
    try:
        conn = get_ldap_connection()

        # ────────────────────────────────────────────────────────────
        # VULNERABLE: Direct string concatenation in LDAP filter
        # ────────────────────────────────────────────────────────────
        search_filter = f"(&(cn={query})(objectClass=inetOrgPerson))"

        conn.search(
            search_base=SEARCH_BASE,
            search_filter=search_filter,
            search_scope=SUBTREE,
            attributes=["uid", "cn", "mail", "telephoneNumber", "description"],
        )

        results = []
        for entry in conn.entries:
            attrs = entry.entry_attributes_as_dict
            results.append(
                {
                    "uid": _attr(attrs, "uid"),
                    "cn": _attr(attrs, "cn"),
                    "mail": _attr(attrs, "mail"),
                    "telephoneNumber": _attr(attrs, "telephoneNumber", "N/A"),
                    "description": _attr(attrs, "description", "N/A"),
                }
            )

        return {
            "success": True,
            "count": len(results),
            "results": results,
            "filter_used": search_filter,
        }

    except Exception as exc:
        return {
            "success": False,
            "message": f"LDAP Error: {exc}",
            "results": [],
            "count": 0,
            "filter_used": search_filter,
        }
    finally:
        if conn:
            conn.unbind()
