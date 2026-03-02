# 💉 LDAP Injection Training Lab

A **vulnerable-by-design** web application for learning and practising LDAP Injection attacks in a safe, controlled environment.

> **Disclaimer** — This application is *intentionally vulnerable*. It is built exclusively for **authorised educational and penetration-testing training purposes**. **Do NOT** deploy it in production or expose it to untrusted networks.

---

## Architecture

| Component | Technology |
|---|---|
| Web Application | Python 3.11 + **FastAPI** |
| LDAP Server | **OpenLDAP** (`osixia/openldap:1.5.0`) |
| LDAP Client | `ldap3` (Python) |
| Frontend | HTML / JavaScript + **Tailwind CSS** (CDN) |
| Orchestration | **Docker Compose** |

---

## Project Structure

```
.
├── app/
│   ├── __init__.py
│   └── main.py              # FastAPI app – vulnerable endpoints
├── templates/
│   ├── index.html            # Landing page
│   ├── challenge1.html       # Challenge 1 – Auth Bypass
│   └── challenge2.html       # Challenge 2 – Info Disclosure
├── ldap/
│   └── seed.ldif             # LDAP directory seed data (users + FLAG)
├── docker-compose.yml        # Service orchestration
├── Dockerfile                # Web app container image
├── requirements.txt          # Python dependencies
├── SOLUTIONS.md              # Solution guide with payloads
└── README.md                 # ← You are here
```

---

## Quick Start

### Prerequisites

* **Docker** (≥ 20.x) & **Docker Compose** (≥ 2.x)

### Build & Run

```bash
cd LDAP-Injection
docker-compose up --build
```

Wait ~10 seconds for OpenLDAP to finish initialising, then open:

**<http://localhost:8080>**

### Stop

```bash
docker-compose down
```

To also remove persisted LDAP data volumes:

```bash
docker-compose down -v
```

---

## LDAP Directory Layout

The seed data (`ldap/seed.ldif`) creates the following directory tree:

```
dc=vulnlab,dc=local                     (auto-created by container)
└── ou=users
    ├── uid=jdoe        John Doe        – IT Employee       (password123)
    ├── uid=asmith      Alice Smith     – Team Lead         (alice2024)
    ├── uid=bwilson     Bob Wilson      – Manager           (bobsecure)
    └── uid=svc-backup  Backup Service  – Service Account   (Sup3rS3cur3Bkp!)
                                          └─ description: FLAG{...}
```

---

## Challenges

### Challenge 1 — Authentication Bypass

| | |
|---|---|
| **URL** | `http://localhost:8080/challenge/1` |
| **Scenario** | A login form that authenticates users by searching the LDAP directory. |
| **Vulnerability** | User input is concatenated **directly** into the LDAP search filter with **zero sanitisation**. |
| **Objective** | Bypass authentication and log in **without** knowing any valid credentials. |

**Vulnerable code** (`app/main.py`):

```python
search_filter = f"(&(uid={username})(userPassword={password}))"
```

---

### Challenge 2 — Information Disclosure / Data Exfiltration

| | |
|---|---|
| **URL** | `http://localhost:8080/challenge/2` |
| **Scenario** | A user directory search feature that queries LDAP by common name (CN). |
| **Vulnerability** | The search filter is built with unsanitised input inside a compound `(&…)` expression, allowing injection of extra conditions. |
| **Objective** | Discover the hidden service account and **exfiltrate the FLAG** stored in its `description` attribute. |

**Vulnerable code** (`app/main.py`):

```python
search_filter = f"(&(cn={query})(objectClass=inetOrgPerson))"
```

---

## Mitigation Techniques

In real-world applications, LDAP injection is prevented by:

1. **Input Escaping** — Use `ldap3.utils.conv.escape_filter_chars()` to escape all special characters before inserting user input into a filter:

   ```python
   from ldap3.utils.conv import escape_filter_chars

   safe = escape_filter_chars(user_input)
   search_filter = f"(uid={safe})"
   ```

2. **Input Validation** — Whitelist acceptable characters (e.g. alphanumeric only) and reject everything else.

3. **Use LDAP BIND for Authentication** — Never check passwords via search filters. Use the LDAP BIND operation which is designed for authentication:

   ```python
   conn = Connection(server, user_dn, password, auto_bind=True)  # raises on failure
   ```

4. **Principle of Least Privilege** — The service account used by the application should have minimal read-only permissions.

5. **Attribute-Level ACLs** — Restrict which attributes can be read by which principals on the LDAP server itself.

---

## License

This project is provided **as-is** for educational purposes. Use responsibly.
