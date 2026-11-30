#!/usr/bin/env python3
# Copyright (C) 2026 James Hickman
#
# This program is free software: you can redistribute it and/or modify
# it under the terms of the GNU Affero General Public License as published by
# the Free Software Foundation, either version 3 of the License, or
# (at your option) any later version.
#
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU Affero General Public License for more details.
#
# You should have received a copy of the GNU Affero General Public License
# along with this program.  If not, see <https://www.gnu.org/licenses/>.

"""End-to-end, through the event queue: ``role:<name>`` recipients and reviewers.

A role used to reach nobody: it was expanded through the core, whose role table
is empty (roles travel on each request; membership lives in LDAP). This drives
the real path — upload, core event, the folder_actions consumer, the directory,
the per-member READ check, SMTP (MailHog) and discussion — and checks that:

  * every member of the role who can read the file is emailed and asked to review;
  * a member denied READ on the folder is in neither list;
  * the uploader (the event's actor) is in neither list;
  * nobody outside the role is emailed.

Needs a running dev stack with folder_actions' consumer sending to MailHog
(FA_SMTP_HOST=127.0.0.1 FA_SMTP_PORT=1025 FA_SMTP_FROM=...).

  FE_PASS=... python3 scripts/e2e_role_recipients.py
Env: FE_PASS (required), FE_USER, FE_TENANT, BRIDGE_URL, FA_URL, MAILHOG_URL,
DENIED (a role member to deny READ; default throwaway@rationalboxes.com),
ROLE (default users), TOKEN (a bridge session, to skip the sign-in).
"""
import base64
import json
import os
import re
import sys
import time
import urllib.error
import urllib.request

BRIDGE = os.environ.get("BRIDGE_URL", "http://localhost:8090")
FA = os.environ.get("FA_URL", "http://localhost:8099")
MAILHOG = os.environ.get("MAILHOG_URL", "http://localhost:8025")
USER = os.environ.get("FE_USER", "testuser@rationalboxes.com")
PASS = os.environ.get("FE_PASS", "")
TENANT = os.environ.get("FE_TENANT", "default")
DENIED = os.environ.get("DENIED", "throwaway@rationalboxes.com")
ROLE = os.environ.get("ROLE", "users")
ROOT = "00000000-0000-0000-0000-000000000000"

passed = failed = 0
token = os.environ.get("TOKEN", "")


def ok(cond, msg):
    global passed, failed
    if cond:
        passed += 1
        print("  ✓", msg)
    else:
        failed += 1
        print("  ✗", msg)


def call(method, url, body=None, headers=None, raw=None):
    h = dict(headers or {})
    data = raw
    if body is not None:
        data = json.dumps(body).encode()
        h["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, method=method, headers=h)
    try:
        with urllib.request.urlopen(req, timeout=60) as r:
            text = r.read().decode() or "null"
            return r.status, (json.loads(text) if text.strip()[:1] in "[{n" else text)
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode()


def auth():
    return {"Authorization": f"Bearer {token}", "X-Tenant": TENANT}


def login():
    basic = base64.b64encode(f"{USER}:{PASS}".encode()).decode()
    _, first = call("POST", f"{BRIDGE}/v1/auth/token",
                    headers={"Authorization": f"Basic {basic}", "X-Tenant": TENANT})
    if isinstance(first, dict) and first.get("token"):
        return first["token"]
    call("DELETE", f"{MAILHOG}/api/v1/messages")
    call("POST", f"{BRIDGE}/v1/auth/2fa",
         {"mfa_token": first["mfa_token"], "action": "send", "method": "email"})
    code = ""
    for _ in range(40):
        time.sleep(0.25)
        _, m = call("GET", f"{MAILHOG}/api/v2/messages")
        body = ((m or {}).get("items") or [{}])[0].get("Content", {}).get("Body", "")
        found = re.search(r"\b(\d{6})\b", re.sub(r"=\r?\n", "", body))
        if found:
            code = found.group(1)
            break
    _, done = call("POST", f"{BRIDGE}/v1/auth/2fa",
                   {"mfa_token": first["mfa_token"], "method": "email", "code": code})
    return done["token"]


def mail_recipients(marker):
    """Who received a message mentioning ``marker`` (subject or decoded body)."""
    import email
    from email import policy
    _, m = call("GET", f"{MAILHOG}/api/v2/messages?limit=200")
    out = set()
    for item in (m or {}).get("items") or []:
        msg = email.message_from_string(item.get("Raw", {}).get("Data", ""), policy=policy.default)
        text = str(msg.get("Subject", ""))
        for part in msg.walk():
            if part.get_content_maintype() == "text":
                try:
                    text += part.get_content()
                except Exception:
                    pass
        if marker in text:
            for to in item.get("To") or []:
                out.add(f"{to['Mailbox']}@{to['Domain']}".lower())
    return out


def ldap_members(role):
    """The role's people, straight from the directory (the expected answer)."""
    import subprocess
    r = subprocess.run(["ldapsearch", "-x", "-LLL", "-H", os.environ.get("LDAP_URL", "ldap://localhost:1389"),
                        "-D", os.environ.get("LDAP_BIND_DN", "cn=admin,dc=rationalboxes,dc=com"),
                        "-w", os.environ.get("LDAP_BIND_PW", "admin"),
                        "-b", f"cn={role},ou={TENANT},ou=tenants,dc=rationalboxes,dc=com", "member"],
                       capture_output=True, text=True, check=False)
    return {m.group(1).lower() for m in re.finditer(r"member: uid=([^,]+),ou=users,", r.stdout)}


def main():
    global token
    if not token:
        if not PASS:
            sys.exit("FE_PASS is required (or TOKEN)")
        token = login()
        if os.environ.get("TOKEN_OUT"):
            with open(os.environ["TOKEN_OUT"], "w") as f:
                f.write(token)
    ok(bool(token), "signed in")
    members = ldap_members(ROLE)
    ok(DENIED.lower() in members and len(members) >= 3,
       f"role {ROLE} has {len(members)} people in the directory, incl. {DENIED}")
    marker = f"role-e2e-{int(time.time())}"
    folder = None
    bindings = []
    try:
        st, d = call("POST", f"{BRIDGE}/v1/dirs/{ROOT}", {"name": marker}, auth())
        folder = d.get("uid") if isinstance(d, dict) else None
        ok(st in (200, 201) and folder, f"made folder {marker}")
        st, _ = call("POST", f"{BRIDGE}/v1/nodes/{folder}/permissions",
                     {"principal": DENIED, "permission": "READ", "effect": "deny", "recursive": True},
                     auth())
        ok(st in (200, 201, 204), f"denied READ on the folder to {DENIED}")

        for action, cfg in (("notify", {"recipients": [{"principal": f"role:{ROLE}"}]}),
                            ("raise_review", {"reviewers": [f"role:{ROLE}"]})):
            st, b = call("POST", f"{FA}/folders/{folder}/actions",
                         {"action_type": action, "on_events": ["file.created"], "config": cfg}, auth())
            ok(st in (200, 201) and isinstance(b, dict) and b.get("id"), f"bound {action} to role:{ROLE}")
            if isinstance(b, dict) and b.get("id"):
                bindings.append((action, b["id"]))

        call("DELETE", f"{MAILHOG}/api/v1/messages")
        name = f"{marker}.txt"
        st, f = call("POST", f"{BRIDGE}/v1/dirs/{folder}/files", {"name": name}, auth())
        fuid = f.get("uid") if isinstance(f, dict) else None
        st2, _ = call("PUT", f"{BRIDGE}/v1/files/{fuid}/content",
                      headers={**auth(), "Content-Type": "application/octet-stream"}, raw=b"role e2e\n")
        ok(fuid and st2 in (200, 201, 204), f"uploaded {name}")

        runs = {}
        end = time.time() + 120
        while time.time() < end and len(runs) < len(bindings):
            for action, bid in bindings:
                _, rs = call("GET", f"{FA}/actions/{bid}/runs", headers=auth())
                done = [r for r in (rs or []) if isinstance(r, dict) and r.get("file_uid") == fuid
                        and r.get("status") in ("done", "skipped", "failed")]
                if done:
                    runs[action] = done[0]
            time.sleep(2)
        expected = members - {DENIED.lower(), USER.lower()}
        for action, run in runs.items():
            print(f"   {action}: {run.get('status')} {json.dumps(run.get('detail') or run.get('result') or {})[:300]}")

        n = runs.get("notify") or {}
        ok(n.get("status") == "done", "notify ran and emailed")
        time.sleep(2)
        got = mail_recipients(name)
        ok(got == expected, f"emailed exactly the role's members who can read it: {sorted(got)} "
                            f"(expected {sorted(expected)})")
        ok(DENIED.lower() not in got, f"{DENIED} (no READ) was not emailed")
        ok(USER.lower() not in got, "the uploader was not emailed")

        r = runs.get("raise_review") or {}
        detail = r.get("detail") or r.get("result") or {}
        reviewers = {u.lower() for u in detail.get("reviewers") or []}
        ok(r.get("status") == "done", "raise_review ran and raised reviews")
        ok(reviewers == expected, f"reviews went to exactly those members: {sorted(reviewers)}")
        ok(detail.get("role_no_access", 0) >= 1, "the member without access was counted, not sent")
    finally:
        for _, bid in bindings:
            call("DELETE", f"{FA}/actions/{bid}", headers=auth())
        if folder:
            call("DELETE", f"{BRIDGE}/v1/dirs/{folder}", headers=auth())
    print(f"\n== results: {passed} passed, {failed} failed ==")
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
