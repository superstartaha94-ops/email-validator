"""
EMAIL CHECKER - detailed email validation report (similar to Hunter / Verifalia)

Checks performed
  1. Syntax (RFC) + provider-specific rules (e.g. Gmail username rules)
  2. Role account (info@, admin@ ...), disposable domain, free provider, typo suggestion
  3. Domain DNS / MX records
  4. SMTP mailbox check (asks the mail server if the mailbox exists - no mail is sent)
  
Install:
    pip install email-validator dnspython pandas openpyxl

Run:
    python email_checker.py                      -> opens the web page (index.html) in your browser
    python email_checker.py --cli                -> old terminal menu
    python email_checker.py someone@example.com
    python email_checker.py emails.xlsx [--column Mail] [--no-smtp]

No API is used. Mailbox checking needs outgoing port 25 (see note printed by the script).
"""
import argparse
import difflib
import io
import json
import os
import random
import re
import smtplib
import socket
import string
import sys
import threading
import time
import uuid
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse
from concurrent.futures import ThreadPoolExecutor
from functools import lru_cache

import dns.resolver
import pandas as pd
from email_validator import EmailNotValidError, validate_email

# ------------------------------------------------------------------ settings
HELO_DOMAIN = "example.com"        # better: a domain you own
MAIL_FROM = "check@example.com"    # better: a real address you own
SMTP_TIMEOUT = 10

FREE_PROVIDERS = {
    "gmail.com", "googlemail.com", "yahoo.com", "yahoo.co.uk", "ymail.com", "hotmail.com",
    "outlook.com", "live.com", "msn.com", "icloud.com", "me.com", "aol.com", "protonmail.com",
    "proton.me", "gmx.com", "mail.com", "zoho.com", "yandex.com",
}
DISPOSABLE = {
    "mailinator.com", "guerrillamail.com", "10minutemail.com", "tempmail.com", "temp-mail.org",
    "yopmail.com", "trashmail.com", "sharklasers.com", "getnada.com", "throwawaymail.com",
    "maildrop.cc", "dispostable.com", "fakeinbox.com", "mohmal.com", "emailondeck.com",
}
ROLE_ACCOUNTS = {
    "admin", "administrator", "info", "contact", "support", "help", "sales", "billing", "office",
    "hello", "team", "marketing", "hr", "jobs", "careers", "press", "media", "webmaster",
    "postmaster", "hostmaster", "abuse", "noreply", "no-reply", "donotreply", "mail", "service",
    "accounts", "enquiries", "inquiries", "feedback", "security", "root",
}
COMMON_DOMAINS = ["gmail.com", "yahoo.com", "hotmail.com", "outlook.com", "icloud.com", "live.com",
                  "aol.com", "protonmail.com"]
BLOCK_WORDS = ("block", "spamhaus", "blacklist", "blocklist", "policy", "reputation", "denied",
               "not allowed", "banned", "rbl", "barracuda", "spam")


# ------------------------------------------------------------------ DNS
@lru_cache(maxsize=None)
def get_mx(domain):
    """Return list of (priority, host) sorted by priority; [] if none."""
    try:
        answers = dns.resolver.resolve(domain, "MX", lifetime=8)
        return [(r.preference, str(r.exchange).rstrip(".")) for r in sorted(answers, key=lambda r: r.preference)]
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer, dns.resolver.NoNameservers):
        try:
            dns.resolver.resolve(domain, "A", lifetime=8)
            return [(0, domain)]       # implicit MX (A record fallback)
        except Exception:
            return []
    except Exception:
        return []


# ------------------------------------------------------------------ SMTP
@lru_cache(maxsize=1)
def port25_open():
    """Can this computer/network open outgoing SMTP connections (port 25)?"""
    for host in ("gmail-smtp-in.l.google.com", "outlook-com.olc.protection.outlook.com"):
        try:
            with socket.create_connection((host, 25), timeout=6):
                return True
        except OSError:
            continue
    return False


def smtp_rcpt(mx_host, address):
    server = smtplib.SMTP(timeout=SMTP_TIMEOUT, local_hostname=HELO_DOMAIN)
    try:
        server.connect(mx_host, 25)
        server.ehlo_or_helo_if_needed()
        server.mail(MAIL_FROM)
        code, msg = server.rcpt(address)
        return code, (msg.decode(errors="ignore") if isinstance(msg, bytes) else str(msg))
    finally:
        try:
            server.quit()
        except Exception:
            pass


@lru_cache(maxsize=None)
def is_catch_all(mx_host, domain):
    fake = "".join(random.choices(string.ascii_lowercase, k=18)) + "@" + domain
    try:
        code, _ = smtp_rcpt(mx_host, fake)
        return code in (250, 251)
    except Exception:
        return False


# ------------------------------------------------------------------ helpers
def gmail_syntax_problem(local):
    """Gmail-specific username rules (same idea as Verifalia's 'ISP-specific syntax')."""
    base = local.split("+")[0].lower()
    if not re.fullmatch(r"[a-z0-9.]+", base):
        return "Gmail usernames may only contain letters, numbers and dots"
    if not 6 <= len(base) <= 30:
        return f"Gmail usernames must be 6-30 characters (this one has {len(base)})"
    if base.startswith(".") or base.endswith("."):
        return "Gmail usernames cannot start or end with a dot"
    if ".." in base:
        return "Gmail usernames cannot contain consecutive dots"
    return ""


def new_result(email):
    return {
        "email": email, "status": "", "result": "", "syntax_valid": "", "local_part": "", "domain": "",
        "isp_syntax_ok": "", "free_provider": "", "disposable": "", "role_account": "",
        "typo_suggestion": "", "mx_records": "", "mailbox_exists": "", "catch_all": "",
        "smtp_server": "", "smtp_code": "", "smtp_message": "", "score": "", "method": "", "detail": "",
    }


def yn(v):
    return "Yes" if v else "No"


# ------------------------------------------------------------------ main check
def check_email(email, use_smtp=True):
    email = str(email).strip()
    r = new_result(email)

    # 1) syntax
    try:
        parsed = validate_email(email, check_deliverability=False)
    except EmailNotValidError as e:
        r.update(status="Invalid", result="Undeliverable", syntax_valid="No", method="Syntax",
                 detail=f"Invalid syntax: {e}")
        return r
    address, local, domain = parsed.normalized, parsed.local_part, parsed.domain.lower()
    r.update(syntax_valid="Yes", local_part=local, domain=domain)

    # 2) provider-specific syntax
    if domain in ("gmail.com", "googlemail.com"):
        problem = gmail_syntax_problem(local)
        r["isp_syntax_ok"] = yn(not problem)
        if problem:
            r.update(status="Invalid", result="Undeliverable", method="ISP syntax rules",
                     free_provider="Yes", detail=problem)
            return r
    else:
        r["isp_syntax_ok"] = "n/a"

    # 3) flags
    r["free_provider"] = yn(domain in FREE_PROVIDERS)
    r["disposable"] = yn(domain in DISPOSABLE)
    r["role_account"] = yn(local.split("+")[0].lower() in ROLE_ACCOUNTS)
    if domain not in COMMON_DOMAINS:
        close = difflib.get_close_matches(domain, COMMON_DOMAINS, n=1, cutoff=0.82)
        if close:
            r["typo_suggestion"] = f"{local}@{close[0]}"

    # 4) DNS
    mx = get_mx(domain)
    if not mx:
        r.update(status="Invalid", result="Undeliverable", method="DNS",
                 detail="Domain has no mail server (no MX/A record)"
                        + (f". Did you mean {r['typo_suggestion']}?" if r["typo_suggestion"] else ""))
        return r
    r["mx_records"] = ", ".join(h for _, h in mx[:3])
    r["smtp_server"] = mx[0][1]

    if r["disposable"] == "Yes":
        r.update(status="Risky", result="Risky", method="DNS", detail="Disposable / temporary email domain")
        return r
    if not use_smtp:
        r.update(status="Valid domain", result="Unknown", method="DNS",
                 detail="Syntax and domain OK (mailbox not checked)")
        return r

    # 5) mailbox check via SMTP (needs outgoing port 25)
    if port25_open():
        return smtp_check(r, address, domain, mx)
    r.update(status="Unknown", result="Unknown", method="DNS only",
             detail="Syntax and domain OK, but the mailbox could not be checked: your internet "
                    "provider blocks outgoing port 25. Run this script from a network/server where "
                    "port 25 is open (e.g. a VPS).")
    return r


def smtp_check(r, address, domain, mx):
    r["method"] = "SMTP"
    last_error = ""
    for _, host in mx[:3]:
        try:
            code, msg = smtp_rcpt(host, address)
        except (smtplib.SMTPException, OSError) as e:
            last_error = f"{host}: {type(e).__name__}: {e}"
            continue
        r["smtp_server"], r["smtp_code"], r["smtp_message"] = host, code, " ".join(msg.split())[:200]
        low = msg.lower()
        if code in (250, 251):
            if is_catch_all(host, domain):
                r.update(status="Risky", result="Risky", mailbox_exists="Unknown", catch_all="Yes",
                         detail="Server accepts every address (catch-all), so the mailbox cannot be confirmed")
            else:
                r.update(status="Valid", result="Deliverable", mailbox_exists="Yes", catch_all="No",
                         detail="Mailbox exists - the mail server accepted this address")
        elif code in (550, 551, 553, 554) and not any(w in low for w in BLOCK_WORDS):
            r.update(status="Invalid", result="Undeliverable", mailbox_exists="No",
                     detail="Mailbox does not exist - the mail server rejected this address")
        elif any(w in low for w in BLOCK_WORDS):
            r.update(status="Unknown", result="Unknown", mailbox_exists="Unknown",
                     detail="The mail server blocked our check (IP reputation/policy)")
        elif 400 <= code < 500:
            r.update(status="Unknown", result="Unknown", mailbox_exists="Unknown",
                     detail="Temporary reply from server (greylisting / rate limit) - try again later")
        else:
            r.update(status="Unknown", result="Unknown", mailbox_exists="Unknown",
                     detail=f"Unexpected server reply ({code})")
        return r
    r.update(status="Unknown", result="Unknown", mailbox_exists="Unknown",
             detail=f"Could not reach mail server. {last_error}")
    return r


# ------------------------------------------------------------------ output
def print_report(r):
    line = "-" * 60
    print(f"\n{line}\n  EMAIL VALIDATION REPORT\n{line}")
    print(f"  Email          : {r['email']}")
    print(f"  Status         : {r['status']}   ({r['result']})")
    print(f"  Details        : {r['detail']}")
    print(f"{line}")
    rows = [
        ("Syntax valid", r["syntax_valid"]), ("Local part", r["local_part"]), ("Domain", r["domain"]),
        ("Provider rules OK", r["isp_syntax_ok"]), ("Free provider", r["free_provider"]),
        ("Disposable", r["disposable"]), ("Role account", r["role_account"]),
        ("Typo suggestion", r["typo_suggestion"] or "-"), ("MX records", r["mx_records"] or "-"),
        ("Mailbox exists", r["mailbox_exists"] or "-"), ("Catch-all domain", r["catch_all"] or "-"),
        ("SMTP server", r["smtp_server"] or "-"),
        ("SMTP reply", f"{r['smtp_code']} {r['smtp_message']}".strip() or "-"),
        ("Score", r["score"] or "-"), ("Checked via", r["method"]),
    ]
    for k, v in rows:
        print(f"  {k:<17}: {v}")
    print(line)


def print_table(df):
    cols = ["email", "status", "mailbox_exists", "role_account", "free_provider", "method", "detail"]
    pd.set_option("display.max_colwidth", 70, "display.width", 250)
    print("\n" + df[cols].to_string(index=False))
    print("\nSummary:\n" + df["status"].value_counts().to_string())


def run_list(emails, use_smtp):
    with ThreadPoolExecutor(max_workers=10) as pool:
        return list(pool.map(lambda e: check_email(e, use_smtp), emails))


def check_many(emails, use_smtp):
    df = pd.DataFrame(run_list(emails, use_smtp))
    print_table(df)
    return df


def check_file(path, column, use_smtp):
    path = path.strip().strip('"').strip("'")
    if not os.path.isfile(path):
        print(f"File not found: {path}")
        return
    df = pd.read_csv(path) if path.lower().endswith(".csv") else pd.read_excel(path)
    if not column or column not in df.columns:
        column = next((c for c in df.columns if str(c).strip().lower() in ("email", "emails", "e-mail", "mail")),
                      df.columns[0])
    emails = df[column].dropna().astype(str).tolist()
    print(f"Checking {len(emails)} emails from column '{column}' ... (this can take a while)")
    results = pd.DataFrame(run_list(emails, use_smtp))
    out = os.path.splitext(path)[0] + "_results.xlsx"
    results.to_excel(out, index=False)
    print_table(results)
    print(f"\nFull detailed report saved to: {out}")


def browse_file():
    try:
        import tkinter as tk
        from tkinter import filedialog
        root = tk.Tk()
        root.withdraw()
        root.attributes("-topmost", True)
        path = filedialog.askopenfilename(title="Select Excel/CSV file",
                                          filetypes=[("Excel/CSV", "*.xlsx *.xls *.csv")])
        root.destroy()
        return path
    except Exception:
        return ""


def interactive():
    print("=" * 60 + "\n  EMAIL CHECKER\n" + "=" * 60)
    use_smtp = input("Check if the mailbox exists (SMTP)? (y/n, default y): ").strip().lower() != "n"
    if use_smtp:
        print("Testing whether your internet allows mailbox checks (port 25) ...")
        if port25_open():
            print("  OK - direct mailbox checking is available.")
        else:
            print("  Port 25 is BLOCKED on your internet connection, so mailbox existence cannot be\n"
                  "  checked from here. You will still get syntax, provider-rule, DNS/MX and flag checks.\n"
                  "  To get mailbox results, run this script on a network/server that allows port 25 (e.g. a VPS).")

    while True:
        print("\nWhat do you want to check?\n  1) A single email\n  2) Several emails (type/paste)\n"
              "  3) Excel / CSV file\n  q) Quit")
        choice = input("Choose 1/2/3/q: ").strip().lower()
        if choice == "1":
            email = input("Enter email: ").strip()
            if email:
                print_report(check_email(email, use_smtp))
        elif choice == "2":
            raw = input("Enter emails separated by comma, space or semicolon:\n> ")
            emails = [e for e in re.split(r"[,\s;]+", raw) if e]
            if emails:
                check_many(emails, use_smtp)
        elif choice == "3":
            path = input("Enter file path (or press Enter to browse): ").strip() or browse_file()
            if path:
                col = input("Column name with emails (Enter = auto-detect): ").strip() or None
                check_file(path, col, use_smtp)
        elif choice == "q":
            break
        else:
            print("Invalid choice.")


# ------------------------------------------------------------------ web interface
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
JOBS = {}
PORT25 = {"open": None}          # None = still testing


def guess_column(df):
    return next((c for c in df.columns if str(c).strip().lower() in ("email", "emails", "e-mail", "mail")),
                df.columns[0])


def start_job(emails, use_smtp):
    emails = list(dict.fromkeys(e.strip() for e in emails if e and e.strip()))[:5000]
    jid = uuid.uuid4().hex[:10]
    job = {"total": len(emails), "done": 0, "results": [None] * len(emails), "finished": False,
           "smtp": use_smtp, "started": time.time()}
    JOBS[jid] = job

    def work(i):
        try:
            job["results"][i] = check_email(emails[i], use_smtp)
        except Exception as e:                       # never let one email kill the job
            r = new_result(emails[i])
            r.update(status="Unknown", result="Unknown", detail=f"Internal error: {e}")
            job["results"][i] = r
        job["done"] += 1

    def runner():
        with ThreadPoolExecutor(max_workers=10) as pool:
            list(pool.map(work, range(len(emails))))
        job["finished"] = True

    threading.Thread(target=runner, daemon=True).start()
    return jid


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def send_json(self, obj, code=200):
        body = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def read_body(self):
        return self.rfile.read(int(self.headers.get("Content-Length", 0)))

    def do_GET(self):
        url = urlparse(self.path)
        parts = url.path.strip("/").split("/")
        if url.path in ("/", "/index.html"):
            try:
                with open(os.path.join(BASE_DIR, "index.html"), "rb") as f:
                    body = f.read()
            except FileNotFoundError:
                body = b"index.html not found. Keep it in the same folder as email_checker.py."
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif url.path == "/api/status":
            self.send_json({"port25": PORT25["open"]})
        elif parts[:2] == ["api", "job"] and len(parts) == 3 and parts[2] in JOBS:
            job = JOBS[parts[2]]
            self.send_json({"total": job["total"], "done": job["done"], "finished": job["finished"],
                            "results": job["results"]})
        elif parts[:2] == ["api", "download"] and len(parts) == 3 and parts[2] in JOBS:
            fmt = parse_qs(url.query).get("format", ["xlsx"])[0]
            df = pd.DataFrame([r for r in JOBS[parts[2]]["results"] if r])
            if fmt == "csv":
                data, ctype, name = df.to_csv(index=False).encode("utf-8-sig"), "text/csv", "email_results.csv"
            else:
                buf = io.BytesIO()
                df.to_excel(buf, index=False)
                data, name = buf.getvalue(), "email_results.xlsx"
                ctype = "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
            self.send_response(200)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Disposition", f'attachment; filename="{name}"')
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
        else:
            self.send_json({"error": "not found"}, 404)

    def do_POST(self):
        path = urlparse(self.path).path
        try:
            if path == "/api/check":
                req = json.loads(self.read_body() or b"{}")
                emails = [str(e) for e in req.get("emails", [])]
                if not emails:
                    return self.send_json({"error": "No emails given"}, 400)
                jid = start_job(emails, bool(req.get("smtp", True)))
                self.send_json({"job": jid, "total": JOBS[jid]["total"]})
            elif path == "/api/upload":
                name = self.headers.get("X-Filename", "").lower()
                raw = io.BytesIO(self.read_body())
                df = pd.read_csv(raw) if name.endswith(".csv") else pd.read_excel(raw)
                data = {str(c): df[c].dropna().astype(str).tolist()[:20000] for c in df.columns}
                self.send_json({"columns": [str(c) for c in df.columns], "guess": str(guess_column(df)),
                                "data": data})
            else:
                self.send_json({"error": "not found"}, 404)
        except Exception as e:
            self.send_json({"error": f"{type(e).__name__}: {e}"}, 400)


def run_web(port=8000):
    server = None
    for p in range(port, port + 20):
        try:
            server = ThreadingHTTPServer(("127.0.0.1", p), Handler)
            break
        except OSError:
            continue
    if server is None:
        print("Could not open a local port.")
        return
    threading.Thread(target=lambda: PORT25.update(open=port25_open()), daemon=True).start()
    url = f"http://127.0.0.1:{server.server_address[1]}"
    print(f"Email Checker is running at {url}\nPress Ctrl+C to stop.")
    threading.Timer(0.8, lambda: webbrowser.open(url)).start()
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopped.")


def main():
    ap = argparse.ArgumentParser(description="Check if emails are valid / mailbox exists")
    ap.add_argument("target", nargs="?", help="an email OR .xlsx/.csv file (omit to open the web page)")
    ap.add_argument("--column", help="column name holding emails")
    ap.add_argument("--no-smtp", action="store_true", help="skip mailbox check (syntax + MX only)")
    ap.add_argument("--cli", action="store_true", help="use the terminal menu instead of the web page")
    ap.add_argument("--port", type=int, default=8000, help="local port for the web page (default 8000)")
    args = ap.parse_args()

    if not args.target:
        interactive() if args.cli else run_web(args.port)
        return
    use_smtp = not args.no_smtp
    if args.target.lower().endswith((".xlsx", ".xls", ".csv")):
        check_file(args.target, args.column, use_smtp)
    else:
        print_report(check_email(args.target, use_smtp))


if __name__ == "__main__":
    sys.exit(main())
