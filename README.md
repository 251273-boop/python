import hashlib
import hmac
import json
import re
from datetime import datetime, timezone

ACCOUNTS_FILE = "accounts.json"
LOG_FILE = "attack.log"
ATTACK_LOG_FILE = "attack.log"
REPORT_FILE = "case_report.txt"
ITERATIONS = 100_000
MAX_ATTEMPTS = 3


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _log(event: str, username: str, detail: str = "", log_file: str = LOG_FILE) -> None:
    record = {"time": _now(), "event": event, "user": username, "detail": detail}
    with open(log_file, "a", encoding="utf-8") as f:
        f.write(json.dumps(record) + "\n")


def _load_accounts(accounts_file: str = ACCOUNTS_FILE) -> dict:
    try:
        with open(accounts_file, "r", encoding="utf-8") as f:
            data = json.load(f)
            return data if isinstance(data, dict) else {}
    except (FileNotFoundError, json.JSONDecodeError):
        return {}


def _save_accounts(accounts: dict, accounts_file: str = ACCOUNTS_FILE) -> None:
    with open(accounts_file, "w", encoding="utf-8") as f:
        json.dump(accounts, f, indent=2)


def valid_password(pw: str) -> tuple[bool, str]:
    if len(pw) < 8:
        return False, "Password must be at least 8 characters."
    if not re.search(r"[A-Z]", pw):
        return False, "Password needs an uppercase letter."
    if not re.search(r"[a-z]", pw):
        return False, "Password needs a lowercase letter."
    if not re.search(r"\d", pw):
        return False, "Password needs a digit."
    if not re.search(r"[^A-Za-z0-9]", pw):
        return False, "Password needs a special character."
    return True, "OK"


def _hash(
    pw: str,
    iters: int | None = None,
    default_iterations: int = ITERATIONS,
) -> str:
    n = iters if iters is not None else default_iterations
    dk = hashlib.pbkdf2_hmac("sha256", pw.encode("utf-8"), b"", n)
    return dk.hex()


def create_account(
    username: str,
    password: str,
    accounts: dict | None = None,
    accounts_file: str = ACCOUNTS_FILE,
    log_file: str = LOG_FILE,
    iterations: int = ITERATIONS,
) -> tuple[bool, str]:
    if accounts is None:
        accounts = _load_accounts(accounts_file)

    username = username.strip()
    if not username:
        _log("create_account_FAIL", username, "Empty username", log_file)
        return False, "Username cannot be empty."
    if username in accounts:
        _log("create_account_FAIL", username, "Already exists", log_file)
        return False, "Account already exists."

    ok, msg = valid_password(password)
    if not ok:
        _log("create_account_FAIL", username, msg, log_file)
        return False, msg

    hash_hex = _hash(password, default_iterations=iterations)
    accounts[username] = {
        "hash": hash_hex,
        "iterations": iterations,
        "failed": 0,
        "locked": False,
        "created_at": _now(),
    }
    _save_accounts(accounts, accounts_file)
    _log("create_account_OK", username, "Created", log_file)
    return True, "Account Created."


def login(
    username: str,
    password: str,
    accounts: dict | None = None,
    accounts_file: str = ACCOUNTS_FILE,
    log_file: str = LOG_FILE,
    iterations: int = ITERATIONS,
    max_attempts: int = MAX_ATTEMPTS,
) -> tuple[bool, str]:
    if accounts is None:
        accounts = _load_accounts(accounts_file)

    username = username.strip()
    acc = accounts.get(username)
    if not acc:
        _log("LOGIN_FAIL", username, "Unknown user", log_file)
        return False, "Invalid username or password."
    if acc.get("locked"):
        _log("LOGIN_LOCKED", username, "Account locked", log_file)
        return False, "Account is locked."

    candidate = _hash(password, acc.get("iterations", iterations), iterations)
    if hmac.compare_digest(candidate, acc["hash"]):
        acc["failed"] = 0
        _save_accounts(accounts, accounts_file)
        _log("LOGIN_OK", username, "Authenticated", log_file)
        return True, "Login successful."

    acc["failed"] = acc.get("failed", 0) + 1
    if acc["failed"] >= max_attempts:
        acc["locked"] = True
        _save_accounts(accounts, accounts_file)
        _log("ACCOUNT_LOCKED", username, f"Failed {acc['failed']} times", log_file)
        return False, "Invalid password. Account is now locked."

    _save_accounts(accounts, accounts_file)
    left = max_attempts - acc["failed"]
    _log("LOGIN_FAIL", username, f"Attempt {acc['failed']}/{max_attempts}", log_file)
    return False, f"Invalid password. {left} attempt(s) left."


def _investigate_evidence(log_path: str = ATTACK_LOG_FILE, report_file: str = REPORT_FILE) -> str:
    entries, tried_accounts, successes, sources = [], [], [], []
    try:
        with open(log_path, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue

                try:
                    rec = json.loads(line)
                    entries.append(rec)

                    user = str(rec.get("user", "")).strip()
                    if user and user not in tried_accounts:
                        tried_accounts.append(user)

                    for k in ("attacker", "ip", "source", "src", "actor"):
                        if rec.get(k) and f"{k}={rec[k]}" not in sources:
                            sources.append(f"{k}={rec[k]}")

                    ev = str(rec.get("event", "")).upper()
                    det = str(rec.get("detail", "")).lower()
                    is_success = ev in {"LOGIN_OK", "AUTH_OK", "LOGIN_SUCCESS", "SUCCESS"} or (
                        "fail" not in ev and det == "authenticated"
                    )
                    if is_success:
                        successes.append((str(rec.get("time", "UNKNOWN")), user or "<unknown>", ev, det))

                except json.JSONDecodeError:
                    # دعم السطور النصية العادية مثل: HH:MM:SS STATUS user=NAME ip=IP
                    entries.append({"raw": line})
                    parts = line.split()
                    if len(parts) >= 4:
                        time_str = parts[0]
                        status = parts[1].upper()
                        user = parts[2].replace("user=", "").strip()
                        ip = parts[3].replace("ip=", "").strip()

                        if user and user not in tried_accounts:
                            tried_accounts.append(user)
                        if ip and f"ip={ip}" not in sources:
                            sources.append(f"ip={ip}")
                        if status == "SUCCESS":
                            successes.append((time_str, user or "<unknown>", status, line))

    except FileNotFoundError:
        report = f"OFFICIAL CASE REPORT\nEvidence: {log_path}\nError: Log file not found.\n"
        with open(report_file, "w", encoding="utf-8") as out:
            out.write(report)
        return report

    attacker = ", ".join(sources) if sources else f"Unidentified source across {len(entries)} log event(s)"
    accounts_str = ", ".join(tried_accounts) if tried_accounts else "None"
    if successes:
        entry_str = "YES — " + ", ".join(f"{t} (user: {u})" for t, u, _, _ in successes)
    else:
        entry_str = "NO"

    report = "\n".join([
        "OFFICIAL CASE REPORT",
        f"Evidence: {log_path}",
        f"Who is the attacker? {attacker}",
        f"Which accounts did they try? {accounts_str}",
        f"Did they get in, and when? {entry_str}",
    ]) + "\n"

    with open(report_file, "w", encoding="utf-8") as out:
        out.write(report)
    return report


def main() -> None:
    accounts = _load_accounts()
    print("=== SecureLogin ===")
    while True:
        print("\n1. create account\n2. Login\n3. Investigate a log file\n4. Quit")
        choice = input("Choose: ").strip()
        if choice == "1":
            u = input("Enter your username: ").strip()
            p = input("Password: ")
            _, msg = create_account(u, p, accounts)
            print(msg)
        elif choice == "2":
            u = input("Enter your username: ").strip()
            p = input("Password: ")
            _, msg = login(u, p, accounts)
            print(msg)
        elif choice == "3":
            custom_path = input(f"Log file path (press Enter for '{ATTACK_LOG_FILE}'): ").strip()
            target_log = custom_path if custom_path else ATTACK_LOG_FILE
            report = _investigate_evidence(target_log, REPORT_FILE)
            print("\n" + report)
            print(f"تم حفظ التقرير في {REPORT_FILE}")
        elif choice == "4":
            print("bye!")
            break
        else:
            print("Unknown choice.")


if __name__ == "__main__":
    main()
