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


def _now() :
    return datetime.now(timezone.utc).isoformat()


def _log(event: str, username: str, detail: str = "", log_file: str = LOG_FILE) -> None:
    record = {"time": _now(), "event": event, "user": username, "detail": detail}
    with open(log_file, "a", encoding="utf-8") as f:
        f.write(json.dumps(record) + "\n")


def _load_accounts(accounts_file: str = ACCOUNTS_FILE) :
    try:
        with open(accounts_file, "r", encoding="utf-8") as f:
            data = json.load(f)
            return data if isinstance(data, dict) else {}
    except (FileNotFoundError, json.JSONDecodeError):
        return {}


def _save_accounts(accounts: dict, accounts_file: str = ACCOUNTS_FILE) -> None:
    with open(accounts_file, "w", encoding="utf-8") as f:
        json.dump(accounts, f, indent=2)


def valid_password(pw: str) :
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
    iters: int = None,
    default_iterations: int = ITERATIONS,
) :
    n = iters if iters is not None else default_iterations
    dk = hashlib.pbkdf2_hmac("sha256", pw.encode("utf-8"), b"", n)
    return dk.hex()


def create_account(
    username: str,
    password: str,
    accounts: dict = None,
    accounts_file: str = ACCOUNTS_FILE,
    log_file: str = LOG_FILE,
    iterations: int = ITERATIONS,
) :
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
    accounts: dict  = None,
    accounts_file: str = ACCOUNTS_FILE,
    log_file: str = LOG_FILE,
    iterations: int = ITERATIONS,
    max_attempts: int = MAX_ATTEMPTS,
) :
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
        return True, f"welcome {username}"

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


def investigate():
    name = input("Log file name: ").strip()
    try:
        with open(name) as f:
            lines = [line.strip() for line in f if line.strip()]
    except OSError:
        print("File not found.")
        return

    events = []
    for line in lines:
        status = re.search(r"\b(FAILED|success)", line,re.I)
        user= re.search(r"user=([^\s,]+)",line)
        ip=re.search(r"\b\d{1,3}(\.\d{1,3}){3}\b",line)
        if status:
            events.append((
                line,
                status.group(1).upper(),
                user.group(1) if user else None,
                ip.group(0) if ip else None,
            ))

    failed = 0
    by_ip = {}
    for line, status, user, ip in events:
        if status == "FAILED":
            failed += 1
            if ip:
                by_ip[ip] = by_ip.get(ip, 0) + 1

    ranked = sorted(by_ip.items(), key=lambda item: item[1], reverse=True)
    attacker = ranked[0][0] if ranked else None

    targeted = []
    breach = None
    breached_user = None
    for line, status, user, ip in events:
        if attacker is None or ip != attacker:
            continue
        if user and user not in targeted:
            targeted.append(user)
        if status == "SUCCESS" and breach is None:
            breach = line
            breached_user = user

    bar = "=" * 42
    report = [
        bar,
        "      CASE REPORT  -  SecureLogin",
        bar,
        f"{'Evidence file:':<20}{name}",
        f"{'Lines in the log:':<20}{len(lines)}",
        f"{'Failed attempts:':<20}{failed}",
        "",
        "Failed attempts by ip:",
    ]
    for ip, count in ranked:
        report.append(f"   {ip:<12}{count}")

    report += [
        "",
        f"{'Attacker ip:':<20}{attacker or 'none'}",
        f"{'Accounts targeted:':<20}{', '.join(targeted) or 'none'}",
        f"{'BREACH:':<20}{breach or 'none'}",
        "",
    ]

    if attacker is None:
        report += ["VERDICT: No attacker ip found.", "ACTION:  none."]
    elif breach:
        report += [
            f"VERDICT: The attacker broke into the account {breached_user}.",
            f"ACTION:  Block {attacker} and change the password of {breached_user}.",
        ]
    else:
        report += [
            "VERDICT: The attack failed. No account was broken.",
            f"ACTION:  Block {attacker}.",
        ]
    report.append(bar)

    text = "\n".join(report)
    print(text)
    with open("report.txt", "w") as f:
        f.write(text + "\n")
    print("Report saved to report.txt")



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
            investigate()
        elif choice == "4":
            print("bye!")
            break
        else:
            print("Unknown choice.")


if __name__ == "__main__":
    main()

