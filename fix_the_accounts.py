EVENTS = [
    ("sara", "OK"),
    ("admin", "FAILED"),
    ("root", "FAILED"),
    ("admin", "FAILED"),
    ("sara", "FAILED"),
    ("admin", "OK"),
    ("omar", "OK"),
]


def count_failures(events):
    """Return a dictionary: user -> number of failed logins."""
    counts = {}
    for user, status in events:
        if status == "FAILED":
            counts[user] = counts.get(user, 0) + 1
    return counts


def locked_users(counts, limit=2):
    """Return a sorted list of users with at least limit failures."""
    locked = []
    for user, fail_count in counts.items():
        if fail_count >= limit:
            locked.append(user)
    return sorted(locked)


def all_users(events):
    """Return the set of every user in events."""
    users = set()
    for user, _ in events:
        users.add(user)
    return users


counts = count_failures(EVENTS)
for user in sorted(counts):
    print(f"{user}: {counts[user]} failed")

print("Locked:", ", ".join(locked_users(counts)))

users = all_users(EVENTS)
print("Users:", len(users))

never_failed = sorted(user for user in users if counts.get(user, 0) == 0)
print("Never failed:", ", ".join(never_failed))
