"""Task 6: local authentication state model with symbolic labels."""
import csv, itertools

GENERIC = (401, "Invalid username or password")

class Auth:
    def __init__(self):
        self.sessions = {}   # label -> account or None (anonymous)
        self.tokens = {}     # label -> dict(account, expires, used)
        self._n = itertools.count(1)

    def login(self, old, account, ok):
        if not ok:
            return GENERIC
        self.sessions.pop(old, None)
        new = f"S_NEW{next(self._n)}"
        self.sessions[new] = account
        return new

    def logout(self, session):
        self.sessions.pop(session, None)

    def valid(self, session):
        return session in self.sessions

    def recover(self, token, account, now):
        t = self.tokens.get(token)
        if not t or t["used"] or t["account"] != account or now >= t["expires"]:
            return False
        t["used"] = True
        return True

if __name__ == "__main__":
    out = []
    def rec(cid, expected, actual, meets):
        out.append([cid, expected, actual, meets])

    a = Auth(); a.sessions["S0"] = None
    new = a.login("S0", "Alice", True)
    assert new != "S0" and a.valid(new) and not a.valid("S0")
    rec("A01", "fresh session; S0 invalid", f"new={new}; S0 valid={a.valid('S0')}", "no")

    a = Auth(); a.sessions["S1"] = "Alice"; a.logout("S1")
    assert not a.valid("S1")
    rec("A02", "S1 invalid", f"S1 valid={a.valid('S1')}", "no")

    a = Auth(); a.tokens["R1"] = dict(account="Alice", expires=20, used=False)
    for cid, now, want, meets in (("A03", 10, True, "yes"), ("A04", 11, False, "no")):
        got = a.recover("R1", "Alice", now); assert got == want
        rec(cid, "accept; mark used" if want else "reject reused token",
            f"accepted={got}; used={a.tokens['R1']['used']}", meets)

    a = Auth(); a.tokens["R2"] = dict(account="Alice", expires=20, used=False)
    got = a.recover("R2", "Alice", 21); assert not got
    rec("A05", "reject expired token", f"accepted={got}; used={a.tokens['R2']['used']}", "no")

    a = Auth()
    known, unknown = a.login("x", "Alice", False), a.login("y", "Nobody", False)
    assert known == unknown == GENERIC
    rec("A06", "same generic 401 for both", f"known={known}; unknown={unknown}", "yes")

    with open("auth_results.csv", "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["case_id","expected","actual_local_result","observation_meets_policy"]); w.writerows(out)
    for r in out: print(*r, sep=" | ")
