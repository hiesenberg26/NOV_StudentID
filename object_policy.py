"""Task 4: pure object access policy. Deny by default."""
import csv

def can_view(actor, invoice):
    if not actor or not invoice:
        return False
    tenant = actor.get("tenant")
    if not tenant or tenant != invoice.get("tenant"):
        return False
    if actor.get("role") == "manager":
        return True
    if actor.get("role") == "user":
        return bool(actor.get("name")) and actor["name"] == invoice.get("owner")
    return False

A = {n: {"name": n, "role": r, "tenant": t} for n, r, t in [
    ("Alice", "user", "A"), ("Bob", "user", "A"), ("Cara", "manager", "A"),
    ("Dana", "manager", "B"), ("Guest", "anonymous", None)]}
I = {"I501": {"owner": "Alice", "tenant": "A"}, "I502": {"owner": "Bob", "tenant": "A"},
     "I601": {"owner": "Dana", "tenant": "B"}}
CASES = [("O01","Alice","I501","allow","allow"), ("O02","Alice","I502","allow","deny"),
         ("O03","Cara","I502","allow","allow"), ("O04","Cara","I601","deny","deny"),
         ("O05","Guest","I501","deny","deny"), ("O06","Dana","I501","deny","deny")]

if __name__ == "__main__":
    with open("object_policy_results.csv", "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["case_id","observed","expected","actual","comparison"])
        for cid, a, i, observed, expected in CASES:
            actual = "allow" if can_view(A[a], I[i]) else "deny"
            assert actual == expected, cid
            row = [cid, observed, expected, actual, "observation matches policy" if observed == actual else "OBSERVATION VIOLATES POLICY"]
            w.writerow(row); print(*row, sep=" | ")
