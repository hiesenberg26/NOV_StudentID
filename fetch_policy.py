"""Task 5: pure fetch approval policy. No DNS or HTTP. Fails closed."""
import csv

RULES = [("scheme", "https"), ("hostname", "assets.mercury.test"), ("port", 443),
         ("address_class", "public"), ("redirect", "none")]

def approve_fetch(metadata):
    """Return (approved, reason)."""
    if not isinstance(metadata, dict):
        return False, "metadata missing"
    bad = []
    for key, required in RULES:
        value = metadata.get(key)
        if value is None:
            bad.append(f"{key} missing")
        elif type(value) is not type(required) or value != required:
            bad.append(f"{key} not allowed: {value}")
    return not bad, "; ".join(bad)

def m(s, h, p, a, r):
    return {"scheme": s, "hostname": h, "port": p, "address_class": a, "redirect": r}

H = "assets.mercury.test"
CASES = [("F01", m("https",H,443,"public","none"), "approve"),
         ("F02", m("http",H,80,"public","none"), "deny"),
         ("F03", m("https","other.invalid",443,"public","none"), "deny"),
         ("F04", m("https",H,443,"private","none"), "deny"),
         ("F05", m("https",H,443,"public","present"), "deny"),
         ("F06", m("https",H,8443,"public","none"), "deny"),
         ("T_MISSING", None, "deny"),
         ("T_UNKNOWN_CLASS", m("https",H,443,"mystery","none"), "deny")]

if __name__ == "__main__":
    with open("fetch_policy_results.csv", "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["case_id","expected","actual","rejection_reason"])
        for cid, meta, expected in CASES:
            ok, reason = approve_fetch(meta)
            actual = "approve" if ok else "deny"
            assert actual == expected, cid
            w.writerow([cid, expected, actual, reason]); print(cid, expected, actual, reason, sep=" | ")
