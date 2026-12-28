"""Tasks 1 and 2: merge, scope, de-duplicate and triage. Text processing only."""
import csv
from urllib.parse import urlsplit, urlunsplit, parse_qsl

SCOPE = {"app.mercury.test", "api.mercury.test"}
STATIC = (".js", ".png", ".css", ".jpg", ".svg", ".ico")
AUTH_PATHS = {"/login", "/logout", "/profile", "/password/reset"}

def write(name, rows):
    with open(name, "w", newline="") as f:
        w = csv.writer(f); w.writerows(rows)

def canonical(url):
    p = urlsplit(url)
    host = p.hostname
    if p.port and p.port != {"http": 80, "https": 443}[p.scheme]:
        host += f":{p.port}"
    return urlunsplit((p.scheme.lower(), host, p.path, p.query, ""))

merged, excluded, raw = {}, [], 0
for filename, tool in (("gau.txt", "gau"), ("katana.txt", "katana")):
    for line in open(filename):
        sid, url = line.split()
        raw += 1
        host = urlsplit(url).hostname
        if host not in SCOPE:
            excluded.append([sid, url, tool, f"hostname '{host}' is not an exact in-scope name"])
            continue
        r = merged.setdefault(canonical(url), {"url": url, "ids": [], "tools": []})
        r["ids"].append(sid)
        if tool not in r["tools"]:
            r["tools"].append(tool)

rows = [["original_url", "canonical_url", "hostname", "path", "parameter_names", "source_ids", "source_tool"]]
triage = [["canonical_url", "category", "labels", "matched_key_or_path", "limitation"]]
counts = {"SQL review": 0, "Object authorization": 0, "Server side fetch review": 0, "Authentication": 0}
static = labelled = 0
for c, r in merged.items():
    p = urlsplit(c)
    keys = [k for k, _ in parse_qsl(p.query, keep_blank_values=True)]
    rows.append([r["url"], c, p.hostname, p.path, ";".join(keys), ";".join(r["ids"]), ";".join(r["tools"])])
    if p.path.lower().endswith(STATIC):
        static += 1
        triage.append([c, "static asset", "", "", "Kept as inventory; the file contents were not reviewed."])
        continue
    hits = []
    for label, wanted in (("SQL review", {"id", "q"}),
                          ("Object authorization", {"id", "order_id", "invoice_id"}),
                          ("Server side fetch review", {"url", "uri", "callback"})):
        found = [k for k in keys if k in wanted]
        if found:
            hits.append((label, "key " + ",".join(found)))
    auth = []
    if p.path in AUTH_PATHS:
        auth.append("path " + p.path)
    if "token" in keys:
        auth.append("key token")
    if auth:
        hits.append(("Authentication", " and ".join(auth)))
    for label, _ in hits:
        counts[label] += 1
    labelled += bool(hits)
    triage.append([c, "review" if hits else "unlabelled", ";".join(h[0] for h in hits),
                   "; ".join(f"{h[0]}: {h[1]}" for h in hits),
                   "A name or path match only prompts review and does not confirm a vulnerability."])

write("merged_urls.csv", rows)
write("excluded_urls.csv", [["source_id", "url", "source_tool", "reason"]] + excluded)
write("triage.csv", triage)
table = [["measure", "count"], ["raw lines", raw], ["approved raw lines", raw - len(excluded)],
         ["excluded raw lines", len(excluded)], ["unique approved URLs", len(merged)],
         ["static asset URLs", static], ["labelled URLs", labelled],
         ["sum of category counts", sum(counts.values())]] + [[k, v] for k, v in counts.items()]
write("counts.csv", table)
for row in table: print(*row, sep=": ")
