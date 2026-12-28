# sqlmap evidence review

| ID | Supported conclusion | Uncertainty | Defensive follow up |
|---|---|---|---|
| S01 products?id=12 | A scanner signal, plus a code review finding that id is concatenated into the query (unsafe construction). | Injection is not independently confirmed. Variable baseline latency makes timing signals unreliable. | Parameterize and validate id, review similar queries, use a least privilege database account, then verify in an authorized test environment. |
| S02 search?q=notebook | Inconclusive. Every request returned 401. | The search logic was never tested with an authenticated baseline. This neither shows nor rules out injection. | Review the query code. If retesting is authorized, first establish an approved authenticated baseline. |
| S03 legacy?id=2 | Inconclusive. Every request returned 404 and no handler was reached. | Route may be removed, moved or environment specific. This does not show that it is safe. | Check routing configuration and source; remove dead code or review the handler if it exists elsewhere. |

## Unsafe construction
The id value from the request is joined into the SQL text, so input can change the meaning of the query.

## Parameterized replacement
SQL template: `SELECT id, name FROM products WHERE id = ?`

Separately bound input: `(int(raw_id),)` after validation. Code and both acceptance checks are in product_query.py; output is in run_output.txt.
