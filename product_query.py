"""Task 3: parameterized product lookup, checked against a local in-memory database."""
import re, sqlite3

SQL = "SELECT id, name FROM products WHERE id = ?"

def get_product(db, raw_id):
    if not isinstance(raw_id, str) or not re.fullmatch(r"[1-9][0-9]{0,8}", raw_id):
        raise ValueError("id must be a positive integer")
    return db.execute(SQL, (int(raw_id),)).fetchone()

if __name__ == "__main__":
    db = sqlite3.connect(":memory:")
    db.execute("CREATE TABLE products (id INTEGER PRIMARY KEY, name TEXT)")
    db.execute("INSERT INTO products VALUES (12, 'notebook')")
    row = get_product(db, "12")
    assert row == (12, "notebook")
    print("CHECK 1 valid id '12': PASS, returned", row)
    try:
        get_product(db, "abc")
    except ValueError as e:
        print("CHECK 2 invalid id 'abc': PASS, rejected before query:", e)
    else:
        raise SystemExit("CHECK 2 FAILED")
