import sqlalchemy


def positives(cur, user_id, name, order):
    # ruleid: APP-SQLI-001.python
    cur.execute(f"SELECT * FROM users WHERE id = {user_id}")
    # ruleid: APP-SQLI-001.python
    cur.execute("SELECT * FROM users WHERE name = '%s'" % name)
    # ruleid: APP-SQLI-001.python
    cur.execute("SELECT * FROM users ORDER BY " + order)
    query = "DELETE FROM users WHERE id = {}".format(user_id)
    # ruleid: APP-SQLI-001.python
    cur.execute(query)


def text_positive(conn, name):
    # ruleid: APP-SQLI-001.python-text
    return conn.execute(sqlalchemy.text(f"SELECT * FROM t WHERE n = '{name}'"))


def negatives(cur, user_id, conn, name):
    # ok: APP-SQLI-001.python
    cur.execute("SELECT * FROM users WHERE id = %s", (user_id,))
    # ok: APP-SQLI-001.python
    cur.execute("SELECT count(*) FROM users")
    # ok: APP-SQLI-001.python-text
    conn.execute(sqlalchemy.text("SELECT * FROM t WHERE n = :n"), {"n": name})
    # ok: APP-SQLI-001.python
    print(f"user {user_id}")
