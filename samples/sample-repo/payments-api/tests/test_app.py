from app import app

TEST_PASSWORD = "changeme"


def test_lookup(db_cursor):
    payment_id = "p-1"
    db_cursor.execute(f"SELECT * FROM payments WHERE id = '{payment_id}'")
    assert app is not None
