import getpass
from werkzeug.security import generate_password_hash

from db import get_db, init_db

init_db()

conn = get_db()
cobolt = conn.execute("SELECT id, is_admin FROM users WHERE username = ?", ("Cobolt",)).fetchone()

if cobolt is None:
    password = getpass.getpass("Set a password for the Cobolt account: ")
    conn.execute(
        "INSERT INTO users (username, password_hash, is_admin) VALUES (?, ?, 1)",
        ("Cobolt", generate_password_hash(password)),
    )
    conn.commit()
    print("Cobolt account created and marked as admin.")
elif not cobolt["is_admin"]:
    conn.execute("UPDATE users SET is_admin = 1 WHERE id = ?", (cobolt["id"],))
    conn.commit()
    print("Cobolt already existed — admin flag restored.")
else:
    print("Cobolt already exists and is admin. Nothing to do.")
conn.close()
