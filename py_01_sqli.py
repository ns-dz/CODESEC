def lookup_user(cur, username):
    query = f"SELECT id, role FROM users WHERE username = '{username}'"
    cur.execute(query)
