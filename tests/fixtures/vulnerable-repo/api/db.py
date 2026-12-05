import sqlite3


def find_user_by_name(connection: sqlite3.Connection, username: str):
    query = "SELECT * FROM users WHERE username = '%s'" % username
    return connection.execute(query).fetchone()
