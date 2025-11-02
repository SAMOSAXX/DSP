# === setup_db.py ===
"""
Creates employee_data.db with tables and sample data.
Also makes a backup copy employee_data.db.orig and writes dump.sql for evidence.
Run: python setup_db.py
"""
import sqlite3
import shutil
import os

DB = 'employee_data.db'

def setup():
    if os.path.exists(DB):
        os.remove(DB)
    conn = sqlite3.connect(DB)
    cur = conn.cursor()
    cur.executescript('''
    CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT UNIQUE,
        role TEXT
    );
    CREATE TABLE IF NOT EXISTS credentials (
        user_id INTEGER PRIMARY KEY,
        password TEXT
    );
    CREATE TABLE IF NOT EXISTS employee_profile (
        emp_id INTEGER PRIMARY KEY AUTOINCREMENT,
        name TEXT,
        salary REAL,
        city TEXT,
        user_id INTEGER
    );
    ''')
    # remove any existing rows
    cur.executescript('DELETE FROM credentials; DELETE FROM users; DELETE FROM employee_profile;')

    # Insert sample rows (plaintext passwords for the vulnerable app)
    cur.execute("INSERT INTO users (username, role) VALUES (?,?)", ('admin','admin'))
    cur.execute("INSERT INTO users (username, role) VALUES (?,?)", ('bob','employee'))
    cur.execute("INSERT INTO users (username, role) VALUES (?,?)", ('alice','employee'))

    # credentials: user_id corresponds to users.id (1,2,3)
    cur.execute("INSERT INTO credentials (user_id, password) VALUES (?,?)", (1, 'adminpass'))
    cur.execute("INSERT INTO credentials (user_id, password) VALUES (?,?)", (2, 'bobpass'))
    cur.execute("INSERT INTO credentials (user_id, password) VALUES (?,?)", (3, 'alicepass'))

    cur.execute("INSERT INTO employee_profile (name, salary, city, user_id) VALUES (?,?,?,?)", ('Admin User',100000,'CityA',1))
    cur.execute("INSERT INTO employee_profile (name, salary, city, user_id) VALUES (?,?,?,?)", ('Bob',50000,'CityB',2))
    cur.execute("INSERT INTO employee_profile (name, salary, city, user_id) VALUES (?,?,?,?)", ('Alice',55000,'CityC',3))

    conn.commit()

    # Print schema and rows for screenshots
    print('\n=== SCHEMA: sqlite_master rows for tables ===')
    cur.execute("SELECT name, sql FROM sqlite_master WHERE type='table'")
    for r in cur.fetchall():
        print(r[0], ':', r[1])

    print('\n=== users ===')
    cur.execute('SELECT * FROM users')
    for r in cur.fetchall():
        print(r)

    print('\n=== credentials ===')
    cur.execute('SELECT * FROM credentials')
    for r in cur.fetchall():
        print(r)

    print('\n=== employee_profile ===')
    cur.execute('SELECT * FROM employee_profile')
    for r in cur.fetchall():
        print(r)

    conn.close()

    # backup the DB file
    shutil.copyfile(DB, DB + '.orig')

    # write a SQL dump for submission
    conn = sqlite3.connect(DB)
    with open('dump.sql', 'w', encoding='utf-8') as f:
        for line in conn.iterdump():
            f.write('%s\n' % line)
    conn.close()
    print('\nCreated backup employee_data.db.orig and dump.sql')

if __name__ == '__main__':
    setup()


