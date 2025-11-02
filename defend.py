# fixed_app.py
import sqlite3
import hashlib
import os
import logging

DB = 'employee_data.db'
LOG = 'app.log'

logging.basicConfig(filename=LOG, level=logging.INFO, format='%(asctime)s %(levelname)s %(message)s')

SALT = 'psg_salt_2025'  # simple salt for demo purposes

def hash_password(pw: str) -> str:
    return hashlib.sha256((pw + SALT).encode('utf-8')).hexdigest()

def safe_query(sql, params=(), fetch=False):
    conn = sqlite3.connect(DB)
    cur = conn.cursor()
    try:
        cur.execute(sql, params)
        if fetch:
            rows = cur.fetchall()
        else:
            rows = []
        conn.commit()
    except Exception as e:
        logging.exception('DB error')
        print('A database error occurred (logged).')
        rows = []
    conn.close()
    return rows

def ensure_passwords_hashed():
    # convert any short/plaintext passwords to hashed form
    conn = sqlite3.connect(DB)
    cur = conn.cursor()
    cur.execute('SELECT user_id, password FROM credentials')
    rows = cur.fetchall()
    updated = False
    for user_id, pw in rows:
        if pw is None:
            continue
        if len(pw) != 64:
            newh = hash_password(pw)
            cur.execute('UPDATE credentials SET password = ? WHERE user_id = ?', (newh, user_id))
            updated = True
    if updated:
        conn.commit()
        print('Converted plaintext passwords to hashed form for fixed app.')
    conn.close()

CURRENT_USER = None

def login_safe():
    global CURRENT_USER
    if CURRENT_USER:
        print('Already logged in as:', CURRENT_USER[1])
        return CURRENT_USER
    user = input('username: ')
    pwd = input('password: ')
    hashed = hash_password(pwd)
    sql = 'SELECT u.id, u.username, u.role FROM users u JOIN credentials c ON u.id=c.user_id WHERE u.username = ? AND c.password = ?'
    rows = safe_query(sql, (user, hashed), fetch=True)
    if rows:
        print('Login successful (safe):', rows[0])
        CURRENT_USER = rows[0]
        return rows[0]
    else:
        print('Login failed (safe)')
        return None

def logout_safe():
    global CURRENT_USER
    if CURRENT_USER:
        print('Logging out', CURRENT_USER[1])
    else:
        print('No user logged in.')
    CURRENT_USER = None

def view_profile_safe():
    if not CURRENT_USER:
        print('Please login first')
        return
    uid = CURRENT_USER[0]
    sql = 'SELECT * FROM employee_profile WHERE user_id = ?'
    rows = safe_query(sql, (uid,), fetch=True)
    for r in rows:
        print(r)

def update_salary_safe():
    if not CURRENT_USER:
        print('Please login first')
        return
    actor_role = CURRENT_USER[2]
    target = input('target username (admin can target any; employees may only update their own): ')
    new_salary = input('new salary: ')
    # Enforce authorization: only admin can change others
    if actor_role != 'admin' and target != CURRENT_USER[1]:
        print('Authorization error: employees may not change other users salary.')
        return
    sql = 'UPDATE employee_profile SET salary = ? WHERE user_id = (SELECT id FROM users WHERE username = ?)'
    safe_query(sql, (new_salary, target))
    print('Safe update attempted. Verify with view or SELECT queries.')

def change_password_safe():
    if not CURRENT_USER:
        print('Please login first')
        return
    actor_role = CURRENT_USER[2]
    target = input('target username (admin can target any; employees may only change their own): ')
    new_password = input('new password: ')
    if actor_role != 'admin' and target != CURRENT_USER[1]:
        print('Authorization error: employees may not change other users password.')
        return
    newh = hash_password(new_password)
    sql = 'UPDATE credentials SET password = ? WHERE user_id = (SELECT id FROM users WHERE username = ?)'
    safe_query(sql, (newh, target))
    print('Safe password change attempted.')

MENU_SAFE = {
    '1': ('Login (safe)', login_safe),
    '2': ('Logout (safe)', logout_safe),
    '3': ('View my profile (safe)', view_profile_safe),
    '4': ('Update salary (safe)', update_salary_safe),
    '5': ('Change password (safe)', change_password_safe),
    '6': ('Exit', None)
}

def print_menu_safe():
    print('\n--- Fixed App Menu ---')
    if CURRENT_USER:
        print('Logged in as: {} ({})'.format(CURRENT_USER[1], CURRENT_USER[2]))
    else:
        print('Not logged in.')
    for k,v in MENU_SAFE.items():
        print(k,')', v[0])

if __name__ == '__main__':
    if not os.path.exists(DB):
        print('Database file not found. Run setup_db.py first.')
        raise SystemExit(1)
    ensure_passwords_hashed()
    while True:
        print_menu_safe()
        ch = input('choice: ').strip()
        if ch == '6' or ch == '':
            print('Exiting.')
            break
        action = MENU_SAFE.get(ch)
        if action:
            action[1]()
        else:
            print('invalid choice')
