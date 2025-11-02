# vuln_app.py
import sqlite3

DB = 'employee_data.db'

def query(sql):
    print('\n[Running SQL:]', sql)
    conn = sqlite3.connect(DB)
    cur = conn.cursor()
    try:
        cur.execute(sql)
        rows = cur.fetchall()
        conn.commit()
    except Exception as e:
        print('ERROR:', e)
        rows = []
    conn.close()
    return rows

CURRENT_USER = None  # tuple (id, username, role)

def login():
    global CURRENT_USER
    if CURRENT_USER:
        print('Already logged in as:', CURRENT_USER[1])
        return CURRENT_USER
    user = input('username: ')
    pwd = input('password: ')
    # VULNERABLE: direct concatenation (intentional for demo)
    sql = "SELECT u.id, u.username, u.role FROM users u JOIN credentials c ON u.id=c.user_id WHERE u.username = '{}' AND c.password = '{}'".format(user, pwd)
    rows = query(sql)
    if rows:
        print('Login successful:', rows[0])
        CURRENT_USER = rows[0]
        return rows[0]
    else:
        print('Login failed')
        return None

def logout():
    global CURRENT_USER
    if CURRENT_USER:
        print('Logging out', CURRENT_USER[1])
    else:
        print('No user logged in.')
    CURRENT_USER = None

def view_profile():
    if not CURRENT_USER:
        print('Please login first')
        return
    uid = CURRENT_USER[0]
    sql = "SELECT * FROM employee_profile WHERE user_id = {}".format(uid)
    rows = query(sql)
    for r in rows:
        print(r)

def update_salary():
    if not CURRENT_USER:
        print('Please login first')
        return
    actor_role = CURRENT_USER[2]
    target = input('target username :')
    new_salary = input('new salary: ')
    # VULNERABLE: concatenation kept for demo (allows SQLi in inputs)
    sql = "UPDATE employee_profile SET salary = {} WHERE user_id = (SELECT id FROM users WHERE username = '{}')".format(new_salary, target)
    query(sql)
    print('Update attempted. Verify with view or SELECT queries.')

def change_password():
    if not CURRENT_USER:
        print('Please login first')
        return
    actor_role = CURRENT_USER[2]
    target = input('target username (admin can target any; employees should enter their own username): ')
    new_password = input('new password: ')
    # VULNERABLE: concatenation kept for demo (allows SQLi via new_password)
    sql = "UPDATE credentials SET password = '{}' WHERE user_id = (SELECT id FROM users WHERE username = '{}')".format(new_password, target)
    query(sql)
    print('Password change attempted.')

def raw_select():
    # helper to run arbitrary SELECT to display results (for evidence)
    q = input('Enter an arbitrary SELECT to run and display: ')
    if not q.strip().lower().startswith('select'):
        print('Only SELECT allowed here for safety')
        return
    rows = query(q)
    for r in rows:
        print(r)

MENU = {
    '1': ('Login', login),
    '2': ('Logout', logout),
    '3': ('View my profile', view_profile),
    '4': ('Update salary (vulnerable)', update_salary),
    '5': ('Change password (vulnerable)', change_password),
    '6': ('Run arbitrary SELECT (for evidence)', raw_select),
    '7': ('Exit', None)
}

def print_menu():
    print('\n--- Vulnerable App Menu ---')
    if CURRENT_USER:
        print('Logged in as: {} ({})'.format(CURRENT_USER[1], CURRENT_USER[2]))
    else:
        print('Not logged in.')
    for k,v in MENU.items():
        print(k,')', v[0])

if __name__ == '__main__':
    # basic loop: stay until explicit exit
    while True:
        print_menu()
        ch = input('choice: ').strip()
        if ch == '7' or ch == '':
            print('Exiting.')
            break
        action = MENU.get(ch)
        if action:
            action[1]()
        else:
            print('invalid choice')
