import sqlite3
import hashlib
import os
import logging
import streamlit as st

DB = 'employee_data.db'
LOG = 'app.log'

logging.basicConfig(filename=LOG, level=logging.INFO, format='%(asctime)s %(levelname)s %(message)s')

SALT = 'psg_salt_2025'  # simple salt for demo purposes

# Session state to keep track of the logged-in user
if 'CURRENT_USER' not in st.session_state:
    st.session_state.CURRENT_USER = None

# Helper functions for SQL queries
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
        st.error('A database error occurred (logged).')
        rows = []
    conn.close()
    return rows

# Hash password for safety
def hash_password(pw: str) -> str:
    return hashlib.sha256((pw + SALT).encode('utf-8')).hexdigest()

# Ensure passwords are hashed (for the defend version)
def ensure_passwords_hashed():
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
        st.info('Converted plaintext passwords to hashed form for fixed app.')
    conn.close()

# Safe login function (defended version)
def login_safe(username, password):
    if st.session_state.CURRENT_USER:
        st.success(f'Already logged in as: {st.session_state.CURRENT_USER[1]}')
        return st.session_state.CURRENT_USER
    hashed = hash_password(password)
    sql = 'SELECT u.id, u.username, u.role FROM users u JOIN credentials c ON u.id=c.user_id WHERE u.username = ? AND c.password = ?'
    rows = safe_query(sql, (username, hashed), fetch=True)
    if rows:
        st.session_state.CURRENT_USER = rows[0]
        st.success(f"Login successful (safe): {st.session_state.CURRENT_USER[1]} ({st.session_state.CURRENT_USER[2]})")
        return rows[0]
    else:
        st.error("Login failed (safe)")
        return None

# Logout function
def logout_safe():
    if st.session_state.CURRENT_USER:
        st.success(f'Logging out {st.session_state.CURRENT_USER[1]}')
    else:
        st.warning('No user logged in.')
    st.session_state.CURRENT_USER = None

# View profile function
def view_profile_safe():
    if not st.session_state.CURRENT_USER:
        st.warning('Please login first')
        return
    uid = st.session_state.CURRENT_USER[0]
    sql = 'SELECT * FROM employee_profile WHERE user_id = ?'
    rows = safe_query(sql, (uid,), fetch=True)
    if rows:
        for r in rows:
            st.write(r)
    else:
        st.warning('No profile data found.')

# Raw SELECT query function
def raw_select(query_input):
    if not query_input.strip().lower().startswith('select'):
        st.warning('Only SELECT allowed here for safety')
        return
    rows = safe_query(query_input, fetch=True)  # Use fetch=True to return the results
    if rows:
        for r in rows:
            st.write(r)
    else:
        st.warning('No results found for the query.')

# Update salary function
def update_salary_safe(target, new_salary):
    if not st.session_state.CURRENT_USER:
        st.warning('Please login first')
        return
    actor_role = st.session_state.CURRENT_USER[2]
    if actor_role != 'admin' and target != st.session_state.CURRENT_USER[1]:
        st.error('Authorization error: employees may not change other users salary.')
        return
    sql = 'UPDATE employee_profile SET salary = ? WHERE user_id = (SELECT id FROM users WHERE username = ?)'
    safe_query(sql, (new_salary, target))
    st.success('Safe update attempted. Verify with view or SELECT queries.')

# Change password function
def change_password_safe(target, new_password):
    if not st.session_state.CURRENT_USER:
        st.warning('Please login first')
        return
    newh = hash_password(new_password)
    actor_role = st.session_state.CURRENT_USER[2]
    if actor_role != 'admin' and target != st.session_state.CURRENT_USER[1]:
        st.error('Authorization error: employees may not change other users password.')
        return
    sql = 'UPDATE credentials SET password = ? WHERE user_id = (SELECT id FROM users WHERE username = ?)'
    safe_query(sql, (newh, target))
    st.success('Safe password change attempted.')

# Streamlit UI
st.title("Employee Profile Management - Safe Version")

# Sidebar navigation
menu = ["Login", "Logout", "View Profile", "Update Salary", "Change Password", "Run Arbitrary SELECT","Exit"]
choice = st.sidebar.selectbox("Choose an option", menu)

if choice == "Login":
    st.header("Login")
    username = st.text_input("Username")
    password = st.text_input("Password", type="password")
    if st.button("Login"):
        login_safe(username, password)

elif choice == "Logout":
    st.header("Logout")
    if st.session_state.CURRENT_USER:
        logout_safe()
    else:
        st.warning("You are not logged in!")

elif choice == "View Profile":
    st.header("View Profile")
    view_profile_safe()

elif choice == "Update Salary":
    st.header("Update Salary")
    if st.session_state.CURRENT_USER:
        target = st.text_input("Target Username (only admin can change others)")
        new_salary = st.number_input("New Salary", min_value=0)
        if st.button("Update Salary"):
            update_salary_safe(target, new_salary)
    else:
        st.warning("Please login first")

elif choice == "Change Password":
    st.header("Change Password")
    if st.session_state.CURRENT_USER:
        target = st.text_input("Target Username (only admin can change others)")
        new_password = st.text_input("New Password", type="password")
        if st.button("Change Password"):
            change_password_safe(target, new_password)
    else:
        st.warning("Please login first")

elif choice == "Run Arbitrary SELECT":
    st.header("Run Arbitrary SELECT")
    query_input = st.text_area("Enter a SELECT query")
    if st.button("Run Query"):
        raw_select(query_input)
        
elif choice == "Exit":
    st.info("You have exited the app.")

# Ensure passwords are hashed when app starts
ensure_passwords_hashed()
