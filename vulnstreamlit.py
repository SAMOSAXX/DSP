import sqlite3
import streamlit as st

DB = 'employee_data.db'

# Initialize session state for user persistence
if 'CURRENT_USER' not in st.session_state:
    st.session_state.CURRENT_USER = None

# Function to execute SQL queries
def query(sql):
    conn = sqlite3.connect(DB)
    cur = conn.cursor()
    try:
        cur.execute(sql)
        rows = cur.fetchall()
        conn.commit()
    except Exception as e:
        st.error(f"ERROR: {e}")
        rows = []
    conn.close()
    return rows

# Function for login
def login(user, pwd):
    if st.session_state.CURRENT_USER:
        st.success(f'Already logged in as: {st.session_state.CURRENT_USER[1]}')
        return st.session_state.CURRENT_USER
    sql = f"SELECT u.id, u.username, u.role FROM users u JOIN credentials c ON u.id=c.user_id WHERE u.username = '{user}' AND c.password = '{pwd}'"
    rows = query(sql)
    if rows:
        st.session_state.CURRENT_USER = rows[0]
        st.success(f"Login successful: {st.session_state.CURRENT_USER[1]} ({st.session_state.CURRENT_USER[2]})")
        return rows[0]
    else:
        st.error("Login failed")
        return None

# Function for logout
def logout():
    if st.session_state.CURRENT_USER:
        st.success(f'Logging out {st.session_state.CURRENT_USER[1]}')
    else:
        st.warning('No user logged in.')
    st.session_state.CURRENT_USER = None

# Function to view profile
def view_profile():
    if not st.session_state.CURRENT_USER:
        st.warning("Please login first")
        return
    uid = st.session_state.CURRENT_USER[0]
    sql = f"SELECT * FROM employee_profile WHERE user_id = {uid}"
    rows = query(sql)
    if rows:
        for r in rows:
            st.write(r)
    else:
        st.warning('No profile data found.')

# Function to update salary
def update_salary(target, new_salary):
    if not st.session_state.CURRENT_USER:
        st.warning('Please login first')
        return
    actor_role = st.session_state.CURRENT_USER[2]
    sql = f"UPDATE employee_profile SET salary = {new_salary} WHERE user_id = (SELECT id FROM users WHERE username = '{target}')"
    query(sql)
    st.success('Update attempted. Verify with view or SELECT queries.')

# Function to change password
def change_password(target, new_password):
    if not st.session_state.CURRENT_USER:
        st.warning('Please login first')
        return
    sql = f"UPDATE credentials SET password = '{new_password}' WHERE user_id = (SELECT id FROM users WHERE username = '{target}')"
    query(sql)
    st.success('Password change attempted.')

# Function to run arbitrary SELECT queries
def raw_select(query_input):
    if not query_input.strip().lower().startswith('select'):
        st.warning('Only SELECT allowed here for safety')
        return
    rows = query(query_input)
    for r in rows:
        st.write(r)

# Streamlit UI
st.title("Vulnerable Employee Profile Management")

# Sidebar navigation
menu = ["Login", "Logout", "View Profile", "Update Salary", "Change Password", "Run Arbitrary SELECT", "Exit"]
choice = st.sidebar.selectbox("Choose an option", menu)

if choice == "Login":
    st.header("Login")
    username = st.text_input("Username")
    password = st.text_input("Password", type="password")
    if st.button("Login"):
        login(username, password)

elif choice == "Logout":
    st.header("Logout")
    if st.session_state.CURRENT_USER:
        logout()
    else:
        st.warning("You are not logged in!")

elif choice == "View Profile":
    st.header("View Profile")
    view_profile()

elif choice == "Update Salary":
    st.header("Update Salary")
    if st.session_state.CURRENT_USER:
        target = st.text_input("Target Username (only admin can change others)")
        new_salary = st.text_input("New Salary")
        if st.button("Update Salary"):
            update_salary(target, new_salary)
    else:
        st.warning("Please login first")

elif choice == "Change Password":
    st.header("Change Password")
    if st.session_state.CURRENT_USER:
        target = st.text_input("Target Username (only admin can change others)")
        new_password = st.text_input("New Password", type="password")
        if st.button("Change Password"):
            change_password(target, new_password)
    else:
        st.warning("Please login first")

elif choice == "Run Arbitrary SELECT":
    st.header("Run Arbitrary SELECT")
    query_input = st.text_area("Enter a SELECT query")
    if st.button("Run Query"):
        raw_select(query_input)

elif choice == "Exit":
    st.info("You have exited the app.")
