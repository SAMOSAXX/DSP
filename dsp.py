# vulnerable_app.py
# WARNING: This application is intentionally insecure for EDUCATIONAL PURPOSES ONLY.
# It intentionally builds SQL queries with string concatenation and f-strings.
# DO NOT run this on a network-exposed machine or use real credentials/data.

import streamlit as st
import sqlite3
import hashlib
import os

DB_PATH = "employee_data_vulnerable.db"

# -----------------------
# Helper: DB connection
# -----------------------
def connect_db():
    # SQLite file in current directory (set restrictive permissions in real use)
    conn = sqlite3.connect(DB_PATH)
    return conn

# -----------------------
# Create tables (if not exists)
# -----------------------
def create_tables():
    conn = connect_db()
    cur = conn.cursor()
    cur.execute("""
        CREATE TABLE IF NOT EXISTS employee_info (
            emp_id INTEGER PRIMARY KEY AUTOINCREMENT,
            emp_name TEXT,
            emp_number TEXT,
            role TEXT,
            salary REAL,
            city TEXT
        )
    """)
    cur.execute("""
        CREATE TABLE IF NOT EXISTS employee_credentials (
            username TEXT PRIMARY KEY,
            password TEXT,    -- NOTE: still storing sha256 here (fast hash) for demo
            emp_id INTEGER,
            is_admin INTEGER DEFAULT 0,
            FOREIGN KEY(emp_id) REFERENCES employee_info(emp_id)
        )
    """)
    conn.commit()
    conn.close()

# -----------------------
# Insecure functions (vulnerable to SQL injection)
# -----------------------

# WARNING: This function constructs SQL using f-strings and direct interpolation.
# This is the exact anti-pattern that allows SQL injection. Intentionally vulnerable.
def insecure_add_employee(emp_name, emp_number, role, salary, city, username, password, is_admin=0):
    conn = connect_db()
    cur = conn.cursor()
    # Insecure: values inserted by f-string - an attacker could close quotes and append SQL.
    sql_emp = f"INSERT INTO employee_info(emp_name, emp_number, role, salary, city) VALUES ('{emp_name}', '{emp_number}', '{role}', {salary}, '{city}');"
    cur.executescript(sql_emp)  # executescript allows multiple statements if injected

    # get the emp_id of last inserted row
    cur.execute("SELECT last_insert_rowid()")
    emp_id = cur.fetchone()[0]

    # store password as SHA-256 (fast hash) — intentionally weak to demonstrate other security issues
    #hashed_pw = hashlib.sha256(password.encode()).hexdigest()
    hashed_pw = password

    # Insecure: credentials insertion via f-string
    sql_cred = f"INSERT INTO employee_credentials(username, password, emp_id, is_admin) VALUES ('{username}', '{hashed_pw}', {emp_id}, {is_admin});"
    cur.executescript(sql_cred)

    conn.commit()
    conn.close()

# WARNING: Insecure login - builds SQL by concatenating user inputs
def insecure_login(username, password):
    conn = connect_db()
    cur = conn.cursor()
    #hashed_pw = hashlib.sha256(password.encode()).hexdigest()
    hashed_pw = password

    # VERY INSECURE: building SQL with interpolated variables. Vulnerable point.
    sql = f"SELECT username, emp_id, is_admin FROM employee_credentials WHERE username = '{username}' AND password = '{hashed_pw}';"
    try:
        # Using execute (not parameterized) on a constructed string
        cur.execute(sql)
        result = cur.fetchone()
    except Exception as e:
        # If injected SQL tries to break the statement or run multiple statements, an exception might occur
        result = None
    conn.close()
    return result

# Insecure: fetch an employee row by id using string concatenation.
def insecure_get_employee(emp_id):
    conn = connect_db()
    cur = conn.cursor()
    # emp_id expected numeric; if attacker provides "' OR 1=1; --" and we don't validate, bad things happen
    sql = f"SELECT * FROM employee_info WHERE emp_id = {emp_id};"
    try:
        cur.execute(sql)
        rows = cur.fetchall()
    except Exception:
        rows = []
    conn.close()
    return rows

# Insecure update - using f-string, also no authorization checks here
def insecure_update_employee(emp_id, name, number, role, salary, city):
    conn = connect_db()
    cur = conn.cursor()
    sql = f"UPDATE employee_info SET emp_name='{name}', emp_number='{number}', role='{role}', salary={salary}, city='{city}' WHERE emp_id={emp_id};"
    cur.executescript(sql)
    conn.commit()
    conn.close()

# Insecure: get all employees (example of exposing full table)
def insecure_get_all_employees(order_by=None):
    conn = connect_db()
    cur = conn.cursor()
    # If order_by is user-supplied and not validated, this can lead to SQL injection or errors.
    if order_by:
        sql = f"SELECT * FROM employee_info ORDER BY {order_by};"
    else:
        sql = "SELECT * FROM employee_info;"
    try:
        cur.execute(sql)
        rows = cur.fetchall()
    except Exception:
        rows = []
    conn.close()
    return rows

# -----------------------
# Bootstrap small dataset (only if DB missing)
# -----------------------
def seed_demo_data():
    if not os.path.exists(DB_PATH):
        create_tables()
        # Add a default admin and a normal user using insecure_add_employee (intentionally)
        insecure_add_employee("Alice Admin", "EMP001", "Administrator", 90000, "Chennai", "alice", "adminpass", is_admin=1)
        insecure_add_employee("Bob Employee", "EMP002", "Engineer", 45000, "Bangalore", "bob", "bobpass", is_admin=0)

# -----------------------
# Streamlit UI (vulnerability demo)
# -----------------------
st.set_page_config(page_title="Vulnerable Employee App (Demo)", layout="centered")
st.title("⚠️ Vulnerable Employee App — for SQL Injection Demo Only")
st.markdown(
    """
    **WARNING:** This app deliberately uses insecure SQL construction to demonstrate SQL Injection vulnerabilities.
    Run only in an isolated, offline environment (local machine).
    """
)

seed_demo_data()

menu = ["Login (Vulnerable)", "Admin: Create (Vulnerable)", "Demo: Query Playground", "About / Fixes"]
choice = st.sidebar.selectbox("Menu", menu)

if choice == "Login (Vulnerable)":
    st.header("🔓 Login (This uses insecure SQL queries)")
    username = st.text_input("Username")
    password = st.text_input("Password", type="password")

    if st.button("Login"):
        res = insecure_login(username, password)
        if res:
            st.success(f"Logged in as {res[0]} (emp_id={res[1]}, is_admin={res[2]})")
            is_admin = res[2]
            emp_id = res[1]

            if is_admin == 1:
                st.subheader("Admin view (insecure)")
                # show all employees (without sanitizing order_by)
                st.write("All employees (unsanitized ORDER BY available in Demo mode)")
                st.table(insecure_get_all_employees())
            else:
                st.subheader("Employee view (insecure)")
                rows = insecure_get_employee(emp_id)
                st.write("Your profile row(s):")
                st.write(rows)

                st.write("Update your profile (insecure update):")
                if rows:
                    r = rows[0]
                    name = st.text_input("Name", r[1])
                    number = st.text_input("Employee Number", r[2])
                    role = st.text_input("Role", r[3])
                    salary = st.number_input("Salary", value=r[4])
                    city = st.text_input("City", r[5])

                    if st.button("Update Profile (vulnerable)"):
                        insecure_update_employee(emp_id, name, number, role, salary, city)
                        st.success("Profile updated (insecurely)")

        else:
            st.error("Invalid credentials (or SQL error occurred)")

elif choice == "Admin: Create (Vulnerable)":
    st.header("👑 Admin: Create user (insecure insertion)")
    st.info("This uses insecure string interpolation (executescript). Only for demo.")

    emp_name = st.text_input("Employee Name")
    emp_number = st.text_input("Employee Number")
    emp_role = st.text_input("Role")
    emp_salary = st.number_input("Salary", min_value=0.0, value=30000.0)
    emp_city = st.text_input("City")
    username = st.text_input("Login Username")
    password = st.text_input("Login Password", type="password")
    is_admin = st.checkbox("Is Admin?")

    if st.button("Create Employee (vulnerable)"):
        # No authorization gating here — deliberately insecure
        insecure_add_employee(emp_name, emp_number, emp_role, emp_salary, emp_city, username, password, int(is_admin))
        st.success(f"Created employee (insecure): {emp_name}")

elif choice == "Demo: Query Playground":
    st.header("🧪 Query Playground (unsafe — demonstrate how untrusted input breaks SQL)")
    st.write("This playground runs user-provided fragments directly in SQL statements (unsafe).")

    st.warning("DO NOT paste real data, credentials, or network-accessible payloads. Use only in an offline sandbox.")

    playground_mode = st.selectbox("Mode", ["Fetch by emp_id (insecure)", "ORDER BY (unsanitized)", "Run custom SQL (executescript)"])
    if playground_mode == "Fetch by emp_id (insecure)":
        user_input = st.text_input("Provide emp_id expression (treated as raw SQL fragment):", value="1")
        if st.button("Run insecure fetch"):
            results = insecure_get_employee(user_input)
            st.write("Result rows:")
            st.write(results)

    elif playground_mode == "ORDER BY (unsanitized)":
        order_by = st.text_input("ORDER BY clause (unsafe). Example safe value: emp_name", value="emp_name")
        if st.button("Run insecure ORDER BY"):
            rows = insecure_get_all_employees(order_by=order_by)
            st.write(rows)

    else:
        custom_sql = st.text_area("Enter custom SQL script to run (executescript). This can run multiple statements.")
        if st.button("Run custom SQL (executescript)"):
            conn = connect_db()
            cur = conn.cursor()
            try:
                # Extremely unsafe: executescript executes all statements in the string
                cur.executescript(custom_sql)
                conn.commit()
                st.success("Executed (check DB).")
            except Exception as e:
                st.error(f"SQL error: {e}")
            conn.close()

elif choice == "About / Fixes":
    st.header("🔐 About this demo and how to fix it")
    st.markdown("""
    **This app is intentionally vulnerable**. The key insecure patterns:
    
    * Using f-strings / string concatenation to create SQL queries.
    * Using `executescript` which will execute multiple semicolon-separated statements (dangerous).
    * Not validating or sanitizing user inputs used as identifiers (e.g., ORDER BY).
    * No rate-limiting, no proper password hashing/pepper + salt, no authorization checks.
    
    **How to fix (short checklist):**
    1. Use parameterized queries (placeholders) everywhere: `cur.execute("SELECT * FROM table WHERE id=?", (id,))`.
    2. NEVER use `executescript` with user input.
    3. Validate/whitelist any user-controlled identifiers (column/table names).
    4. Use a slow password hash (PBKDF2/argon2/bcrypt) with per-user salt.
    5. Add logging, rate-limiting, account lockout policies for authentication.
    6. Restrict DB file access and run the app with least privilege.
    """)
    st.write("When you're done demonstrating, replace the insecure functions with safe versions and restore parameterized queries.")



"""
SQLi
----

Pass any password by -> 'or ''='

"""