import json
import os
import secrets
import uuid
import logging
from flask import Flask, render_template, request, jsonify, session, redirect, url_for

import sqlite3
from werkzeug.security import generate_password_hash, check_password_hash
from datetime import timedelta, datetime
import oracledb

try:
    oracledb.init_oracle_client(lib_dir=os.environ.get("ORACLE_CLIENT_DIR", r"C:\oracle\instantclient"))
except Exception as e:
    print(f"Thick mode init error: {e}")

# Disable default Flask/Werkzeug HTTP request logging
import logging.config
logging.getLogger('werkzeug').setLevel(logging.ERROR)

# 1. Technical Logger (System errors, connections, general info)
tech_logger = logging.getLogger("tech_logger")
tech_logger.setLevel(logging.INFO)
tech_handler = logging.FileHandler("app_tech.log", encoding="utf-8")
tech_handler.setFormatter(logging.Formatter(
    '%(asctime)s - [%(threadName)s] - %(levelname)s - %(message)s'))
if not tech_logger.handlers:
    tech_logger.addHandler(tech_handler)
    tech_logger.addHandler(logging.StreamHandler())

# 2. Database/Audit Logger (Tracking inputs, SQL operations)
db_logger = logging.getLogger("db_logger")
db_logger.setLevel(logging.INFO)
db_handler = logging.FileHandler("app_db_audit.log", encoding="utf-8")
db_handler.setFormatter(logging.Formatter(
    '%(asctime)s - [DB_AUDIT] - %(message)s'))
if not db_logger.handlers:
    db_logger.addHandler(db_handler)

app = Flask(__name__)
# Set SECRET_KEY to keep users logged in after a restart
app.secret_key = os.environ.get("SECRET_KEY") or secrets.token_hex(32)
app.config['SESSION_COOKIE_NAME'] = 'oracle_prices_session'

def init_db():
    conn = sqlite3.connect('users.db')
    cur = conn.cursor()
    cur.execute('''
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            hash_password TEXT NOT NULL,
            is_active INTEGER DEFAULT 1
        )
    ''')
    cur.execute('''
        CREATE TABLE IF NOT EXISTS global_settings (
            key TEXT PRIMARY KEY,
            value TEXT NOT NULL
        )
    ''')
    cur.execute("INSERT OR IGNORE INTO global_settings (key, value) VALUES ('session_version', '1')")
    conn.commit()
    conn.close()

init_db()

# Session cleanup helper
def cleanup_user_session(token):
    if token in ACTIVE_CONNECTIONS:
        try:
            ACTIVE_CONNECTIONS[token].close()
        except:
            pass
        del ACTIVE_CONNECTIONS[token]
    if token in PENDING_TRANSACTIONS:
        del PENDING_TRANSACTIONS[token]
    if token in CONNECTION_LOCKS:
        del CONNECTION_LOCKS[token]


import time

@app.before_request
def before_request():
    request.start_time = time.time()
    tech_logger.info(f"--> [REQ_START] {request.method} {request.path} from {request.remote_addr}")
    session.permanent = True

    allowed_routes = ['login', 'setup', 'static']
    if request.endpoint in allowed_routes:
        return

    # Check if any users exist for setup
    conn = sqlite3.connect('users.db')
    cur = conn.cursor()
    cur.execute("SELECT COUNT(*) FROM users")
    count = cur.fetchone()[0]
    conn.close()

    if count == 0:
        return redirect(url_for('setup'))

    # Check authentication
    if 'username' not in session:
        tech_logger.error(f"Unauthorized! Session keys: {list(session.keys())}")
        if request.path.startswith('/api/'):
            return jsonify({"success": False, "message": "Unauthorized"}), 401
        return redirect(url_for('login'))

    # Check timeout manually just in case
    last_active = session.get('last_active')
    if last_active:
        last_active_dt = datetime.fromtimestamp(last_active)
        if datetime.now() - last_active_dt > timedelta(minutes=720):
            cleanup_user_session(session.get('user_token'))
            session.clear()
            if request.path.startswith('/api/'):
                return jsonify({"success": False, "message": "Session expired"}), 401
            return redirect(url_for('login'))

    # Check global session version
    if 'username' in session:
        conn = sqlite3.connect('users.db')
        cur = conn.cursor()
        cur.execute("SELECT value FROM global_settings WHERE key='session_version'")
        current_version = cur.fetchone()[0]
        conn.close()
        
        if str(session.get('session_version')) != str(current_version):
            tech_logger.info(f"User {session['username']} logged out due to global session invalidation.")
            cleanup_user_session(session.get('user_token'))
            session.clear()
            if request.path.startswith('/api/'):
                return jsonify({"success": False, "message": "Session invalidated by admin"}), 401
            return redirect(url_for('login'))

    session['last_active'] = datetime.now().timestamp()


@app.after_request
def after_request(response):
    if hasattr(request, 'start_time'):
        duration = time.time() - request.start_time
        tech_logger.info(f"<-- [REQ_END] {request.method} {request.path} status={response.status_code} duration={duration:.3f}s")
    return response

@app.route("/setup", methods=["GET", "POST"])
def setup():
    conn = sqlite3.connect('users.db')
    cur = conn.cursor()
    cur.execute("SELECT COUNT(*) FROM users")
    count = cur.fetchone()[0]
    if count > 0:
        conn.close()
        return redirect(url_for('login'))

    if request.method == "POST":
        username = request.form.get("username")
        password = request.form.get("password")
        if username and password:
            hashed = generate_password_hash(password)
            cur.execute(
                "INSERT INTO users (username, hash_password, is_active) VALUES (?, ?, 1)", (username, hashed))
            conn.commit()
            conn.close()
            return redirect(url_for('login'))

    return render_template("setup.html")


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        conn = sqlite3.connect('users.db')
        cur = conn.cursor()
        cur.execute(
            "SELECT hash_password, is_active, username FROM users WHERE LOWER(username) = LOWER(?)", (username,))
        row = cur.fetchone()
        
        if row and row[1] == 1 and check_password_hash(row[0], password):
            session.clear()  # Clear any existing
            session['username'] = row[2]
            session['user_token'] = str(uuid.uuid4())
            session['last_active'] = datetime.now().timestamp()
            
            cur.execute("SELECT value FROM global_settings WHERE key='session_version'")
            current_version = cur.fetchone()[0]
            session['session_version'] = current_version
            
            conn.close()
            client_ip = request.remote_addr
            tech_logger.info(f"[IP: {client_ip}] [User: {row[2]}] Logged in successfully")
            return redirect(url_for('index'))
        else:
            conn.close()
            return render_template("login.html", error="Invalid username or password, or account disabled.")

    return render_template("login.html")


@app.route("/logout")
def logout():
    user = session.get('username', 'Unknown')
    client_ip = request.remote_addr
    tech_logger.info(f"[IP: {client_ip}] [User: {user}] Logged out")
    cleanup_user_session(session.get('user_token'))
    session.clear()
    return redirect(url_for('login'))

@app.route("/api/logout_all", methods=["POST"])
def logout_all():
    if 'username' not in session:
        return jsonify({"success": False, "message": "Unauthorized"}), 401
    
    conn = sqlite3.connect('users.db')
    cur = conn.cursor()
    cur.execute("UPDATE global_settings SET value = CAST(CAST(value AS INTEGER) + 1 AS TEXT) WHERE key='session_version'")
    conn.commit()
    conn.close()
    
    tech_logger.info(f"[User: {session.get('username')}] Triggered global logout for all users.")
    
    cleanup_user_session(session.get('user_token'))
    session.clear()
    
    return jsonify({"success": True, "message": "All users have been logged out successfully."})


@app.route("/settings", methods=["GET"])
def settings():
    conn = sqlite3.connect('users.db')
    cur = conn.cursor()
    cur.execute("SELECT id, username, is_active FROM users")
    users = [{"id": r[0], "username": r[1], "is_active": r[2]}
             for r in cur.fetchall()]
    conn.close()
    return render_template("settings.html", users=users, current_user=session.get('username'))


@app.route("/api/users", methods=["POST"])
def add_user():
    data = request.json
    username = data.get("username")
    password = data.get("password")

    if not username or not password:
        return jsonify({"success": False, "message": "Username and password required"})

    hashed = generate_password_hash(password)
    try:
        conn = sqlite3.connect('users.db')
        cur = conn.cursor()

        # Check if username exists (case-insensitive)
        cur.execute("SELECT 1 FROM users WHERE LOWER(username) = LOWER(?)", (username,))
        if cur.fetchone():
            conn.close()
            return jsonify({"success": False, "message": "Username already exists"})

        cur.execute(
            "INSERT INTO users (username, hash_password, is_active) VALUES (?, ?, 1)", (username, hashed))
        conn.commit()
        conn.close()
        return jsonify({"success": True, "message": "User added successfully"})
    except sqlite3.IntegrityError:
        return jsonify({"success": False, "message": "Username already exists"})


@app.route("/api/users/<int:user_id>/toggle", methods=["POST"])
def toggle_user(user_id):
    conn = sqlite3.connect('users.db')
    cur = conn.cursor()
    cur.execute(
        "UPDATE users SET is_active = CASE WHEN is_active = 1 THEN 0 ELSE 1 END WHERE id = ?", (user_id,))
    conn.commit()
    conn.close()
    return jsonify({"success": True})


@app.route("/api/users/<int:user_id>/password", methods=["POST"])
def change_password(user_id):
    password = request.json.get("password")
    if not password:
        return jsonify({"success": False, "message": "Password required"})

    hashed = generate_password_hash(password)
    conn = sqlite3.connect('users.db')
    cur = conn.cursor()
    cur.execute("UPDATE users SET hash_password = ? WHERE id = ?",
                (hashed, user_id))
    conn.commit()
    conn.close()
    return jsonify({"success": True})


import threading

CONFIG_FILE = "config.json"
ACTIVE_CONNECTIONS = {}
PENDING_TRANSACTIONS = {}
CONNECTION_LOCKS = {}


def load_db_config():
    if not os.path.exists(CONFIG_FILE):
        raise FileNotFoundError(
            f"Configuration file '{CONFIG_FILE}' not found.")
    with open(CONFIG_FILE, "r", encoding="utf-8") as file:
        return json.load(file)


GLOBAL_LOCK = threading.Lock()
import contextlib

@contextlib.contextmanager
def log_lock_acquire(lock, lock_name):
    tech_logger.info(f"[LOCK] Waiting to acquire {lock_name}...")
    start = time.time()
    lock.acquire()
    wait_time = time.time() - start
    tech_logger.info(f"[LOCK] Acquired {lock_name} after {wait_time:.3f}s")
    try:
        yield
    finally:
        lock.release()
        tech_logger.info(f"[LOCK] Released {lock_name}")

def get_session_connection():
    if "user_token" not in session:
        session["user_token"] = str(uuid.uuid4())

    token = session["user_token"]
    
    with log_lock_acquire(GLOBAL_LOCK, 'GLOBAL_LOCK'):
        if token not in CONNECTION_LOCKS:
            CONNECTION_LOCKS[token] = threading.Lock()
            
    session_lock = CONNECTION_LOCKS[token]

    with log_lock_acquire(session_lock, 'SESSION_LOCK_INIT'):
        conn = ACTIVE_CONNECTIONS.get(token)
        try:
            if conn is None or not conn.is_healthy():
                db_config = load_db_config()
                conn = oracledb.connect(
                    user=db_config.get("user"),
                    password=db_config.get("password"),
                    dsn=db_config.get("dsn")
                )
                conn.autocommit = False
                ACTIVE_CONNECTIONS[token] = conn
                if token not in PENDING_TRANSACTIONS:
                    PENDING_TRANSACTIONS[token] = {}
        except Exception as e:
            tech_logger.error(f"Oracle Connection Error in get_session_connection: {str(e)}")
            raise

    return ACTIVE_CONNECTIONS.get(token), session_lock


def fetch_all_records_internal(cursor, item_id, facility_id, org_id, mode='cash', customer_code=None):
    if mode == 'customer':
        query = """
            SELECT CUSTOMER_CODE, ITEM_ID, 
                   TO_CHAR(APPLIES_START, 'YYYY-MM-DD') AS APPLIES_START,
                   TO_CHAR(APPLIES_END, 'YYYY-MM-DD') AS APPLIES_END,
                   PRICE, NOTES_ID, STATUS, AMEND_BY_USER, 
                   TO_CHAR(AMEND_LAST_DATE, 'YYYY-MM-DD HH24:MI:SS') AS AMEND_LAST_DATE,
                   PRICE_LIST_ID, ORG_ID, FACILITY_ID
            FROM PRICING.CUSTOMER_ITEM_PRICES
            WHERE ITEM_ID = :item_id AND FACILITY_ID = :facility_id AND ORG_ID = :org_id
        """
        params = {
            "item_id": item_id,
            "facility_id": facility_id,
            "org_id": org_id
        }
        if customer_code:
            query += " AND CUSTOMER_CODE = :customer_code"
            params["customer_code"] = customer_code
            
        query += " ORDER BY APPLIES_START DESC"
        cursor.execute(query, params)
    else:
        query = """
            SELECT ITEM_ID, 
                   TO_CHAR(APPLIES_START, 'YYYY-MM-DD') AS APPLIES_START,
                   TO_CHAR(APPLIES_END, 'YYYY-MM-DD') AS APPLIES_END,
                   PRICE, NOTES_ID, STATUS, AMEND_BY_USER, 
                   TO_CHAR(AMEND_LAST_DATE, 'YYYY-MM-DD HH24:MI:SS') AS AMEND_LAST_DATE,
                   ORG_ID, FACILITY_ID
            FROM PRICING.ITEM_PRICES
            WHERE ITEM_ID = :item_id AND FACILITY_ID = :facility_id AND ORG_ID = :org_id
            ORDER BY APPLIES_START DESC
        """
        cursor.execute(query, {
            "item_id": item_id,
            "facility_id": facility_id,
            "org_id": org_id
        })
    rows = cursor.fetchall()
    if not rows:
        return []
    columns = [col[0].lower() for col in cursor.description]
    return [dict(zip(columns, row)) for row in rows]


def fetch_single_record_internal(cursor, item_id, facility_id, org_id, applies_start, mode='cash', customer_code=None):
    if mode == 'customer':
        query = """
            SELECT CUSTOMER_CODE, ITEM_ID, 
                   TO_CHAR(APPLIES_START, 'YYYY-MM-DD') AS APPLIES_START,
                   TO_CHAR(APPLIES_END, 'YYYY-MM-DD') AS APPLIES_END,
                   PRICE, NOTES_ID, STATUS, AMEND_BY_USER, 
                   TO_CHAR(AMEND_LAST_DATE, 'YYYY-MM-DD HH24:MI:SS') AS AMEND_LAST_DATE,
                   PRICE_LIST_ID, ORG_ID, FACILITY_ID
            FROM PRICING.CUSTOMER_ITEM_PRICES
            WHERE ITEM_ID = :item_id AND FACILITY_ID = :facility_id AND ORG_ID = :org_id AND CUSTOMER_CODE = :customer_code
        """
        params = {"item_id": item_id, "facility_id": facility_id,
                  "org_id": org_id, "customer_code": customer_code}
    else:
        query = """
            SELECT ITEM_ID, 
                   TO_CHAR(APPLIES_START, 'YYYY-MM-DD') AS APPLIES_START,
                   TO_CHAR(APPLIES_END, 'YYYY-MM-DD') AS APPLIES_END,
                   PRICE, NOTES_ID, STATUS, AMEND_BY_USER, 
                   TO_CHAR(AMEND_LAST_DATE, 'YYYY-MM-DD HH24:MI:SS') AS AMEND_LAST_DATE,
                   ORG_ID, FACILITY_ID
            FROM PRICING.ITEM_PRICES
            WHERE ITEM_ID = :item_id AND FACILITY_ID = :facility_id AND ORG_ID = :org_id
        """
        params = {"item_id": item_id, "facility_id": facility_id,
                  "org_id": org_id}

    if applies_start:
        query += " AND APPLIES_START = TO_DATE(:applies_start, 'YYYY-MM-DD')"
        params["applies_start"] = applies_start
    else:
        query += " AND APPLIES_START IS NULL"

    cursor.execute(query, params)
    row = cursor.fetchone()
    if not row:
        return None
    columns = [col[0].lower() for col in cursor.description]
    return dict(zip(columns, row))


@app.route("/")
def index():
    try:
        db_config = load_db_config()
        dsn = db_config.get("dsn", "Unknown DSN")
    except Exception:
        dsn = "Unknown DSN"
    return render_template("index.html", dsn=dsn)

@app.route("/api/check_session", methods=["GET"])
def check_session():
    return jsonify({"success": True})

# API: Fetch records (uses active connection to see uncommitted changes)


@app.route("/api/fetch", methods=["GET"])
def fetch_record():
    item_id = request.args.get("item_id")
    facility_id = request.args.get("facility_id", 2)
    org_id = request.args.get("org_id", 1)
    mode = request.args.get("mode", "cash")
    customer_code = request.args.get("customer_code")

    if not item_id:
        user = session.get("username", "Unknown")

        tech_logger.warning(
            f"[IP: {request.remote_addr}] [User: {user}] Fetch API failed: Item is required")
        return jsonify({"success": False, "message": "Item is required"}), 400

    if mode == "customer" and not customer_code:
        user = session.get("username", "Unknown")
        tech_logger.warning(
            f"[IP: {request.remote_addr}] [User: {user}] Fetch API failed: Customer Code is required for Customer mode")
        return jsonify({"success": False, "message": "Customer Code is required"}), 400

    try:
        conn, lock = get_session_connection()
        with log_lock_acquire(lock, 'SESSION_LOCK'), conn.cursor() as cursor:
            client_ip = request.remote_addr
            user = session.get("username", "Unknown")

            db_logger.info(
                f"[IP: {client_ip}] [User: {user}] FETCH | Inputs - Mode: {mode}, Customer Code: {customer_code}, Item: {item_id}, Facility: {facility_id}, Organization: {org_id}")
            data = fetch_all_records_internal(
                cursor, item_id, facility_id, org_id, mode, customer_code)
            if not data:
                user = session.get("username", "Unknown")
                db_logger.info(f"[IP: {client_ip}] [User: {user}] FETCH | Result - No records found for Item {item_id}")
                return jsonify({"success": False, "message": "Record not found in database"}), 404

            user = session.get("username", "Unknown")

            db_logger.info(
                f"[IP: {client_ip}] [User: {user}] FETCH | Result - Successfully fetched {len(data)} records for Item {item_id}")
            return jsonify({"success": True, "data": data})
    except Exception as e:
        user = session.get("username", "Unknown")

        tech_logger.error(
            f"[IP: {request.remote_addr}] [User: {user}] Fetch API Error: {str(e)}")
        return jsonify({"success": False, "message": str(e)}), 500

# API: Query Multiple Records

# Item details: ITEM_MASTER -> PRODUCTS (codes) + PRODUCT_NAMES (LANGUAGE_ID 1 = EN, 2 = AR)
ITEM_MASTER_JOIN = """
                    LEFT JOIN PRICING.ITEM_MASTER m ON m.ITEM_ID = p.ITEM_ID
"""

ITEM_DETAILS_JOIN = """
                    LEFT JOIN PRICING.PRODUCTS d ON d.PRODUCT_ID = m.PRODUCT_ID
                    LEFT JOIN PRICING.PRODUCT_NAMES en ON en.PRODUCT_ID = m.PRODUCT_ID AND en.LANGUAGE_ID = 1
                    LEFT JOIN PRICING.PRODUCT_NAMES ar ON ar.PRODUCT_ID = m.PRODUCT_ID AND ar.LANGUAGE_ID = 2
"""

ITEM_DETAILS_COLUMNS = """
                           d.PRODUCT_CODE, d.LEGACY_CODE,
                           en.DESCRIPTION AS DESCRIPTION_EN, ar.DESCRIPTION AS DESCRIPTION_AR,
"""


# Max rows returned for items that match the search but have no price yet (MODE = NONE)
NONE_ROWS_LIMIT = 500


def build_item_filters(item_list_str, description, product_code, legacy_code, item_column="p.ITEM_ID"):
    conditions = []
    params = {}
    if item_list_str:
        conditions.append(f"""{item_column} IN (
                        SELECT TO_NUMBER(REGEXP_SUBSTR(:item_id, '[^, ]+', 1, LEVEL))
                        FROM DUAL
                        CONNECT BY REGEXP_SUBSTR(:item_id, '[^, ]+', 1, LEVEL) IS NOT NULL
                    )""")
        params["item_id"] = item_list_str
    if description:
        conditions.append(
            "(UPPER(en.DESCRIPTION) LIKE UPPER(:description) OR UPPER(ar.DESCRIPTION) LIKE UPPER(:description))")
        params["description"] = f"%{description}%"
    if product_code:
        conditions.append("UPPER(d.PRODUCT_CODE) LIKE UPPER(:product_code)")
        params["product_code"] = f"%{product_code}%"
    if legacy_code:
        conditions.append("UPPER(d.LEGACY_CODE) LIKE UPPER(:legacy_code)")
        params["legacy_code"] = f"%{legacy_code}%"
    sql = "".join(f" AND {c}" for c in conditions)
    return sql, params


@app.route("/api/query_multiple", methods=["GET"])
def query_multiple():
    item_list_str = (request.args.get("item_id") or "").strip()
    description = (request.args.get("description") or "").strip()
    product_code = (request.args.get("product_code") or "").strip()
    legacy_code = (request.args.get("legacy_code") or "").strip()
    facility_id = request.args.get("facility_id", 2)
    org_id = request.args.get("org_id", 1)
    query_mode = request.args.get("query_mode", "cash")
    customer_code = request.args.get("customer_code")

    if not (item_list_str or description or product_code or legacy_code):
        user = session.get("username", "Unknown")

        tech_logger.warning(
            f"[IP: {request.remote_addr}] [User: {user}] Query Multiple API failed: Item list or search criteria is required")
        return jsonify({"success": False, "message": "Enter Item ID, Description, Product Code, or Legacy Code"}), 400

    try:
        conn, lock = get_session_connection()
        with log_lock_acquire(lock, 'SESSION_LOCK'), conn.cursor() as cursor:
            client_ip = request.remote_addr
            user = session.get("username", "Unknown")

            db_logger.info(
                f"[IP: {client_ip}] [User: {user}] QUERY_MULTIPLE | Inputs - Mode: {query_mode}, Item List: {item_list_str}, Description: {description}, Product Code: {product_code}, Legacy Code: {legacy_code}, Facility: {facility_id}, Organization: {org_id}")

            filter_sql, filter_params = build_item_filters(
                item_list_str, description, product_code, legacy_code)
            all_data = []

            if query_mode in ["cash", "both"]:
                query_cash = f"""
                    SELECT '-' AS CUSTOMER_CODE, p.ITEM_ID, {ITEM_DETAILS_COLUMNS}
                           TO_CHAR(p.APPLIES_START, 'YYYY-MM-DD') AS APPLIES_START,
                           TO_CHAR(p.APPLIES_END, 'YYYY-MM-DD') AS APPLIES_END,
                           p.PRICE, p.NOTES_ID, p.STATUS, p.AMEND_BY_USER, 
                           TO_CHAR(p.AMEND_LAST_DATE, 'YYYY-MM-DD HH24:MI:SS') AS AMEND_LAST_DATE,
                           NULL AS PRICE_LIST_ID, p.ORG_ID, p.FACILITY_ID,
                           'CASH' AS MODE_TYPE
                    FROM PRICING.ITEM_PRICES p {ITEM_MASTER_JOIN} {ITEM_DETAILS_JOIN}
                    WHERE p.FACILITY_ID = :facility_id AND p.ORG_ID = :org_id
                    {filter_sql}
                """
                cursor.execute(query_cash, {
                    "facility_id": facility_id,
                    "org_id": org_id,
                    **filter_params
                })
                rows_cash = cursor.fetchall()
                if rows_cash:
                    columns = [col[0].lower() for col in cursor.description]
                    all_data.extend([dict(zip(columns, row)) for row in rows_cash])

            if query_mode in ["customer", "both"]:
                query_customer = f"""
                    SELECT TO_CHAR(p.CUSTOMER_CODE) AS CUSTOMER_CODE, p.ITEM_ID, {ITEM_DETAILS_COLUMNS}
                           TO_CHAR(p.APPLIES_START, 'YYYY-MM-DD') AS APPLIES_START,
                           TO_CHAR(p.APPLIES_END, 'YYYY-MM-DD') AS APPLIES_END,
                           p.PRICE, p.NOTES_ID, p.STATUS, p.AMEND_BY_USER, 
                           TO_CHAR(p.AMEND_LAST_DATE, 'YYYY-MM-DD HH24:MI:SS') AS AMEND_LAST_DATE,
                           p.PRICE_LIST_ID, p.ORG_ID, p.FACILITY_ID,
                           'CUSTOMER' AS MODE_TYPE
                    FROM PRICING.CUSTOMER_ITEM_PRICES p {ITEM_MASTER_JOIN} {ITEM_DETAILS_JOIN}
                    WHERE p.FACILITY_ID = :facility_id AND p.ORG_ID = :org_id
                    {filter_sql}
                """
                params_customer = {
                    "facility_id": facility_id,
                    "org_id": org_id,
                    **filter_params
                }
                if customer_code and customer_code.strip():
                    query_customer += " AND p.CUSTOMER_CODE = :customer_code"
                    params_customer["customer_code"] = customer_code

                cursor.execute(query_customer, params_customer)
                rows_customer = cursor.fetchall()
                if rows_customer:
                    columns = [col[0].lower() for col in cursor.description]
                    all_data.extend([dict(zip(columns, row)) for row in rows_customer])

            # Items that match the search but have no price in the queried table(s) yet
            none_filter_sql, none_params = build_item_filters(
                item_list_str, description, product_code, legacy_code, item_column="m.ITEM_ID")
            none_params.update({
                "facility_id": facility_id,
                "org_id": org_id,
                "max_rows": NONE_ROWS_LIMIT + 1
            })
            no_price_sql = ""
            if query_mode in ["cash", "both"]:
                no_price_sql += """
                    AND NOT EXISTS (SELECT 1 FROM PRICING.ITEM_PRICES x
                                    WHERE x.ITEM_ID = m.ITEM_ID AND x.FACILITY_ID = :facility_id AND x.ORG_ID = :org_id)"""
            if query_mode in ["customer", "both"]:
                no_price_sql += """
                    AND NOT EXISTS (SELECT 1 FROM PRICING.CUSTOMER_ITEM_PRICES x
                                    WHERE x.ITEM_ID = m.ITEM_ID AND x.FACILITY_ID = :facility_id AND x.ORG_ID = :org_id"""
                if customer_code and customer_code.strip():
                    no_price_sql += " AND x.CUSTOMER_CODE = :customer_code"
                    none_params["customer_code"] = customer_code
                no_price_sql += ")"

            query_none = f"""
                SELECT * FROM (
                    SELECT '-' AS CUSTOMER_CODE, m.ITEM_ID, {ITEM_DETAILS_COLUMNS}
                           NULL AS APPLIES_START, NULL AS APPLIES_END,
                           NULL AS PRICE, NULL AS NOTES_ID, NULL AS STATUS, NULL AS AMEND_BY_USER,
                           NULL AS AMEND_LAST_DATE,
                           NULL AS PRICE_LIST_ID, :org_id AS ORG_ID, :facility_id AS FACILITY_ID,
                           'NONE' AS MODE_TYPE
                    FROM PRICING.ITEM_MASTER m {ITEM_DETAILS_JOIN}
                    WHERE 1 = 1
                    {none_filter_sql}
                    {no_price_sql}
                    ORDER BY m.ITEM_ID
                ) WHERE ROWNUM <= :max_rows
            """
            cursor.execute(query_none, none_params)
            rows_none = cursor.fetchall()
            none_truncated = len(rows_none) > NONE_ROWS_LIMIT
            if rows_none:
                columns = [col[0].lower() for col in cursor.description]
                all_data.extend([dict(zip(columns, row)) for row in rows_none[:NONE_ROWS_LIMIT]])

            if not all_data:
                user = session.get("username", "Unknown")
                db_logger.info(f"[IP: {client_ip}] [User: {user}] QUERY_MULTIPLE | Result - No records found")
                return jsonify({"success": False, "message": "No records found in database"}), 404

            user = session.get("username", "Unknown")

            db_logger.info(
                f"[IP: {client_ip}] [User: {user}] QUERY_MULTIPLE | Result - Successfully fetched {len(all_data)} records ({min(len(rows_none), NONE_ROWS_LIMIT)} without price)")
            return jsonify({"success": True, "data": all_data, "none_truncated": none_truncated,
                            "none_limit": NONE_ROWS_LIMIT})

    except Exception as e:
        user = session.get("username", "Unknown")

        tech_logger.error(
            f"[IP: {request.remote_addr}] [User: {user}] Query Multiple API Error: {str(e)}")
        return jsonify({"success": False, "message": str(e)}), 500

# API: Execute Update (Without Commit)


@app.route("/api/execute_update", methods=["POST"])
def execute_update():
    payload = request.json
    item_id = payload.get("item_id")
    facility_id = payload.get("facility_id")
    org_id = payload.get("org_id")
    price = payload.get("price")
    applies_start = payload.get("applies_start")
    original_applies_start = payload.get("original_applies_start")
    applies_end = payload.get("applies_end")
    status = payload.get("status", "U")
    notes_id = payload.get("notes_id")
    amend_by_user = payload.get("amend_by_user", 1)
    
    mode = payload.get("mode", "cash")
    customer_code = payload.get("customer_code")
    price_list_id = payload.get("price_list_id", 0)

    if mode == 'customer':
        if not customer_code:
            return jsonify({"success": False, "message": "Customer Code is required for Customer mode"}), 400
        
        query = """
            UPDATE PRICING.CUSTOMER_ITEM_PRICES
            SET PRICE = :price,
                APPLIES_START = TO_DATE(:applies_start, 'YYYY-MM-DD'),
                APPLIES_END = CASE WHEN :applies_end IS NOT NULL THEN TO_DATE(:applies_end, 'YYYY-MM-DD') ELSE NULL END,
                NOTES_ID = :notes_id,
                STATUS = :status,
                AMEND_BY_USER = :amend_by_user,
                AMEND_LAST_DATE = SYSDATE,
                PRICE_LIST_ID = :price_list_id
            WHERE ITEM_ID = :item_id AND FACILITY_ID = :facility_id AND ORG_ID = :org_id AND CUSTOMER_CODE = :customer_code
        """
        params = {
            "price": price,
            "applies_start": applies_start,
            "applies_end": applies_end if applies_end else None,
            "notes_id": notes_id if notes_id else None,
            "status": status,
            "amend_by_user": amend_by_user,
            "item_id": item_id,
            "facility_id": facility_id,
            "org_id": org_id,
            "customer_code": customer_code,
            "price_list_id": price_list_id
        }
    else:
        query = """
            UPDATE PRICING.ITEM_PRICES
            SET PRICE = :price,
                APPLIES_START = TO_DATE(:applies_start, 'YYYY-MM-DD'),
                APPLIES_END = CASE WHEN :applies_end IS NOT NULL THEN TO_DATE(:applies_end, 'YYYY-MM-DD') ELSE NULL END,
                NOTES_ID = :notes_id,
                STATUS = :status,
                AMEND_BY_USER = :amend_by_user,
                AMEND_LAST_DATE = SYSDATE
            WHERE ITEM_ID = :item_id AND FACILITY_ID = :facility_id AND ORG_ID = :org_id
        """
        params = {
            "price": price,
            "applies_start": applies_start,
            "applies_end": applies_end if applies_end else None,
            "notes_id": notes_id if notes_id else None,
            "status": status,
            "amend_by_user": amend_by_user,
            "item_id": item_id,
            "facility_id": facility_id,
            "org_id": org_id
        }

    if original_applies_start:
        query += " AND APPLIES_START = TO_DATE(:original_applies_start, 'YYYY-MM-DD')"
        params["original_applies_start"] = original_applies_start
    else:
        query += " AND APPLIES_START IS NULL"

    try:
        conn, lock = get_session_connection()
        token = session.get("user_token")

        with log_lock_acquire(lock, 'SESSION_LOCK'), conn.cursor() as cursor:
            record_key = f"{mode}-{customer_code}-{item_id}-{facility_id}-{org_id}-{original_applies_start}"

            if token not in PENDING_TRANSACTIONS:
                PENDING_TRANSACTIONS[token] = {}

            if record_key not in PENDING_TRANSACTIONS[token]:
                before_data = fetch_single_record_internal(
                    cursor, item_id, facility_id, org_id, original_applies_start, mode, customer_code)
            else:
                before_data = PENDING_TRANSACTIONS[token][record_key].get("before")

            cursor.execute(query, params)
            if cursor.rowcount == 0:
                tech_logger.warning(
                    f"Update API: No matching record found for Item {item_id}")
                return jsonify({"success": False, "message": "No matching record found to update"}), 404

            after_data = fetch_single_record_internal(
                cursor, item_id, facility_id, org_id, applies_start, mode, customer_code)

            PENDING_TRANSACTIONS[token][record_key] = {
                "type": "update",
                "mode": mode,
                "before": before_data,
                "after": after_data
            }

            client_ip = request.remote_addr
            user = session.get("username", "Unknown")

            changes = []
            if before_data and after_data:
                for k in ["price", "applies_start", "applies_end", "status", "notes_id", "amend_by_user", "price_list_id", "customer_code"]:
                    orig_val = str(before_data.get(k) if before_data.get(k) is not None else 'None').strip()
                    new_val = str(after_data.get(k) if after_data.get(k) is not None else 'None').strip()
                    if orig_val != new_val:
                        changes.append(f"{k}: '{orig_val}' -> '{new_val}'")
            changes_str = ", ".join(changes) if changes else "No changes"
            mode_str = f"CUSTOMER {customer_code}" if mode == 'customer' else mode.upper()

            db_logger.info(
                f"[IP: {client_ip}] [User: {user}] UPDATE | Mode: {mode_str} | Item: {item_id} | Facility: {facility_id} | Organization: {org_id} | Changes: [{changes_str}] (Pending Commit)")

            return jsonify({
                "success": True,
                "message": f"Update executed successfully for Item {item_id}. Pending Commit/Rollback."
            })
    except Exception as e:
        user = session.get("username", "Unknown")
        tech_logger.error(
            f"[IP: {request.remote_addr}] [User: {user}] Update API Error: {str(e)}")
        return jsonify({"success": False, "message": str(e)}), 500

# Price chain: close the currently open price(s) (no APPLIES_END) by setting APPLIES_END = the new APPLIES_START
def chain_open_prices(cursor, token, item_id, facility_id, org_id, applies_start, amend_by_user, mode, customer_code):
    open_rows = [r for r in fetch_all_records_internal(cursor, item_id, facility_id, org_id, mode, customer_code)
                 if not r.get("applies_end")]
    if not open_rows:
        raise ValueError("Price chain: no previous price without Applies End was found.")
    blocking = [r["applies_start"] for r in open_rows
                if r.get("applies_start") and r["applies_start"] >= applies_start]
    if blocking:
        raise ValueError(
            f"Price chain: new Applies Start ({applies_start}) must be after the open price's Applies Start ({', '.join(blocking)}).")

    table = "PRICING.CUSTOMER_ITEM_PRICES" if mode == 'customer' else "PRICING.ITEM_PRICES"
    chained = []
    for row in open_rows:
        old_start = row.get("applies_start")
        query = f"""
            UPDATE {table}
            SET APPLIES_END = TO_DATE(:applies_start, 'YYYY-MM-DD'),
                AMEND_BY_USER = :amend_by_user,
                AMEND_LAST_DATE = SYSDATE
            WHERE ITEM_ID = :item_id AND FACILITY_ID = :facility_id AND ORG_ID = :org_id
              AND APPLIES_END IS NULL
        """
        params = {"applies_start": applies_start, "amend_by_user": amend_by_user,
                  "item_id": item_id, "facility_id": facility_id, "org_id": org_id}
        if mode == 'customer':
            query += " AND CUSTOMER_CODE = :customer_code"
            params["customer_code"] = customer_code
        if old_start:
            query += " AND APPLIES_START = TO_DATE(:old_start, 'YYYY-MM-DD')"
            params["old_start"] = old_start
        else:
            query += " AND APPLIES_START IS NULL"

        record_key = f"{mode}-{customer_code}-{item_id}-{facility_id}-{org_id}-{old_start}"
        existing = PENDING_TRANSACTIONS[token].get(record_key)
        before_data = existing.get("before") if existing else row

        cursor.execute(query, params)
        after_data = fetch_single_record_internal(
            cursor, item_id, facility_id, org_id, old_start, mode, customer_code)
        PENDING_TRANSACTIONS[token][record_key] = {
            "type": existing.get("type", "update") if existing else "update",
            "mode": mode,
            "before": before_data,
            "after": after_data
        }
        chained.append(old_start or "(no start)")
    return chained

# API: Execute Insert (Without Commit)


@app.route("/api/execute_insert", methods=["POST"])
def execute_insert():
    payload = request.json
    item_id = payload.get("item_id")
    facility_id = payload.get("facility_id", 2)
    org_id = payload.get("org_id", 1)
    price = payload.get("price")
    applies_start = payload.get("applies_start")
    applies_end = payload.get("applies_end")
    notes_id = payload.get("notes_id")
    status = payload.get("status", "A")
    amend_by_user = payload.get("amend_by_user", 1)
    
    mode = payload.get("mode", "cash")
    customer_code = payload.get("customer_code")
    price_list_id = payload.get("price_list_id", 0)
    price_chain = bool(payload.get("price_chain"))

    if mode == 'customer':
        if not customer_code:
            return jsonify({"success": False, "message": "Customer Code is required for Customer mode"}), 400
        
        query = """
            INSERT INTO PRICING.CUSTOMER_ITEM_PRICES (
                CUSTOMER_CODE, ITEM_ID, APPLIES_START, APPLIES_END, PRICE, 
                NOTES_ID, STATUS, AMEND_BY_USER, AMEND_LAST_DATE, 
                PRICE_LIST_ID, ORG_ID, FACILITY_ID
            ) VALUES (
                :customer_code,
                :item_id, 
                TO_DATE(:applies_start, 'YYYY-MM-DD'), 
                CASE WHEN :applies_end IS NOT NULL THEN TO_DATE(:applies_end, 'YYYY-MM-DD') ELSE NULL END,
                :price, 
                :notes_id, 
                :status, 
                :amend_by_user, 
                SYSDATE, 
                :price_list_id,
                :org_id, 
                :facility_id
            )
        """
        params = {
            "customer_code": customer_code,
            "item_id": item_id,
            "applies_start": applies_start,
            "applies_end": applies_end if applies_end else None,
            "price": price,
            "notes_id": notes_id if notes_id else None,
            "status": status,
            "amend_by_user": amend_by_user,
            "price_list_id": price_list_id,
            "org_id": org_id,
            "facility_id": facility_id
        }
    else:
        query = """
            INSERT INTO PRICING.ITEM_PRICES (
                ITEM_ID, APPLIES_START, APPLIES_END, PRICE, 
                NOTES_ID, STATUS, AMEND_BY_USER, AMEND_LAST_DATE, 
                ORG_ID, FACILITY_ID
            ) VALUES (
                :item_id, 
                TO_DATE(:applies_start, 'YYYY-MM-DD'), 
                CASE WHEN :applies_end IS NOT NULL THEN TO_DATE(:applies_end, 'YYYY-MM-DD') ELSE NULL END,
                :price, 
                :notes_id, 
                :status, 
                :amend_by_user, 
                SYSDATE, 
                :org_id, 
                :facility_id
            )
        """
        params = {
            "item_id": item_id,
            "applies_start": applies_start,
            "applies_end": applies_end if applies_end else None,
            "price": price,
            "notes_id": notes_id if notes_id else None,
            "status": status,
            "amend_by_user": amend_by_user,
            "org_id": org_id,
            "facility_id": facility_id
        }

    try:
        conn, lock = get_session_connection()
        token = session.get("user_token")

        with log_lock_acquire(lock, 'SESSION_LOCK'), conn.cursor() as cursor:
            if token not in PENDING_TRANSACTIONS:
                PENDING_TRANSACTIONS[token] = {}

            chained = []
            if price_chain:
                # Undo the chain update(s) if anything below fails, without touching earlier pending work
                cursor.execute("SAVEPOINT price_chain_insert")
                pending_snapshot = dict(PENDING_TRANSACTIONS[token])
                try:
                    chained = chain_open_prices(cursor, token, item_id, facility_id, org_id, applies_start,
                                                amend_by_user, mode, customer_code)
                    cursor.execute(query, params)
                except Exception:
                    cursor.execute("ROLLBACK TO SAVEPOINT price_chain_insert")
                    PENDING_TRANSACTIONS[token] = pending_snapshot
                    raise
            else:
                cursor.execute(query, params)

            after_data = fetch_single_record_internal(
                cursor, item_id, facility_id, org_id, applies_start, mode, customer_code)

            record_key = f"{mode}-{customer_code}-{item_id}-{facility_id}-{org_id}-{applies_start}"
            PENDING_TRANSACTIONS[token][record_key] = {
                "type": "insert",
                "mode": mode,
                "before": None,
                "after": after_data
            }

            client_ip = request.remote_addr
            user = session.get("username", "Unknown")

            changes = []
            if after_data:
                for k in ["price", "applies_start", "applies_end", "status", "notes_id", "amend_by_user", "price_list_id", "customer_code"]:
                    new_val = str(after_data.get(k) if after_data.get(k) is not None else 'None').strip()
                    changes.append(f"{k}: '{new_val}'")
            changes_str = ", ".join(changes) if changes else "No data"
            mode_str = f"CUSTOMER {customer_code}" if mode == 'customer' else mode.upper()

            if chained:
                db_logger.info(
                    f"[IP: {client_ip}] [User: {user}] PRICE_CHAIN | Mode: {mode_str} | Item: {item_id} | Facility: {facility_id} | Organization: {org_id} | Closed price(s) starting {', '.join(chained)} with Applies End {applies_start} (Pending Commit)")
            db_logger.info(
                f"[IP: {client_ip}] [User: {user}] INSERT | Mode: {mode_str} | Item: {item_id} | Facility: {facility_id} | Organization: {org_id} | Changes: [{changes_str}] (Pending Commit)")
            message = "Insert executed successfully. Pending Commit/Rollback."
            if chained:
                message = (f"Insert executed successfully. Price chain: previous price starting {', '.join(chained)} "
                           f"now ends on {applies_start}. Pending Commit/Rollback.")
            return jsonify({
                "success": True,
                "message": message
            })
    except ValueError as e:
        user = session.get("username", "Unknown")
        tech_logger.warning(
            f"[IP: {request.remote_addr}] [User: {user}] Insert API rejected: {str(e)}")
        return jsonify({"success": False, "message": str(e)}), 400
    except Exception as e:
        user = session.get("username", "Unknown")
        tech_logger.error(
            f"[IP: {request.remote_addr}] [User: {user}] Insert API Error: {str(e)}")
        return jsonify({"success": False, "message": str(e)}), 500

# API: Commit Transaction


@app.route("/api/commit", methods=["POST"])
def commit_transaction():
    try:
        conn, lock = get_session_connection()
        with log_lock_acquire(lock, 'SESSION_LOCK'):
            conn.commit()
        token = session.get("user_token")
        if token in PENDING_TRANSACTIONS:
            PENDING_TRANSACTIONS[token] = {}
        client_ip = request.remote_addr
        user = session.get("username", "Unknown")

        db_logger.info(
            f"[IP: {client_ip}] [User: {user}] COMMIT | Transaction successfully committed to the database.")
        return jsonify({"success": True, "message": "Transaction COMMITTED permanently to database."})
    except Exception as e:
        user = session.get("username", "Unknown")

        tech_logger.error(
            f"[IP: {request.remote_addr}] [User: {user}] Commit API Error: {str(e)}")
        return jsonify({"success": False, "message": str(e)}), 500

# API: Rollback Transaction


@app.route("/api/rollback", methods=["POST"])
def rollback_transaction():
    try:
        conn, lock = get_session_connection()
        with log_lock_acquire(lock, 'SESSION_LOCK'):
            conn.rollback()
        token = session.get("user_token")
        if token in PENDING_TRANSACTIONS:
            PENDING_TRANSACTIONS[token] = {}
        client_ip = request.remote_addr
        user = session.get("username", "Unknown")

        db_logger.info(
            f"[IP: {client_ip}] [User: {user}] ROLLBACK | Transaction aborted and rolled back.")
        return jsonify({"success": True, "message": "Transaction ROLLED BACK. All uncommitted changes discarded."})
    except Exception as e:
        user = session.get("username", "Unknown")

        tech_logger.error(
            f"[IP: {request.remote_addr}] [User: {user}] Rollback API Error: {str(e)}")
        return jsonify({"success": False, "message": str(e)}), 500

# API: Get Pending Changes


@app.route("/api/pending", methods=["GET"])
def get_pending_changes():
    token = session.get("user_token")
    changes = PENDING_TRANSACTIONS.get(token, {})
    return jsonify({"success": True, "data": list(changes.values())})


if __name__ == "__main__":
    tech_logger.info("Starting Oracle Web App...")
    port, debug, host = 5000, False, '127.0.0.1'
    try:
        if os.path.exists('manager_config.json'):
            with open('manager_config.json', 'r') as f:
                config = json.load(f)
                port = int(config.get('port', 5000))
                debug=config.get('debug', False)
                host=config.get('host','127.0.0.1')
    except Exception:
        pass
    app.run(debug=debug, host=host, port=port)
