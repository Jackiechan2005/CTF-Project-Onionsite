from flask import Flask, render_template, request, redirect, url_for, session
from functools import wraps
import sqlite3
import os

app = Flask(__name__)
app.secret_key = os.urandom(24)

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(BASE_DIR, 'users.db')

def get_db():
    return sqlite3.connect(DB_PATH)

def init_db():
    db_existed = os.path.exists(DB_PATH)

    conn = get_db()
    cursor = conn.cursor()
    cursor.execute('''CREATE TABLE IF NOT EXISTS users (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        username TEXT UNIQUE,
                        password TEXT
                    )''')
    cursor.execute('''CREATE TABLE IF NOT EXISTS secrets (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        note TEXT
                    )''')
    conn.commit()
    conn.close()

    if not db_existed:
        create_user()
        create_flag()

def create_user():
    conn = get_db()
    cursor = conn.cursor()
    try:
        cursor.execute(
            "INSERT INTO users (username, password) VALUES (?, ?)",
            ("mytruelove", "IloveWindows")
        )
        conn.commit()
        print("Default user created.")
    except sqlite3.IntegrityError:
        print("User already exists, skipping creation.")
    finally:
        conn.close()

def create_flag():
    conn = get_db()
    cursor = conn.cursor()
    try:
        cursor.execute(
            "INSERT INTO secrets (note) VALUES (?)",
            ("CTF{sQL_3rr0r_l34k5_4r3_r34l}",)
        )
        conn.commit()
        print("Flag inserted.")
    except Exception:
        print("Flag may already exist.")
    finally:
        conn.close()

# --- login_required decorator ---
def login_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if 'user' not in session:
            return redirect(url_for('login'))
        return f(*args, **kwargs)
    return decorated_function

@app.route('/', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        username = request.form['username']
        password = request.form['password']

        conn = get_db()
        cursor = conn.cursor()

        # Basic sanitization to block naive injections
        blacklist = []
        for bad in blacklist:
            if bad in username:
                return "Too Easy Big Boy Try again."

        ##SECURE QUERY TO PREVENT SQL INJECTION
        #cursor.execute("SELECT * FROM users WHERE username=?", (username,))

        query = f"SELECT * FROM users WHERE username = '{username}'"

        try:
            cursor.execute(query)
        except Exception as e:
            conn.close()
            # Intentionally leaks DB error — this is the CTF attack surface
            return f"<pre>DB Error: {e}</pre>"

        user = cursor.fetchone()
        conn.close()

        if user:  # Any row returned = login succeeds
            session['user'] = user[1]
            return redirect(url_for('dash'))
        else:
            return "Invalid login"

    return render_template('login.html')

@app.route('/dash')
@login_required
def dash():
    return render_template('dash.html', user=session['user'])

@app.route('/logout')
def logout():
    session.clear()
    return redirect(url_for('login'))

with app.app_context():
    init_db()

if __name__ == '__main__':
    app.run(debug=True, use_reloader=False)