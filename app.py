from flask import Flask, render_template, request, redirect, url_for, session
from werkzeug.security import generate_password_hash, check_password_hash
import sqlite3
import os

app = Flask(__name__)
app.secret_key = "supersecretkey"

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(BASE_DIR, 'users.db')

def get_db():
    return sqlite3.connect(DB_PATH)

def init_db():
    conn = get_db()
    cursor = conn.cursor()
    cursor.execute('''CREATE TABLE IF NOT EXISTS users (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        username TEXT UNIQUE,
                        password TEXT
                    )''')
    conn.commit()
    conn.close()

def create_user():
    conn = get_db()
    cursor = conn.cursor()
    try:
        hashed_password = generate_password_hash("IloveWindows")
        cursor.execute(
            "INSERT INTO users (username, password) VALUES (?, ?)",
            ("mytruelove", hashed_password)
        )
        conn.commit()
        print("Default user created.")
    except sqlite3.IntegrityError:
        print("User already exists, skipping creation.")
    finally:
        conn.close()

@app.route('/', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        username = request.form['username']
        password = request.form['password']

        conn = get_db()
        cursor = conn.cursor()


        ## SUPPER DOOPER BAD THIS IS VUNERABLE TO SQL INJECTION
        statement = f"SELECT * FROM users WHERE username='{username}'"

        ## this is how you should do it, but the challenge is to make it work with the above statement
        #cursor.execute(
            #"SELECT * FROM users WHERE username=?",
            #(username,)
        #)

        user = cursor.fetchone()
        conn.close()

        if user and check_password_hash(user[2], password):
            session['user'] = username
            return redirect(url_for('dash'))
        else:
            return "Invalid login"

    return render_template('login.html')

@app.route('/dash')
def dash():
    if 'user' in session:
        return render_template('dash.html', user=session['user'])
    else:
        return redirect(url_for('login'))

with app.app_context():
    init_db()
    create_user()

if __name__ == '__main__':
    app.run(debug=True, use_reloader=False)