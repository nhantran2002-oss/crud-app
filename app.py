import sqlite3
import functools
from flask import Flask, render_template, request, redirect, url_for, flash, session
from werkzeug.security import generate_password_hash, check_password_hash

app = Flask(__name__)
app.secret_key = "dev-secret-key"
DB = "tasks.db"


def get_db():
    conn = sqlite3.connect(DB)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    with get_db() as db:
        db.execute("""
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL UNIQUE,
                password_hash TEXT NOT NULL,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        """)
        db.execute("""
            CREATE TABLE IF NOT EXISTS tasks (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL,
                title TEXT NOT NULL,
                description TEXT,
                status TEXT NOT NULL DEFAULT 'pending',
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (user_id) REFERENCES users(id)
            )
        """)
        # Migrate existing tasks table that lacks user_id
        try:
            db.execute("ALTER TABLE tasks ADD COLUMN user_id INTEGER NOT NULL DEFAULT 0")
        except Exception:
            pass


def login_required(f):
    @functools.wraps(f)
    def decorated(*args, **kwargs):
        if "user_id" not in session:
            flash("Please log in to continue.", "error")
            return redirect(url_for("login"))
        return f(*args, **kwargs)
    return decorated


# ---------- Auth routes ----------

@app.route("/register", methods=["GET", "POST"])
def register():
    if "user_id" in session:
        return redirect(url_for("index"))
    if request.method == "POST":
        username = request.form["username"].strip()
        password = request.form["password"]
        confirm  = request.form["confirm_password"]
        if not username or not password:
            flash("Username and password are required.", "error")
            return render_template("auth.html", mode="register")
        if password != confirm:
            flash("Passwords do not match.", "error")
            return render_template("auth.html", mode="register")
        db = get_db()
        if db.execute("SELECT id FROM users WHERE username = ?", (username,)).fetchone():
            db.close()
            flash("Username already taken.", "error")
            return render_template("auth.html", mode="register")
        db.execute(
            "INSERT INTO users (username, password_hash) VALUES (?, ?)",
            (username, generate_password_hash(password, method="pbkdf2:sha256"))
        )
        db.commit()
        user = db.execute("SELECT id FROM users WHERE username = ?", (username,)).fetchone()
        db.close()
        session["user_id"] = user["id"]
        session["username"] = username
        flash(f"Welcome, {username}!", "success")
        return redirect(url_for("index"))
    return render_template("auth.html", mode="register")


@app.route("/login", methods=["GET", "POST"])
def login():
    if "user_id" in session:
        return redirect(url_for("index"))
    if request.method == "POST":
        username = request.form["username"].strip()
        password = request.form["password"]
        db = get_db()
        user = db.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
        db.close()
        if not user or not check_password_hash(user["password_hash"], password):
            flash("Invalid username or password.", "error")
            return render_template("auth.html", mode="login")
        session["user_id"] = user["id"]
        session["username"] = user["username"]
        flash(f"Welcome back, {username}!", "success")
        return redirect(url_for("index"))
    return render_template("auth.html", mode="login")


@app.route("/logout", methods=["POST"])
def logout():
    session.clear()
    flash("Logged out.", "success")
    return redirect(url_for("login"))


# ---------- Task routes ----------

@app.route("/")
@login_required
def index():
    status_filter = request.args.get("status", "")
    db = get_db()
    if status_filter:
        tasks = db.execute(
            "SELECT * FROM tasks WHERE user_id = ? AND status = ? ORDER BY created_at DESC",
            (session["user_id"], status_filter)
        ).fetchall()
    else:
        tasks = db.execute(
            "SELECT * FROM tasks WHERE user_id = ? ORDER BY created_at DESC",
            (session["user_id"],)
        ).fetchall()
    db.close()
    return render_template("index.html", tasks=tasks, status_filter=status_filter)


@app.route("/create", methods=["GET", "POST"])
@login_required
def create():
    if request.method == "POST":
        title = request.form["title"].strip()
        description = request.form.get("description", "").strip()
        status = request.form.get("status", "pending")
        if not title:
            flash("Title is required.", "error")
            return render_template("form.html", action="Create", task=None)
        db = get_db()
        db.execute(
            "INSERT INTO tasks (user_id, title, description, status) VALUES (?, ?, ?, ?)",
            (session["user_id"], title, description, status)
        )
        db.commit()
        db.close()
        flash("Task created.", "success")
        return redirect(url_for("index"))
    return render_template("form.html", action="Create", task=None)


@app.route("/edit/<int:task_id>", methods=["GET", "POST"])
@login_required
def edit(task_id):
    db = get_db()
    task = db.execute(
        "SELECT * FROM tasks WHERE id = ? AND user_id = ?",
        (task_id, session["user_id"])
    ).fetchone()
    if not task:
        db.close()
        flash("Task not found.", "error")
        return redirect(url_for("index"))
    if request.method == "POST":
        title = request.form["title"].strip()
        description = request.form.get("description", "").strip()
        status = request.form.get("status", "pending")
        if not title:
            flash("Title is required.", "error")
            return render_template("form.html", action="Edit", task=task)
        db.execute(
            "UPDATE tasks SET title = ?, description = ?, status = ? WHERE id = ? AND user_id = ?",
            (title, description, status, task_id, session["user_id"])
        )
        db.commit()
        db.close()
        flash("Task updated.", "success")
        return redirect(url_for("index"))
    db.close()
    return render_template("form.html", action="Edit", task=task)


@app.route("/delete/<int:task_id>", methods=["POST"])
@login_required
def delete(task_id):
    db = get_db()
    db.execute(
        "DELETE FROM tasks WHERE id = ? AND user_id = ?",
        (task_id, session["user_id"])
    )
    db.commit()
    db.close()
    flash("Task deleted.", "success")
    return redirect(url_for("index"))


if __name__ == "__main__":
    init_db()
    app.run(debug=True)
