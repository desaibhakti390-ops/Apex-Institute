import os, secrets, sqlite3
from functools import wraps
from flask import (Flask, render_template, request, redirect,
                   url_for, session, flash, g, abort)
from werkzeug.security import generate_password_hash, check_password_hash

DB = os.path.join(os.path.dirname(os.path.abspath(__file__)), "db.sqlite")
DEPTS = ["CSE", "ISE", "ECE", "EEE", "ME", "CIVIL"]
FIELDS = ["usn", "name", "department", "semester", "email", "phone"]
PER_PAGE = 8

app = Flask(__name__)
app.config["SECRET_KEY"] = os.environ.get("SECRET_KEY", secrets.token_hex(32))


def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(DB)
        g.db.row_factory = sqlite3.Row
    return g.db


@app.teardown_appcontext
def close_db(_):
    db = g.pop("db", None)
    if db:
        db.close()


def init_db():
    new = not os.path.exists(DB)
    con = sqlite3.connect(DB)
    con.executescript("""
        CREATE TABLE IF NOT EXISTS users(
            username TEXT PRIMARY KEY, password TEXT NOT NULL, role TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS students(
            id INTEGER PRIMARY KEY AUTOINCREMENT, usn TEXT UNIQUE NOT NULL,
            name TEXT NOT NULL, department TEXT NOT NULL,
            semester INTEGER NOT NULL, email TEXT NOT NULL, phone TEXT NOT NULL);
    """)
    for user, pwd, role in [("admin", "admin123", "admin"),
                            ("student", "student123", "student")]:
        con.execute("INSERT OR IGNORE INTO users VALUES (?,?,?)",
                    (user, generate_password_hash(pwd), role))
    if new:  # sample data so the charts are not empty
        names = ["Aarav", "Diya", "Rohan", "Sneha", "Kiran", "Meera",
                 "Arjun", "Priya", "Nikhil", "Ananya", "Vikram", "Isha"]
        for i, n in enumerate(names):
            con.execute(
                "INSERT INTO students(usn,name,department,semester,email,phone) "
                "VALUES (?,?,?,?,?,?)",
                (f"1AB23XX{i+1:03}", n, DEPTS[i % 6], i % 8 + 1,
                 f"{n.lower()}@example.com", "9000000000"))
    con.commit()
    con.close()


@app.before_request
def csrf_protect():
    session.setdefault("csrf", secrets.token_hex(16))
    if request.method == "POST" and request.form.get("csrf") != session["csrf"]:
        abort(400)


def login_required(admin=False):
    def decorator(view):
        @wraps(view)
        def wrapped(*args, **kwargs):
            if "user" not in session:
                flash("Please log in to continue.", "warning")
                return redirect(url_for("login"))
            if admin and session["role"] != "admin":
                abort(403)
            return view(*args, **kwargs)
        return wrapped
    return decorator


@app.route("/")
def index():
    return render_template("index.html", depts=DEPTS)


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        user = get_db().execute("SELECT * FROM users WHERE username=?",
                                (request.form["username"],)).fetchone()
        if user and check_password_hash(user["password"], request.form["password"]):
            session.clear()
            session.update(user=user["username"], role=user["role"])
            flash("Login successful.", "success")
            return redirect(url_for("home"))
        flash("Invalid username or password.", "danger")
    return render_template("login.html")


@app.route("/logout", methods=["POST"])
def logout():
    session.clear()
    return redirect(url_for("index"))


@app.route("/home")
@login_required()
def home():
    return render_template("home.html")


@app.route("/dashboard")
@login_required()
def dashboard():
    db = get_db()
    def counts(col):  # col is only ever a fixed name from this function
        return dict(db.execute(
            f"SELECT {col}, COUNT(*) FROM students GROUP BY {col}").fetchall())
    d, s = counts("department"), counts("semester")
    return render_template(
        "dashboard.html", total=sum(d.values()), depts=DEPTS,
        dept_data=[d.get(x, 0) for x in DEPTS],
        sem_data=[s.get(i, 0) for i in range(1, 9)])


@app.route("/students")
@login_required()
def view():
    q = request.args.get("q", "").strip()
    dept = request.args.get("department", "")
    sem = request.args.get("semester", "")
    where, params = [], []
    if q:
        where.append("(name LIKE ? OR usn LIKE ?)")
        params += [f"%{q}%", f"%{q}%"]
    if dept:
        where.append("department=?")
        params.append(dept)
    if sem:
        where.append("semester=?")
        params.append(sem)
    clause = " WHERE " + " AND ".join(where) if where else ""
    db = get_db()
    total = db.execute("SELECT COUNT(*) FROM students" + clause, params).fetchone()[0]
    pages = max(1, (total + PER_PAGE - 1) // PER_PAGE)
    page = min(max(1, request.args.get("page", 1, type=int)), pages)
    rows = db.execute(
        f"SELECT * FROM students{clause} ORDER BY usn LIMIT ? OFFSET ?",
        params + [PER_PAGE, (page - 1) * PER_PAGE]).fetchall()
    return render_template("view.html", rows=rows, q=q, dept=dept, sem=sem,
                           page=page, pages=pages, total=total, depts=DEPTS)


def read_form():
    s = {k: request.form.get(k, "").strip() for k in FIELDS}
    s["usn"] = s["usn"].upper()
    valid = (all(s.values()) and s["department"] in DEPTS
             and s["semester"] in [str(i) for i in range(1, 9)])
    return s, valid


def save(sql, values, message):
    try:
        with get_db() as db:
            db.execute(sql, values)
    except sqlite3.IntegrityError:
        flash("That USN already exists.", "danger")
        return False
    flash(message, "success")
    return True


def find(sid):
    row = get_db().execute("SELECT * FROM students WHERE id=?", (sid,)).fetchone()
    return row or abort(404)


@app.route("/students/add", methods=["GET", "POST"])
@login_required(admin=True)
def add():
    s = {}
    if request.method == "POST":
        s, valid = read_form()
        if not valid:
            flash("Please fill in all fields correctly.", "danger")
        elif save("INSERT INTO students(usn,name,department,semester,email,phone) "
                  "VALUES (?,?,?,?,?,?)", [s[k] for k in FIELDS], "Student added."):
            return redirect(url_for("view"))
    return render_template("add.html", s=s, depts=DEPTS)


@app.route("/students/<int:sid>/update", methods=["GET", "POST"])
@login_required(admin=True)
def update(sid):
    s = find(sid)
    if request.method == "POST":
        s, valid = read_form()
        if not valid:
            flash("Please fill in all fields correctly.", "danger")
        elif save("UPDATE students SET usn=?,name=?,department=?,semester=?,"
                  "email=?,phone=? WHERE id=?",
                  [s[k] for k in FIELDS] + [sid], "Student updated."):
            return redirect(url_for("view"))
    return render_template("update.html", s=s, depts=DEPTS)


@app.route("/students/<int:sid>/delete", methods=["GET", "POST"])
@login_required(admin=True)
def delete(sid):
    s = find(sid)
    if request.method == "POST":
        save("DELETE FROM students WHERE id=?", [sid], "Student deleted.")
        return redirect(url_for("view"))
    return render_template("delete.html", s=s)


init_db()

if __name__ == "__main__":
    app.run()