import csv, io, os, secrets, sqlite3, time, getpass
from datetime import date
from flask import Flask, request, redirect, session, g, abort, flash, Response, render_template_string
from werkzeug.security import generate_password_hash, check_password_hash

BASE = os.path.dirname(os.path.abspath(__file__))
DB = os.path.join(BASE, "myerp.db")
app = Flask(__name__)
KEY_FILE = os.path.join(BASE, "secret.key")
if not os.path.exists(KEY_FILE):
    with open(KEY_FILE, "w") as fh:
        fh.write(secrets.token_hex(32))
with open(KEY_FILE) as fh:
    app.secret_key = fh.read().strip()

SCHEMA = """
CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, username TEXT UNIQUE, password TEXT, role TEXT);
CREATE TABLE IF NOT EXISTS items(id INTEGER PRIMARY KEY, name TEXT, unit TEXT, price REAL, reorder_level REAL);
CREATE TABLE IF NOT EXISTS vendors(id INTEGER PRIMARY KEY, name TEXT, phone TEXT, city TEXT);
CREATE TABLE IF NOT EXISTS customers(id INTEGER PRIMARY KEY, name TEXT, phone TEXT, city TEXT);
CREATE TABLE IF NOT EXISTS purchases(id INTEGER PRIMARY KEY, entry_date TEXT, vendor_id INTEGER, item_id INTEGER, qty REAL, rate REAL);
CREATE TABLE IF NOT EXISTS sales(id INTEGER PRIMARY KEY, entry_date TEXT, customer_id INTEGER, item_id INTEGER, qty REAL, rate REAL);
CREATE TABLE IF NOT EXISTS employees(id INTEGER PRIMARY KEY, name TEXT, department TEXT, phone TEXT, salary REAL);
CREATE TABLE IF NOT EXISTS attendance(id INTEGER PRIMARY KEY, entry_date TEXT, employee_id INTEGER, status TEXT);
CREATE TABLE IF NOT EXISTS expenses(id INTEGER PRIMARY KEY, entry_date TEXT, title TEXT, amount REAL);
"""

# Each menu: (label, type). "ref:x" means a dropdown taken from table x.
MODULES = {
    "items": ("Items", [("name","text"),("unit","text"),("price","number"),("reorder_level","number")]),
    "vendors": ("Vendors", [("name","text"),("phone","text"),("city","text")]),
    "purchases": ("Purchases", [("entry_date","date"),("vendor_id","ref:vendors"),("item_id","ref:items"),("qty","number"),("rate","number")]),
    "customers": ("Customers", [("name","text"),("phone","text"),("city","text")]),
    "sales": ("Sales", [("entry_date","date"),("customer_id","ref:customers"),("item_id","ref:items"),("qty","number"),("rate","number")]),
    "employees": ("Employees", [("name","text"),("department","text"),("phone","text"),("salary","number")]),
    "attendance": ("Attendance", [("entry_date","date"),("employee_id","ref:employees"),("status","choice:Present,Absent,Half day,Leave")]),
    "expenses": ("Expenses", [("entry_date","date"),("title","text"),("amount","number")]),
}

STOCK = """SELECT i.name, i.unit, i.reorder_level,
 COALESCE((SELECT SUM(qty) FROM purchases WHERE item_id=i.id),0) AS bought,
 COALESCE((SELECT SUM(qty) FROM sales WHERE item_id=i.id),0) AS sold
 FROM items i ORDER BY i.name"""

def db():
    if "db" not in g:
        g.db = sqlite3.connect(DB)
        g.db.row_factory = sqlite3.Row
    return g.db

@app.teardown_appcontext
def close(_):
    if "db" in g:
        g.db.close()

with sqlite3.connect(DB) as con:
    con.executescript(SCHEMA)

def label(f):
    return f.replace("_id", "").replace("entry_date", "date").replace("_", " ").title()

LAYOUT = """<!doctype html><title>My ERP</title>
<meta name="viewport" content="width=device-width,initial-scale=1">
<style>
body{margin:0;font-family:Segoe UI,Arial;background:#f4f6f8;display:flex;flex-wrap:wrap}
nav{width:190px;background:#1f3a4d;min-height:100vh;padding:12px}
nav b{color:#fff;font-size:20px;display:block;margin:6px 8px 14px}
nav a{display:block;color:#d5e3ee;text-decoration:none;padding:8px;border-radius:4px}
nav a:hover{background:#2f5873}
main{flex:1;min-width:300px;padding:20px;overflow-x:auto}
table{border-collapse:collapse;background:#fff;width:100%}
th,td{border:1px solid #ddd;padding:8px;text-align:left}th{background:#e8eef3}
input,select{padding:8px;margin:4px;border:1px solid #bbb;border-radius:4px}
button,.btn{padding:8px 14px;background:#1f6f8b;color:#fff;border:0;border-radius:4px;cursor:pointer;text-decoration:none}
.card{display:inline-block;background:#fff;padding:16px 24px;margin:6px;border-radius:6px;box-shadow:0 1px 3px #0002}
.card h3{margin:0;font-size:24px}.msg{background:#fff3cd;padding:10px}
td form{display:inline}
@media print{nav,form,.btn{display:none}}
</style>
{% if session.user %}<nav><b>My ERP</b><a href="/">Dashboard</a>
{% for k, m in modules.items() %}<a href="/m/{{k}}">{{m[0]}}</a>{% endfor %}
<a href="/stock">Stock Report</a><a href="/payroll">Payroll</a><a href="/reports">Profit Report</a>
{% if session.role == 'admin' %}<a href="/users">Users</a>{% endif %}
<a href="/password">Change Password</a><a href="/logout">Logout ({{session.user}})</a></nav>{% endif %}
<main>{% for m in get_flashed_messages() %}<p class="msg">{{m}}</p>{% endfor %}BODY</main>"""

def page(body, **kw):
    return render_template_string(LAYOUT.replace("BODY", body), modules=MODULES, label=label, **kw)

@app.context_processor
def csrf_ctx():
    session.setdefault("token", secrets.token_hex(16))
    return {"token": session["token"]}

@app.before_request
def guard():
    if request.method == "POST" and request.form.get("token") != session.get("token"):
        abort(400)
    if request.endpoint in ("login", "setup", "static"):
        return
    user = db().execute("SELECT * FROM users WHERE id=?", (session.get("uid"),)).fetchone()
    if not user:
        session.clear()
        return redirect("/login")

TOKEN = '<input type="hidden" name="token" value="{{token}}">'
AUTH = """<h2>{{title}}</h2><form method="post">""" + TOKEN + """
<input name="username" placeholder="Username" required>
<input name="password" type="password" placeholder="Password" required>
<button>{{title}}</button></form>"""

def has_users():
    return db().execute("SELECT 1 FROM users").fetchone() is not None

def add_user(name, pw, role):
    if len(pw) < 6:
        flash("Password must be at least 6 characters.")
        return False
    try:
        with db():
            db().execute("INSERT INTO users(username,password,role) VALUES(?,?,?)",
                         (name, generate_password_hash(pw), role))
        return True
    except sqlite3.IntegrityError:
        flash("That username already exists.")
        return False

@app.route("/setup", methods=["GET", "POST"])
def setup():
    if has_users():
        return redirect("/login")
    if request.method == "POST" and add_user(request.form["username"].strip(), request.form["password"], "admin"):
        flash("Admin created. Please log in.")
        return redirect("/login")
    return page(AUTH, title="Create admin account")

FAILS = {}

@app.route("/login", methods=["GET", "POST"])
def login():
    if not has_users():
        return redirect("/setup")
    if request.method == "POST":
        name = request.form["username"].strip()
        count, since = FAILS.get(name, (0, 0))
        if count >= 5 and time.time() - since < 300:
            flash("Too many wrong tries. Wait 5 minutes.")
            return page(AUTH, title="Login")
        u = db().execute("SELECT * FROM users WHERE username=?", (request.form["username"].strip(),)).fetchone()
        if u and check_password_hash(u["password"], request.form["password"]):
            FAILS.pop(name, None)
            session.clear()
            session.update(uid=u["id"], user=u["username"], role=u["role"])
            return redirect("/")
        FAILS[name] = (count + 1 if time.time() - since < 300 else 1, time.time())
        flash("Wrong username or password.")
    return page(AUTH, title="Login")

@app.route("/logout")
def logout():
    session.clear()
    return redirect("/login")

def one(sql, *a):
    return db().execute(sql, a).fetchone()[0]

@app.route("/")
def dashboard():
    month = date.today().strftime("%Y-%m") + "%"
    cards = [("Items", one("SELECT COUNT(*) FROM items")),
             ("Customers", one("SELECT COUNT(*) FROM customers")),
             ("Employees", one("SELECT COUNT(*) FROM employees")),
             ("Sales this month", "%.2f" % one("SELECT COALESCE(SUM(qty*rate),0) FROM sales WHERE entry_date LIKE ?", month)),
             ("Purchases this month", "%.2f" % one("SELECT COALESCE(SUM(qty*rate),0) FROM purchases WHERE entry_date LIKE ?", month))]
    low = [r for r in db().execute(STOCK) if r["bought"] - r["sold"] <= (r["reorder_level"] or 0)]
    return page("""<h2>Dashboard</h2>{% for n, v in cards %}<div class="card">{{n}}<h3>{{v}}</h3></div>{% endfor %}
<h3>Low stock</h3><table><tr><th>Item</th><th>In stock</th></tr>
{% for r in low %}<tr><td>{{r.name}}</td><td>{{r.bought - r.sold}} {{r.unit}}</td></tr>{% else %}<tr><td colspan="2">No low stock</td></tr>{% endfor %}</table>""",
                cards=cards, low=low)

def options(kind):
    if kind.startswith("ref:"):
        t = kind[4:]
        return [(r["id"], r["name"]) for r in db().execute(f"SELECT id,name FROM {t} ORDER BY name")]
    if kind.startswith("choice:"):
        return [(c, c) for c in kind[7:].split(",")]
    return None

def read_form(mod, fields, rid):
    values = []
    for f, kind in fields:
        v = request.form.get(f, "").strip()
        if not v:
            return None, f"{label(f)} is required."
        if kind == "number":
            try:
                v = float(v)
            except ValueError:
                return None, f"{label(f)} must be a number."
            if not 0 <= v < 1e12 or (f == "qty" and v == 0):
                return None, f"{label(f)} is out of range."
        opts = options(kind)
        if opts is not None and v not in [str(k) for k, _ in opts]:
            return None, f"Choose a valid {label(f)}."
        values.append(v)
    data = dict(zip([f for f, _ in fields], values))
    if mod == "leaves" and data["to_date"] < data["from_date"]:
        return None, "To date is before from date."
    return values, None

def rows_for(mod, fields, q=""):
    cols, joins = ["t.id"], []
    for f, kind in fields:
        if kind.startswith("ref:"):
            a = "j_" + f
            cols.append(f"{a}.name AS {f}")
            joins.append(f"LEFT JOIN {kind[4:]} {a} ON {a}.id=t.{f}")
        else:
            cols.append(f"t.{f}")
    if mod in ("purchases", "sales"):
        cols.append("t.qty*t.rate AS total")
    rows = db().execute(f"SELECT {','.join(cols)} FROM {mod} t {' '.join(joins)} ORDER BY t.id DESC").fetchall()
    if q:
        rows = [r for r in rows if q.lower() in " ".join(str(v) for v in tuple(r)[1:]).lower()]
    return rows

@app.route("/m/<mod>", methods=["GET", "POST"])
@app.route("/m/<mod>/<int:rid>", methods=["GET", "POST"])
def module(mod, rid=None):
    if mod not in MODULES:
        abort(404)
    title, fields = MODULES[mod]
    record = None
    if rid:
        record = db().execute(f"SELECT * FROM {mod} WHERE id=?", (rid,)).fetchone() or abort(404)
    if request.method == "POST":
        values, error = read_form(mod, fields, rid)
        if error:
            flash(error)
        else:
            names = [f for f, _ in fields]
            try:
                with db():
                    if rid:
                        db().execute(f"UPDATE {mod} SET {','.join(n+'=?' for n in names)} WHERE id=?", values + [rid])
                    else:
                        db().execute(f"INSERT INTO {mod}({','.join(names)}) VALUES({','.join('?'*len(names))})", values)
                    check_stock()
                flash("Saved.")
                return redirect(f"/m/{mod}")
            except ValueError as e:
                flash(str(e))
    current = {}
    for f, kind in fields:
        current[f] = request.form.get(f) or (record[f] if record else (date.today().isoformat() if kind == "date" else ""))
    q = request.args.get("q", "")
    rows = rows_for(mod, fields, q)
    heads = [label(f) for f, _ in fields] + (["Total"] if mod in ("purchases", "sales") else [])
    return page("""<h2>{{title}}</h2><form method="post">""" + TOKEN + """
<fieldset><legend>General data</legend><div class="grid">{% for f, kind in fields %}<label><span>{{label(f)}}</span>
 {% set opts = options(kind) %}
 {% if opts is not none %}<select name="{{f}}" required><option value="">-- select --</option>
  {% for k, v in opts %}<option value="{{k}}" {% if k|string == current[f]|string %}selected{% endif %}>{{v}}</option>{% endfor %}</select>
 {% else %}<input name="{{f}}" type="{{kind}}" step="any" value="{{current[f]}}" required>{% endif %}</label>
{% endfor %}</div></fieldset><button>{{'Update' if rid else 'Add'}}</button></form>
<form><input name="q" placeholder="Search" value="{{q}}"><button>Search</button>
<a class="btn" href="/export/{{mod}}">Download CSV</a></form><br>
<table><tr>{% for h in heads %}<th>{{h}}</th>{% endfor %}<th>Action</th></tr>
{% for r in rows %}<tr>{% for v in (r|list)[1:] %}<td>{{v if v is not none else '(deleted)'}}</td>{% endfor %}<td>
<a href="/m/{{mod}}/{{r.id}}">Edit</a>
{% if session.role == 'admin' %}<form method="post" action="/delete/{{mod}}/{{r.id}}" onsubmit="return confirm('Delete this record?')">""" + TOKEN + """<button>Delete</button></form>{% endif %}
</td></tr>{% endfor %}</table>""",
                title=title, fields=fields, options=options, current=current, rid=rid, q=q, mod=mod, heads=heads, rows=rows)

@app.route("/delete/<mod>/<int:rid>", methods=["POST"])
def delete(mod, rid):
    if mod not in MODULES or session.get("role") != "admin":
        abort(403)
    for other, (_, fields) in MODULES.items():
        for f, kind in fields:
            if kind == f"ref:{mod}" and one(f"SELECT COUNT(*) FROM {other} WHERE {f}=?", rid):
                flash(f"Cannot delete: this record is used in {MODULES[other][0]}.")
                return redirect(f"/m/{mod}")
    try:
        with db():
            db().execute(f"DELETE FROM {mod} WHERE id=?", (rid,))
            check_stock()
    except ValueError:
        flash("Cannot delete: this stock has already been used.")
        return redirect(f"/m/{mod}")
    flash("Deleted.")
    return redirect(f"/m/{mod}")

@app.route("/export/<mod>")
def export(mod):
    if mod not in MODULES:
        abort(404)
    fields = MODULES[mod][1]
    out = io.StringIO()
    w = csv.writer(out)
    w.writerow([label(f) for f, _ in fields] + (["Total"] if mod in ("purchases", "sales") else []))
    for r in rows_for(mod, fields):
        # stop Excel from treating typed text as a formula
        w.writerow(["'" + v if isinstance(v, str) and v[:1] in "=+-@" else v for v in tuple(r)[1:]])
    return Response("\ufeff" + out.getvalue(), mimetype="text/csv",
                    headers={"Content-Disposition": f"attachment; filename={mod}.csv"})

PRINT = '<button onclick="print()">Print</button>'

@app.route("/stock")
def stock():
    return page("""<h2>Stock Report</h2><table><tr><th>Item</th><th>Unit</th><th>Purchased</th><th>Sold</th><th>In stock</th></tr>
{% for r in rows %}<tr><td>{{r.name}}</td><td>{{r.unit}}</td><td>{{r.bought}}</td><td>{{r.sold}}</td><td>{{r.bought - r.sold}}</td></tr>{% endfor %}</table><br>""" + PRINT,
                rows=db().execute(STOCK).fetchall())

@app.route("/payroll")
def payroll():
    month = request.args.get("month") or date.today().strftime("%Y-%m")
    rows = []
    for e in db().execute("SELECT * FROM employees ORDER BY name").fetchall():
        def count(s):
            return one("SELECT COUNT(DISTINCT entry_date) FROM attendance WHERE employee_id=? AND status=? AND entry_date LIKE ?",
                       e["id"], s, month + "%")
        absent, half = count("Absent"), count("Half day")
        cut = e["salary"] / 30 * (absent + half / 2)
        rows.append((e["name"], e["salary"], absent, half, max(e["salary"] - cut, 0)))
    return page("""<h2>Payroll</h2><form><input type="month" name="month" value="{{month}}"><button>Show</button></form>
<table><tr><th>Employee</th><th>Monthly salary</th><th>Absent</th><th>Half days</th><th>Net pay</th></tr>
{% for n, s, a, h, net in rows %}<tr><td>{{n}}</td><td>{{'%.2f'|format(s)}}</td><td>{{a}}</td><td>{{h}}</td><td>{{'%.2f'|format(net)}}</td></tr>{% endfor %}</table>
<p>Net pay = salary minus (salary / 30) for each absent day, and half that for a half day. Leave is paid.</p>""" + PRINT,
                month=month, rows=rows)

@app.route("/reports")
def reports():
    start = request.args.get("start") or date.today().replace(day=1).isoformat()
    end = request.args.get("end") or date.today().isoformat()
    def total(expr, table):
        return one(f"SELECT COALESCE(SUM({expr}),0) FROM {table} WHERE entry_date BETWEEN ? AND ?", start, end)
    s, p, x = total("qty*rate", "sales"), total("qty*rate", "purchases"), total("amount", "expenses")
    return page("""<h2>Profit Report</h2><form><input type="date" name="start" value="{{start}}">
<input type="date" name="end" value="{{end}}"><button>Show</button></form>
<table>{% for n, v in data %}<tr><th>{{n}}</th><td>{{'%.2f'|format(v)}}</td></tr>{% endfor %}</table>
<p>This is a simple cash view (sales - purchases - expenses). Salaries count only if added under Expenses.</p>""" + PRINT,
                start=start, end=end, data=[("Sales", s), ("Purchases", p), ("Expenses", x), ("Balance", s - p - x)])

@app.route("/users", methods=["GET", "POST"])
def users():
    if session.get("role") != "admin":
        abort(403)
    if request.method == "POST":
        role = "admin" if request.form.get("role") == "admin" else "staff"
        if add_user(request.form["username"].strip(), request.form["password"], role):
            flash("User added.")
        return redirect("/users")
    return page("""<h2>Users</h2><form method="post">""" + TOKEN + """
<input name="username" placeholder="Username" required><input name="password" type="password" placeholder="Password" required>
<select name="role"><option>staff</option><option>admin</option></select><button>Add user</button></form>
<table><tr><th>Username</th><th>Role</th><th>Action</th></tr>{% for u in rows %}<tr><td>{{u.username}}</td><td>{{u.role}}</td><td>
{% if u.id != session.uid %}<form method="post" action="/users/delete/{{u.id}}">""" + TOKEN + """<button>Delete</button></form>{% endif %}</td></tr>{% endfor %}</table>""",
                rows=db().execute("SELECT * FROM users").fetchall())

@app.route("/users/delete/<int:uid>", methods=["POST"])
def delete_user(uid):
    if session.get("role") != "admin" or uid == session["uid"]:
        abort(403)
    with db():
        db().execute("DELETE FROM users WHERE id=?", (uid,))
    return redirect("/users")

@app.route("/password", methods=["GET", "POST"])
def password():
    if request.method == "POST":
        u = db().execute("SELECT * FROM users WHERE id=?", (session["uid"],)).fetchone()
        new = request.form["new"]
        if not check_password_hash(u["password"], request.form["old"]):
            flash("Old password is wrong.")
        elif len(new) < 6:
            flash("Password must be at least 6 characters.")
        else:
            with db():
                db().execute("UPDATE users SET password=? WHERE id=?", (generate_password_hash(new), u["id"]))
            flash("Password changed.")
    return page("""<h2>Change Password</h2><form method="post">""" + TOKEN + """
<input type="password" name="old" placeholder="Old password" required>
<input type="password" name="new" placeholder="New password" required><button>Change</button></form>""")

# ---------------- PRACTICE ACCOUNTING (double entry + GST) ----------------
from decimal import Decimal, InvalidOperation, ROUND_HALF_UP

# group: (nature, section)  section: T = trading, P = profit & loss, B = balance sheet
GROUPS = {
    "Capital Account": ("L","B"), "Loans (Liability)": ("L","B"), "Current Liabilities": ("L","B"),
    "Sundry Creditors": ("L","B"), "Duties & Taxes": ("L","B"), "Provisions": ("L","B"),
    "Fixed Assets": ("A","B"), "Investments": ("A","B"), "Current Assets": ("A","B"),
    "Sundry Debtors": ("A","B"), "Cash-in-Hand": ("A","B"), "Bank Accounts": ("A","B"),
    "Sales Accounts": ("I","T"), "Direct Incomes": ("I","T"),
    "Opening Stock": ("E","T"), "Purchase Accounts": ("E","T"), "Direct Expenses": ("E","T"),
    "Indirect Incomes": ("I","P"), "Indirect Expenses": ("E","P"),
}
MONEY = ("Cash-in-Hand", "Bank Accounts")
VTYPES = ["Receipt", "Payment", "Contra", "Journal"]
GSTTYPES = ["Purchase", "Sales", "Debit Note (purchase return)", "Credit Note (sales return)"]
DEFAULTS = [("Cash","Cash-in-Hand"),("Bank","Bank Accounts"),("Capital","Capital Account"),("Drawings","Capital Account"),
    ("Sales","Sales Accounts"),("Sales Return","Sales Accounts"),("Purchases","Purchase Accounts"),("Purchase Return","Purchase Accounts"),
    ("Opening Stock","Opening Stock"),("Wages","Direct Expenses"),("Carriage Inwards","Direct Expenses"),
    ("Salaries","Indirect Expenses"),("Rent","Indirect Expenses"),("Electricity Charges","Indirect Expenses"),
    ("Depreciation","Indirect Expenses"),("Commission Received","Indirect Incomes"),("Discount Received","Indirect Incomes"),
    ("Discount Allowed","Indirect Expenses"),("Furniture","Fixed Assets"),("Machinery","Fixed Assets"),
    ("Input CGST","Duties & Taxes"),("Input SGST","Duties & Taxes"),("Input IGST","Duties & Taxes"),
    ("Output CGST","Duties & Taxes"),("Output SGST","Duties & Taxes"),("Output IGST","Duties & Taxes")]

with sqlite3.connect(DB) as con:
    con.executescript("""
    CREATE TABLE IF NOT EXISTS ledgers(id INTEGER PRIMARY KEY, name TEXT UNIQUE COLLATE NOCASE, grp TEXT, opening INTEGER DEFAULT 0);
    CREATE TABLE IF NOT EXISTS vouchers(id INTEGER PRIMARY KEY, entry_date TEXT, vtype TEXT, narration TEXT);
    CREATE TABLE IF NOT EXISTS vlines(id INTEGER PRIMARY KEY, voucher_id INTEGER, ledger_id INTEGER, amount INTEGER);
    CREATE TABLE IF NOT EXISTS settings(key TEXT PRIMARY KEY, value INTEGER);
    """)
    con.executemany("INSERT OR IGNORE INTO ledgers(name,grp) VALUES(?,?)", DEFAULTS)

# amounts are stored in paise; debit is positive, credit is negative
def paise(text):
    try:
        v = Decimal(str(text).strip() or "0")
        if not v.is_finite() or v < 0 or v >= Decimal("1e11"):
            return None
        return int((v * 100).quantize(Decimal(1), ROUND_HALF_UP))
    except InvalidOperation:
        return None

def money(p):
    return f"{p/100:,.2f}"

def drcr(p):
    return f"{money(abs(p))} {'Dr' if p > 0 else 'Cr'}" if p else "0.00"

app.jinja_env.filters.update(money=money, drcr=drcr)

def ledgers():
    return db().execute("""SELECT l.*, l.opening + COALESCE((SELECT SUM(amount) FROM vlines WHERE ledger_id=l.id),0) AS bal
        FROM ledgers l ORDER BY l.name""").fetchall()

def save_voucher(d, vtype, narration, lines):
    with db():
        vid = db().execute("INSERT INTO vouchers(entry_date,vtype,narration) VALUES(?,?,?)", (d, vtype, narration)).lastrowid
        db().executemany("INSERT INTO vlines(voucher_id,ledger_id,amount) VALUES(?,?,?)", [(vid, l, a) for l, a in lines])
    return vid

def valid_date(d):
    try:
        date.fromisoformat(d)
        return True
    except ValueError:
        return False

def check_lines(vtype, lines, groups):
    if len(lines) < 2: return "Enter at least one debit and one credit."
    if sum(a for _, a in lines) != 0: return "Total debit and total credit are not equal."
    drs = [groups[l] in MONEY for l, a in lines if a > 0]
    crs = [groups[l] in MONEY for l, a in lines if a < 0]
    if vtype == "Contra" and not all(drs + crs): return "Contra is only between Cash and Bank."
    if vtype == "Receipt" and not any(drs): return "In a Receipt, debit Cash or Bank."
    if vtype == "Payment" and not any(crs): return "In a Payment, credit Cash or Bank."
    if vtype == "Journal" and any(drs + crs): return "Journal cannot use Cash or Bank. Use Receipt, Payment or Contra."

HELP = {"Receipt": "Money coming in: Dr Cash/Bank, Cr the giver or income.",
        "Payment": "Money going out: Dr the receiver or expense, Cr Cash/Bank.",
        "Contra": "Cash deposited or withdrawn: Dr where money goes, Cr where it comes from.",
        "Journal": "No cash or bank: depreciation, outstanding expenses and other adjustments."}

@app.route("/a/voucher", methods=["GET", "POST"])
def voucher():
    leds = ledgers()
    groups = {r["id"]: r["grp"] for r in leds}
    vtype = request.values.get("type", "Receipt")
    if vtype not in VTYPES: abort(404)
    if request.method == "POST":
        lines, error = [], None
        for side, lid, amt in zip(request.form.getlist("side"), request.form.getlist("ledger"), request.form.getlist("amount")):
            if not lid and not amt: continue
            a = paise(amt)
            if not lid.isdigit() or int(lid) not in groups or not a or side not in ("Dr", "Cr"):
                error = "Each line needs an account and an amount above zero."
                break
            lines.append((int(lid), a if side == "Dr" else -a))
        d = request.form.get("entry_date", "")
        error = error or (None if valid_date(d) else "Enter a valid date.") or check_lines(vtype, lines, groups)
        if not error:
            vid = save_voucher(d, vtype, request.form.get("narration", ""), lines)
            flash(f"{vtype} voucher No. {vid} saved.")
            return redirect(f"/a/voucher?type={vtype}")
        flash(error)
    keep = list(zip(request.form.getlist("side"), request.form.getlist("ledger"), request.form.getlist("amount")))
    while len(keep) < 6:
        keep.append(("Dr" if not keep else "Cr", "", ""))
    return page("""<h2>Voucher Entry: {{vtype}}</h2>
<p>{% for t in types %}<a class="btn" href="/a/voucher?type={{t}}">{{t}}</a> {% endfor %}</p><p>{{help[vtype]}}</p>
<form method="post">""" + TOKEN + """<input type="hidden" name="type" value="{{vtype}}">
Date <input type="date" name="entry_date" value="{{request.form.get('entry_date', today)}}" required>
<table><tr><th>Dr/Cr</th><th>Account</th><th>Amount</th></tr>
{% for side, lid, amt in keep %}<tr><td><select name="side">{% for s in ['Dr','Cr'] %}<option {% if s==side %}selected{% endif %}>{{s}}</option>{% endfor %}</select></td>
<td><select name="ledger"><option value="">-- select --</option>{% for l in leds %}<option value="{{l.id}}" {% if l.id|string==lid %}selected{% endif %}>{{l.name}}</option>{% endfor %}</select></td>
<td><input name="amount" type="number" step="0.01" min="0" value="{{amt}}"></td></tr>{% endfor %}</table>
<input name="narration" placeholder="Narration" size="60" value="{{request.form.get('narration','')}}"><button>Save voucher</button></form>""",
        vtype=vtype, types=VTYPES, help=HELP, leds=leds, keep=keep, today=date.today().isoformat())

def gst_lines(kind, party, account, taxable, rate, inter, ids):
    tax = int((Decimal(taxable) * Decimal(rate) / 100).quantize(Decimal(1), ROUND_HALF_UP))
    side = "Input" if kind in ("Purchase", GSTTYPES[2]) else "Output"
    if inter:
        taxes = [(ids[f"{side} IGST"], tax)]
    else:
        half = int((Decimal(taxable) * Decimal(rate) / 200).quantize(Decimal(1), ROUND_HALF_UP))
        taxes = [(ids[f"{side} CGST"], half), (ids[f"{side} SGST"], half)]
    total = taxable + sum(a for _, a in taxes)
    lines = [(account, taxable)] + [t for t in taxes if t[1]] + [(party, -total)]
    if kind in ("Sales", GSTTYPES[2]):          # these are the mirror image of a purchase
        lines = [(l, -a) for l, a in lines]
    return lines

@app.route("/a/gstvoucher", methods=["GET", "POST"])
def gstvoucher():
    leds = ledgers()
    ids = {r["name"]: r["id"] for r in leds}
    groups = {r["id"]: r["grp"] for r in leds}
    if request.method == "POST":
        f = request.form
        kind, taxable = f.get("kind"), paise(f.get("taxable", ""))
        party = int(f.get("party")) if f.get("party", "").isdigit() else 0
        account = int(f.get("account")) if f.get("account", "").isdigit() else 0
        wanted = "Sales Accounts" if kind in ("Sales", GSTTYPES[3]) else "Purchase Accounts"
        allowed = MONEY + ("Sundry Debtors", "Sundry Creditors")
        if kind not in GSTTYPES or not taxable or f.get("rate") not in ("0","3","5","18","40") or not valid_date(f.get("entry_date", "")):
            flash("Fill in the date, type, taxable value and GST rate.")
        elif groups.get(party) not in allowed:
            flash("Party must be Cash, Bank, a Sundry Debtor or a Sundry Creditor.")
        elif groups.get(account) != wanted and not (wanted == "Purchase Accounts" and groups.get(account) == "Fixed Assets"):
            flash(f"For {kind}, the account must be under {wanted}.")
        else:
            lines = gst_lines(kind, party, account, taxable, f["rate"], f.get("place") == "inter", ids)
            vid = save_voucher(f["entry_date"], kind.split(" (")[0], f.get("narration", ""), lines)
            flash(f"{kind.split(' (')[0]} voucher No. {vid} saved with GST. See it in the Day Book.")
            return redirect("/a/gstvoucher")
    return page("""<h2>GST Invoice Entry</h2><p>For parties buying or selling on credit, first create them under Accounts (Sundry Debtors / Creditors).</p>
<form method="post">""" + TOKEN + """
<p>Type <select name="kind">{% for k in kinds %}<option {% if request.form.get('kind')==k %}selected{% endif %}>{{k}}</option>{% endfor %}</select>
Date <input type="date" name="entry_date" value="{{request.form.get('entry_date', today)}}" required></p>
<p>Party / Cash / Bank <select name="party">{% for l in leds if l.grp in parties %}<option value="{{l.id}}" {% if request.form.get('party')==l.id|string %}selected{% endif %}>{{l.name}}</option>{% endfor %}</select></p>
<p>Sales / Purchase account <select name="account">{% for l in leds if l.grp in accounts %}<option value="{{l.id}}" {% if request.form.get('account')==l.id|string %}selected{% endif %}>{{l.name}}</option>{% endfor %}</select></p>
<p>Taxable value <input name="taxable" type="number" step="0.01" min="0.01" required value="{{request.form.get('taxable','')}}">
GST % <select name="rate">{% for r in ['18','5','40','3','0'] %}<option {% if request.form.get('rate')==r %}selected{% endif %}>{{r}}</option>{% endfor %}</select>
<select name="place"><option value="intra">Within state (CGST + SGST)</option><option value="inter" {% if request.form.get('place')=='inter' %}selected{% endif %}>Other state (IGST)</option></select></p>
<input name="narration" placeholder="Narration / invoice no." size="50" value="{{request.form.get('narration','')}}"><button>Save invoice</button></form>""",
        kinds=GSTTYPES, leds=leds, parties=MONEY + ("Sundry Debtors", "Sundry Creditors"),
        accounts=("Sales Accounts", "Purchase Accounts", "Fixed Assets"), today=date.today().isoformat())

@app.route("/a/ledgers", methods=["GET", "POST"])
def ledger_master():
    if request.method == "POST":
        name, grp = request.form.get("name", "").strip(), request.form.get("grp")
        opening = paise(request.form.get("opening", ""))
        if not name or grp not in GROUPS or opening is None:
            flash("Enter a name, group and a valid opening balance.")
        else:
            try:
                with db():
                    db().execute("INSERT INTO ledgers(name,grp,opening) VALUES(?,?,?)",
                                 (name, grp, opening if request.form.get("side") == "Dr" else -opening))
                flash("Account created.")
                return redirect("/a/ledgers")
            except sqlite3.IntegrityError:
                flash("An account with that name already exists.")
    return page("""<h2>Accounts (Ledgers)</h2><form method="post">""" + TOKEN + """
<input name="name" placeholder="Account name" required><select name="grp">{% for g in groups %}<option>{{g}}</option>{% endfor %}</select>
<input name="opening" type="number" step="0.01" min="0" placeholder="Opening balance"><select name="side"><option>Dr</option><option>Cr</option></select><button>Create</button></form>
<table><tr><th>Account</th><th>Group</th><th>Balance</th></tr>{% for l in leds %}<tr><td><a href="/a/ledger/{{l.id}}">{{l.name}}</a></td><td>{{l.grp}}</td><td>{{l.bal|drcr}}</td></tr>{% endfor %}</table>""",
        groups=GROUPS, leds=ledgers())

@app.route("/a/ledger/<int:lid>")
def ledger_view(lid):
    led = db().execute("SELECT * FROM ledgers WHERE id=?", (lid,)).fetchone() or abort(404)
    rows, run = [], led["opening"]
    for r in db().execute("""SELECT v.*, x.amount FROM vlines x JOIN vouchers v ON v.id=x.voucher_id
                             WHERE x.ledger_id=? ORDER BY v.entry_date, v.id""", (lid,)):
        run += r["amount"]
        rows.append((r, run))
    return page("""<h2>Ledger: {{led.name}}</h2><p>Opening: {{led.opening|drcr}}</p>
<table><tr><th>Date</th><th>No.</th><th>Type</th><th>Narration</th><th>Debit</th><th>Credit</th><th>Balance</th></tr>
{% for r, run in rows %}<tr><td>{{r.entry_date}}</td><td>{{r.id}}</td><td>{{r.vtype}}</td><td>{{r.narration}}</td>
<td>{{r.amount|money if r.amount>0}}</td><td>{{(-r.amount)|money if r.amount<0}}</td><td>{{run|drcr}}</td></tr>{% endfor %}</table><br>""" + PRINT,
        led=led, rows=rows)

@app.route("/a/daybook")
def daybook():
    books = {}
    for r in db().execute("""SELECT v.id, v.entry_date, v.vtype, v.narration, l.name, x.amount FROM vouchers v
            JOIN vlines x ON x.voucher_id=v.id JOIN ledgers l ON l.id=x.ledger_id ORDER BY v.entry_date, v.id, x.amount DESC"""):
        books.setdefault(r["id"], []).append(r)
    return page("""<h2>Day Book (Journal)</h2><table><tr><th>Date</th><th>No. / Type</th><th>Particulars</th><th>Debit</th><th>Credit</th><th></th></tr>
{% for vid, lines in books.items() %}{% for r in lines %}<tr><td>{{r.entry_date if loop.first}}</td><td>{{(vid|string + ' ' + r.vtype) if loop.first}}</td>
<td>{{('To ' if r.amount<0 else '') + r.name}}{% if loop.last and r.narration %}<br><i>({{r.narration}})</i>{% endif %}</td>
<td>{{r.amount|money if r.amount>0}}</td><td>{{(-r.amount)|money if r.amount<0}}</td>
<td>{% if loop.first and session.role == 'admin' %}<form method="post" action="/a/delete/{{vid}}" onsubmit="return confirm('Delete voucher?')">""" + TOKEN + """<button>Delete</button></form>{% endif %}</td></tr>{% endfor %}{% endfor %}</table><br>""" + PRINT,
        books=books)

@app.route("/a/delete/<int:vid>", methods=["POST"])
def voucher_delete(vid):
    with db():
        db().execute("DELETE FROM vlines WHERE voucher_id=?", (vid,))
        db().execute("DELETE FROM vouchers WHERE id=?", (vid,))
    flash("Voucher deleted.")
    return redirect("/a/daybook")

def statements():
    leds = [l for l in ledgers() if l["bal"]]
    row = db().execute("SELECT value FROM settings WHERE key='closing'").fetchone()
    closing = row["value"] if row else 0
    def pick(section, nature):
        sign = 1 if nature in ("E", "A") else -1
        return [(l["name"], sign * l["bal"]) for l in leds if GROUPS[l["grp"]] == (nature, section)]
    tot = lambda rows: sum(a for _, a in rows)
    t_dr, t_cr = pick("T", "E"), pick("T", "I")
    if closing: t_cr.append(("Closing Stock", closing))
    gross = tot(t_cr) - tot(t_dr)
    p_dr, p_cr = pick("P", "E"), pick("P", "I")
    net = gross + tot(p_cr) - tot(p_dr)
    liab, assets = pick("B", "L"), pick("B", "A")
    if closing: assets.append(("Closing Stock", closing))
    if net: liab.append(("Net Profit" if net > 0 else "Less: Net Loss", net))
    diff = sum(l["opening"] for l in ledgers())
    if diff > 0: liab.append(("Difference in opening balances", diff))
    if diff < 0: assets.append(("Difference in opening balances", -diff))
    trading_l = t_dr + ([("Gross Profit c/d", gross)] if gross > 0 else [])
    trading_r = t_cr + ([("Gross Loss c/d", -gross)] if gross < 0 else [])
    pl_l = ([("Gross Loss b/d", -gross)] if gross < 0 else []) + p_dr + ([("Net Profit", net)] if net > 0 else [])
    pl_r = ([("Gross Profit b/d", gross)] if gross > 0 else []) + p_cr + ([("Net Loss", -net)] if net < 0 else [])
    return dict(closing=closing, gross=gross, net=net, trading=(trading_l, trading_r), pl=(pl_l, pl_r), bs=(liab, assets))

TFORM = """{% macro tform(a, b, left, right) %}<div style="display:flex;gap:12px;flex-wrap:wrap">
{% for head, rows in [(a, left), (b, right)] %}<div style="flex:1;min-width:260px"><table><tr><th>{{head}}</th><th>Amount</th></tr>
{% for n, v in rows %}<tr><td>{{n}}</td><td>{{v|money}}</td></tr>{% endfor %}
<tr><th>Total</th><th>{{rows|sum(attribute=1)|money}}</th></tr></table></div>{% endfor %}</div>{% endmacro %}"""

@app.route("/a/pl", methods=["GET", "POST"])
def profit_loss():
    if request.method == "POST":
        v = paise(request.form.get("closing", ""))
        if v is None:
            flash("Enter a valid closing stock value.")
        else:
            with db():
                db().execute("INSERT OR REPLACE INTO settings VALUES('closing',?)", (v,))
            return redirect("/a/pl")
    s = statements()
    return page(TFORM + """<h2>Trading Account</h2><form method="post">""" + TOKEN + """Closing stock
<input name="closing" type="number" step="0.01" min="0" value="{{'%.2f'|format(s.closing/100)}}"><button>Update</button></form>
{{ tform('Dr - Particulars', 'Cr - Particulars', s.trading[0], s.trading[1]) }}
<h2>Profit and Loss Account</h2>{{ tform('Dr - Particulars', 'Cr - Particulars', s.pl[0], s.pl[1]) }}<br>""" + PRINT, s=s)

@app.route("/a/bs")
def balance_sheet():
    return page(TFORM + "<h2>Balance Sheet</h2>{{ tform('Liabilities', 'Assets', s.bs[0], s.bs[1]) }}<br>" + PRINT, s=statements())

@app.route("/a/tb")
def trial_balance():
    rows = [l for l in ledgers() if l["bal"]]
    return page("""<h2>Trial Balance</h2><table><tr><th>Account</th><th>Debit</th><th>Credit</th></tr>
{% for l in rows %}<tr><td><a href="/a/ledger/{{l.id}}">{{l.name}}</a></td><td>{{l.bal|money if l.bal>0}}</td><td>{{(-l.bal)|money if l.bal<0}}</td></tr>{% endfor %}
<tr><th>Total</th><th>{{dr|money}}</th><th>{{cr|money}}</th></tr></table><br>""" + PRINT,
        rows=rows, dr=sum(l["bal"] for l in rows if l["bal"] > 0), cr=-sum(l["bal"] for l in rows if l["bal"] < 0))

def set_off(inp, out):
    """IGST credit is used first; CGST credit can never pay SGST, or the reverse."""
    credit, due, used = dict(inp), dict(out), []
    for c, d in [("IGST","IGST"),("IGST","CGST"),("IGST","SGST"),("CGST","CGST"),("CGST","IGST"),("SGST","SGST"),("SGST","IGST")]:
        amt = max(0, min(credit[c], due[d]))
        if amt:
            credit[c] -= amt; due[d] -= amt
            used.append((c, d, amt))
    return used, due, credit

@app.route("/a/gst")
def gst_summary():
    bal = {l["name"]: l["bal"] for l in ledgers()}
    heads = ["CGST", "SGST", "IGST"]
    inp = {h: bal[f"Input {h}"] for h in heads}
    out = {h: -bal[f"Output {h}"] for h in heads}
    used, due, credit = set_off(inp, out)
    return page("""<h2>GST Summary</h2><table><tr><th>Tax</th><th>Output (sales)</th><th>Input credit (purchases)</th><th>Pay in cash</th><th>Credit carried forward</th></tr>
{% for h in heads %}<tr><td>{{h}}</td><td>{{out[h]|money}}</td><td>{{inp[h]|money}}</td><td>{{due[h]|money}}</td><td>{{credit[h]|money}}</td></tr>{% endfor %}</table>
<h3>Set-off used</h3><table><tr><th>Credit</th><th>Used against</th><th>Amount</th></tr>
{% for c, d, a in used %}<tr><td>Input {{c}}</td><td>Output {{d}}</td><td>{{a|money}}</td></tr>{% else %}<tr><td colspan="3">Nothing to set off</td></tr>{% endfor %}</table>
<p>A simplified practice view. It does not cover reverse charge, blocked credit or return filing.</p>""" + PRINT,
        heads=heads, inp=inp, out=out, due=due, credit=credit, used=used)

EXERCISE = [
    "Started business with cash 5,00,000 (Receipt: Cash Dr, Capital Cr)",
    "Deposited 3,00,000 into bank (Contra)",
    "Create 'Kumar Traders' (Sundry Creditors) and 'Ravi Stores' (Sundry Debtors)",
    "Bought goods on credit from Kumar Traders 1,00,000 + 18% GST, within state (GST Invoice: Purchase)",
    "Sold goods on credit to Ravi Stores 1,50,000 + 18% GST, within state (GST Invoice: Sales)",
    "Paid rent 10,000 by cash (Payment)",
    "Paid salaries 20,000 by bank (Payment)",
    "Received 1,00,000 from Ravi Stores into bank (Receipt)",
    "Bought furniture 40,000 by bank (Payment), then charged depreciation 4,000 on it (Journal)",
    "Enter closing stock 20,000 in Trading Account",
]

@app.route("/a/practice")
def practice():
    return page("""<h2>Practice Exercise</h2><p>Enter these, then check your answers.</p><ol>{% for q in ex %}<li style="margin:8px">{{q}}</li>{% endfor %}</ol>
<details><summary>Check answers</summary><p>Gross Profit 70,000.00 | Net Profit 36,000.00 | Balance Sheet total 6,63,000.00 | GST payable in cash: CGST 4,500.00 and SGST 4,500.00</p></details>""", ex=EXERCISE)

ACC_MENU = """<b style="font-size:13px;margin-top:14px">ACCOUNTS (PRACTICE)</b>
<a href="/a/ledgers">Accounts / Ledgers</a><a href="/a/voucher">Voucher Entry</a><a href="/a/gstvoucher">GST Invoice</a>
<a href="/a/daybook">Day Book</a><a href="/a/tb">Trial Balance</a><a href="/a/pl">Trading and P&amp;L</a>
<a href="/a/bs">Balance Sheet</a><a href="/a/gst">GST Summary</a><a href="/a/practice">Practice Exercise</a>
<b style="font-size:13px;margin-top:14px">ACCOUNT SETTINGS</b>"""
LAYOUT = LAYOUT.replace("""{% if session.role == 'admin' %}<a href="/users">""", ACC_MENU + """{% if session.role == 'admin' %}<a href="/users">""")

# ---------------- TEAM EDITION: MM (FIFO), HR, department logins ----------------
import sys

with sqlite3.connect(DB) as con:
    con.executescript("""
    CREATE TABLE IF NOT EXISTS departments(id INTEGER PRIMARY KEY, name TEXT, head TEXT);
    CREATE TABLE IF NOT EXISTS issues(id INTEGER PRIMARY KEY, entry_date TEXT, item_id INTEGER, department_id INTEGER, qty REAL);
    CREATE TABLE IF NOT EXISTS leaves(id INTEGER PRIMARY KEY, employee_id INTEGER, from_date TEXT, to_date TEXT, reason TEXT, status TEXT);
    """)

MODULES.update({
    "departments": ("Departments", [("name","text"),("head","text")]),
    "issues": ("Goods Issue", [("entry_date","date"),("item_id","ref:items"),("department_id","ref:departments"),("qty","number")]),
    "leaves": ("Leave Requests", [("employee_id","ref:employees"),("from_date","date"),("to_date","date"),("reason","text"),("status","choice:Pending,Approved,Rejected")]),
})

def fifo(item_id):
    """Replay receipts and issues in date order; the oldest stock leaves first."""
    moves = db().execute("""
        SELECT entry_date d, 0 seq, id, qty, rate, 'Receipt' kind FROM purchases WHERE item_id=?
        UNION ALL SELECT entry_date, 1, id, qty, NULL, 'Sale' FROM sales WHERE item_id=?
        UNION ALL SELECT entry_date, 1, id, qty, NULL, 'Issue' FROM issues WHERE item_id=?
        ORDER BY d, seq, id""", (item_id,) * 3).fetchall()
    layers, used, short = [], [], False
    for m in moves:
        if m["kind"] == "Receipt":
            layers.append([m["d"], m["qty"], m["rate"]])
            continue
        need, cost = m["qty"], 0.0
        while need > 1e-9 and layers:
            take = min(need, layers[0][1])
            cost += take * layers[0][2]
            layers[0][1] -= take
            need -= take
            if layers[0][1] <= 1e-9:
                layers.pop(0)
        short = short or need > 1e-9
        used.append((m["d"], m["kind"], m["id"], m["qty"], cost))
    return layers, used, short

def check_stock():
    for i in db().execute("SELECT id, name FROM items").fetchall():
        if fifo(i["id"])[2]:
            raise ValueError(f"Not enough stock of {i['name']} on that date.")

STOCK = """SELECT i.name, i.unit, i.reorder_level,
 COALESCE((SELECT SUM(qty) FROM purchases WHERE item_id=i.id),0) AS bought,
 COALESCE((SELECT SUM(qty) FROM sales WHERE item_id=i.id),0)
 + COALESCE((SELECT SUM(qty) FROM issues WHERE item_id=i.id),0) AS sold
 FROM items i ORDER BY i.name"""

# ---- menu, codes and who can open what ----
MENU = [
 ("Materials (MM)", "MM", [("MM01","Material Master","/m/items"),("MM02","Vendors","/m/vendors"),("MM03","Goods Receipt","/m/purchases"),
    ("MM04","Goods Issue","/m/issues"),("MM05","Stock Overview","/stock"),("MM06","FIFO Valuation","/fifo")]),
 ("Sales (SD)", "SD", [("SD01","Customers","/m/customers"),("SD02","Sales","/m/sales")]),
 ("Human Resources (HR)", "HR", [("HR01","Departments","/m/departments"),("HR02","Employees","/m/employees"),("HR03","Attendance","/m/attendance"),
    ("HR04","Leave Requests","/m/leaves"),("HR05","Payroll","/payroll")]),
 ("Accounts (FI)", "FI", [("FI01","Ledgers","/a/ledgers"),("FI02","Voucher Entry","/a/voucher"),("FI03","GST Invoice","/a/gstvoucher"),
    ("FI04","Day Book","/a/daybook"),("FI05","Trial Balance","/a/tb"),("FI06","Trading and P&L","/a/pl"),("FI07","Balance Sheet","/a/bs"),
    ("FI08","GST Summary","/a/gst"),("FI09","Practice Exercise","/a/practice"),("FI10","Expenses","/m/expenses"),("FI11","Profit Report","/reports")]),
 ("System", "SYS", [("SY01","Users","/users"),("SY02","Change Password","/password")]),
]
ROLES = {"admin": {"MM","SD","HR","FI","SYS"}, "mm": {"MM","SD"}, "hr": {"HR"}, "accounts": {"FI"}, "staff": {"MM","SD"}, "student": {"MM","SD","HR","FI"}}
AREA = {url: area for _, area, rows in MENU for _, _, url in rows}

def allowed(url):
    area = AREA.get(url)
    return url in ("/password",) or area in ROLES.get(session.get("role"), set())

@app.before_request
def department_guard():
    path = request.path
    if path == "/setup" and request.remote_addr != "127.0.0.1":
        abort(403)
    mod = (request.view_args or {}).get("mod")
    if mod:
        key = f"/m/{mod}"
    elif path.startswith("/a/ledger/"):
        key = "/a/ledgers"
    elif path.startswith("/a/delete/"):
        if session.get("role") != "admin":
            abort(403)
        key = "/a/daybook"
    elif path.startswith("/users"):
        key = "/users"
    else:
        key = path
    if key in AREA and not allowed(key):
        abort(403)

@app.route("/go")
def go():
    code = request.args.get("code", "").strip().upper()
    for _, _, rows in MENU:
        for c, _, url in rows:
            if c == code and allowed(url):
                return redirect(url)
    flash("Unknown code, or your department cannot open it.")
    return redirect("/")

@app.context_processor
def menu_ctx():
    shown = [(title, [r for r in rows if allowed(r[2])]) for title, _, rows in MENU]
    return {"menu": [(t, r) for t, r in shown if r]}

LAYOUT = """<!doctype html><title>My ERP</title>
<meta name="viewport" content="width=device-width,initial-scale=1">
<style>
*{box-sizing:border-box}body{margin:0;font:14px Segoe UI,Arial;background:#f3f5f2;color:#22312b}
header{background:#24463c;color:#fff;padding:8px 14px;display:flex;gap:14px;align-items:center;flex-wrap:wrap}
header b{font-size:19px}header a{color:#fff;text-decoration:none}header form{margin:0}
.wrap{display:flex;flex-wrap:wrap}nav{width:220px;background:#fff;border-right:1px solid #cfd8d2;min-height:88vh;padding:10px}
summary{cursor:pointer;font-weight:600;padding:6px}nav a{display:block;padding:5px 5px 5px 22px;color:#22312b;text-decoration:none}
nav a:hover,nav a.on{background:#e3eee7}nav small{color:#8a5a2b;margin-right:6px}
main{flex:1;min-width:300px;padding:18px;overflow-x:auto}h2{margin-top:0;border-bottom:3px solid #c2703d;padding-bottom:6px}
table{border-collapse:collapse;background:#fff;width:100%}th,td{border:1px solid #d5ddd7;padding:7px;text-align:left}th{background:#e3eee7}
input,select{padding:6px;margin:3px;border:1px solid #aebbb3;border-radius:3px}
button,.btn{padding:7px 13px;background:#2f6b57;color:#fff;border:0;border-radius:3px;cursor:pointer;text-decoration:none}
fieldset{background:#fff;border:1px solid #cfd8d2;margin:0 0 12px;padding:10px}legend{font-weight:600}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(330px,1fr));gap:4px 20px}
.grid label{display:flex;align-items:center}.grid label span{width:130px}.grid input,.grid select{flex:1}
.card{display:inline-block;background:#fff;padding:14px 22px;margin:5px;border-top:4px solid #c2703d;box-shadow:0 1px 3px #0002}
.card h3{margin:0;font-size:24px}.bar{height:14px;background:#2f6b57}.bar.b{background:#c2703d}
.msg{background:#fdf0cf;padding:9px}td form{display:inline}
@media print{header,nav,form,.btn{display:none}}
</style>
{% if session.user %}<header><b>My ERP</b><a href="/">Home</a>
<form action="/go"><input name="code" placeholder="Code, e.g. MM01" size="14"><button>Go</button></form>
<span style="margin-left:auto">{{session.user}} ({{session.role}}) | <a href="/logout">Logout</a></span></header>{% endif %}
<div class="wrap">{% if session.user %}<nav>{% for title, rows in menu %}<details {% for r in rows if r[2]==request.path %}open{% endfor %}>
<summary>{{title}}</summary>{% for code, name, url in rows %}<a href="{{url}}" class="{{'on' if url==request.path}}"><small>{{code}}</small>{{name}}</a>{% endfor %}</details>{% endfor %}</nav>{% endif %}
<main>{% for m in get_flashed_messages() %}<p class="msg">{{m}}</p>{% endfor %}BODY</main></div>"""

def home():
    role = ROLES.get(session.get("role"), set())
    cards, charts = [], []
    today = date.today()
    if "MM" in role:
        value = sum(q * r for i in db().execute("SELECT id FROM items").fetchall() for _, q, r in fifo(i["id"])[0])
        low = sum(1 for r in db().execute(STOCK) if r["bought"] - r["sold"] <= (r["reorder_level"] or 0))
        cards += [("Materials", one("SELECT COUNT(*) FROM items")), ("Stock value (FIFO)", f"{value:,.2f}"), ("Low stock items", low)]
    if "HR" in role:
        cards += [("Employees", one("SELECT COUNT(*) FROM employees")),
                  ("Present today", one("SELECT COUNT(*) FROM attendance WHERE entry_date=? AND status='Present'", today.isoformat())),
                  ("Leave pending", one("SELECT COUNT(*) FROM leaves WHERE status='Pending'"))]
        rows = db().execute("SELECT department, COUNT(*) n FROM employees GROUP BY department ORDER BY n DESC").fetchall()
        charts.append(("Employees by department", [(r["department"], r["n"], "") for r in rows]))
    if "MM" in role or "SD" in role:
        rows = []
        for back in range(5, -1, -1):
            y, m = divmod(today.year * 12 + today.month - 1 - back, 12)
            key = f"{y}-{m+1:02d}"
            for name, table, css in (("Purchases", "purchases", ""), ("Sales", "sales", "b")):
                rows.append((f"{key} {name}", round(one(f"SELECT COALESCE(SUM(qty*rate),0) FROM {table} WHERE entry_date LIKE ?", key + "%"), 2), css))
        charts.append(("Purchases and sales, last 6 months", rows))
    return page("""<h2>Home</h2>{% for n, v in cards %}<div class="card">{{n}}<h3>{{v}}</h3></div>{% endfor %}
{% for title, rows in charts %}<h3>{{title}}</h3><table>{% set top = rows|map(attribute=1)|max if rows else 0 %}
{% for n, v, css in rows %}<tr><td style="width:170px">{{n}}</td><td><div class="bar {{css}}" style="width:{{(v/top*100) if top else 0}}%"></div></td><td style="width:110px">{{v}}</td></tr>{% endfor %}</table>{% endfor %}""",
        cards=cards, charts=charts)
app.view_functions["dashboard"] = home

@app.route("/fifo")
def fifo_report():
    items = []
    for i in db().execute("SELECT * FROM items ORDER BY name").fetchall():
        layers, used, _ = fifo(i["id"])
        items.append((i["name"], layers, used, sum(q * r for _, q, r in layers), sum(q for _, q, _ in layers)))
    return page("""<h2>FIFO Valuation</h2><p>The oldest stock is used first.</p>
{% for name, layers, used, value, qty in items %}<fieldset><legend>{{name}}: {{'%g'|format(qty)}} in stock, value {{'{:,.2f}'.format(value)}}</legend>
<b>Stock layers left</b><table><tr><th>Received on</th><th>Qty</th><th>Rate</th><th>Value</th></tr>
{% for d, q, r in layers %}<tr><td>{{d}}</td><td>{{'%g'|format(q)}}</td><td>{{'%.2f'|format(r)}}</td><td>{{'{:,.2f}'.format(q*r)}}</td></tr>{% endfor %}</table>
<b>Stock used</b><table><tr><th>Date</th><th>Type</th><th>Qty</th><th>FIFO cost</th></tr>
{% for d, k, _, q, c in used %}<tr><td>{{d}}</td><td>{{k}}</td><td>{{'%g'|format(q)}}</td><td>{{'{:,.2f}'.format(c)}}</td></tr>{% endfor %}</table></fieldset>
{% else %}<p>Add materials and goods receipts first.</p>{% endfor %}""" + PRINT, items=items)

def users_page():
    if session.get("role") != "admin":
        abort(403)
    if request.method == "POST":
        role = request.form.get("role") if request.form.get("role") in ROLES else "staff"
        if add_user(request.form["username"].strip(), request.form["password"], role):
            flash("User added.")
        return redirect("/users")
    return page("""<h2>Users</h2><form method="post">""" + TOKEN + """
<input name="username" placeholder="Username" required><input name="password" type="password" placeholder="Password" required>
<select name="role">{% for r in roles %}<option>{{r}}</option>{% endfor %}</select><button>Add user</button></form>
<table><tr><th>Username</th><th>Department role</th><th></th></tr>{% for u in rows %}<tr><td>{{u.username}}</td><td>{{u.role}}</td><td>
{% if u.id != session.uid %}<form method="post" action="/users/delete/{{u.id}}">""" + TOKEN + """<button>Delete</button></form>{% endif %}</td></tr>{% endfor %}</table>""",
        roles=["student", "mm", "hr", "accounts", "admin"], rows=db().execute("SELECT * FROM users").fetchall())
app.view_functions["users"] = users_page

if __name__ == "__main__":
    if "admin" in sys.argv:            # create the admin from a console (needed on a server)
        name = input("Admin username: ").strip()
        pw = getpass.getpass("Password (6+ characters): ")
        with app.test_request_context():
            print("Admin created." if name and add_user(name, pw, "admin") else "Not created: check name and password.")
    elif "share" in sys.argv:
        from waitress import serve
        print("Team address: http://<this PC's IPv4 address>:5000")
        serve(app, host="0.0.0.0", port=5000)
    else:
        app.run()
