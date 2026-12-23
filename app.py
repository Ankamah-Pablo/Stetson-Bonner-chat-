"""Bonner Portal: invite-only chat and resource hub. See README.md."""
import csv, os, secrets, sqlite3, sys, time
from datetime import timedelta
from pathlib import Path
from flask import Flask, abort, g, jsonify, redirect, render_template_string, request, session
from werkzeug.security import check_password_hash, generate_password_hash

BASE = Path(__file__).parent
DB = os.environ.get("BONNER_DB", str(BASE / "portal.db"))
KEY = BASE / ".secret_key"
if not KEY.exists():
    KEY.write_text(secrets.token_hex(32))
    KEY.chmod(0o600)
app = Flask(__name__)
app.config.update(SECRET_KEY=KEY.read_text(), SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax", SESSION_COOKIE_SECURE=os.environ.get("BONNER_HTTPS") == "1",
    PERMANENT_SESSION_LIFETIME=timedelta(hours=8), MAX_CONTENT_LENGTH=1_000_000)
CHANNELS = ["general", "internships", "scholarships-fellowships", "service", "grad-school"]
CATEGORIES = ["Scholarships and fellowships", "Internships and jobs", "Service and civic work",
              "Research and grad school", "Funding", "From the Scout"]
SEED = [(0,"Truman Scholarship","https://www.truman.gov"),(0,"Udall Scholarship","https://www.udall.gov"),
 (0,"Gilman Scholarship (study abroad)","https://www.gilmanscholarship.org"),
 (0,"Goldwater Scholarship","https://goldwaterscholarship.gov"),
 (0,"Fulbright U.S. Student Program","https://us.fulbrightprogram.org"),
 (1,"USAJOBS","https://www.usajobs.gov"),(1,"Idealist","https://www.idealist.org"),
 (1,"O*NET career explorer","https://www.onetonline.org"),
 (2,"Bonner Foundation","https://www.bonner.org"),(2,"Campus Compact","https://compact.org"),
 (2,"AmeriCorps","https://www.americorps.gov"),(2,"Volunteer Florida","https://www.volunteerflorida.org"),
 (3,"National Science Foundation","https://www.nsf.gov"),(3,"Stetson University","https://www.stetson.edu"),
 (4,"Federal Student Aid","https://studentaid.gov")]
SCHEMA = """
CREATE TABLE IF NOT EXISTS users(id TEXT PRIMARY KEY, name TEXT, admin INT, pw TEXT, code TEXT,
 active INT DEFAULT 1, fails INT DEFAULT 0, locked REAL DEFAULT 0, ver INT DEFAULT 0);
CREATE TABLE IF NOT EXISTS messages(n INTEGER PRIMARY KEY, channel TEXT, user TEXT, body TEXT, at REAL);
CREATE TABLE IF NOT EXISTS resources(n INTEGER PRIMARY KEY, category TEXT, title TEXT,
 url TEXT UNIQUE, deadline TEXT);
"""

def connect():
    con = sqlite3.connect(DB)
    con.row_factory = sqlite3.Row
    con.executescript(SCHEMA)
    return con

with connect() as c:
    c.executemany("INSERT OR IGNORE INTO resources(category,title,url,deadline) VALUES(?,?,?,'')",
                  [(CATEGORIES[i], t, u) for i, t, u in SEED])

def q(sql, *args):
    if "db" not in g:
        g.db = connect()
    with g.db:
        return g.db.execute(sql, args).fetchall()

@app.teardown_appcontext
def close(_):
    if "db" in g:
        g.db.close()

def invite(name, admin=False):
    uid, code = "BON-" + secrets.token_hex(3).upper(), secrets.token_urlsafe(9)
    q("INSERT INTO users(id,name,admin,code) VALUES(?,?,?,?)", uid, name[:60], int(admin),
      generate_password_hash(code))
    return uid, code

@app.before_request
def guard():
    g.user = None
    session.setdefault("csrf", secrets.token_hex(16))
    rows = q("SELECT * FROM users WHERE id=? AND active=1", session.get("uid"))
    if rows and rows[0]["ver"] == session.get("ver"):
        g.user = rows[0]
    if request.method == "POST":
        sent = request.form.get("csrf") or request.headers.get("X-CSRF") or ""
        if not secrets.compare_digest(sent.encode(), session["csrf"].encode()):
            abort(400)
    if not g.user and request.endpoint != "login":
        return redirect("/login")

@app.after_request
def headers(r):
    r.headers.update({"X-Content-Type-Options": "nosniff", "X-Frame-Options": "DENY",
        "Referrer-Policy": "no-referrer", "Cache-Control": "no-store",
        "Content-Security-Policy": f"default-src 'self'; style-src 'unsafe-inline'; script-src 'nonce-{g.get('nonce','')}'; form-action 'self'"})
    return r

def page(body, **kw):
    g.nonce = secrets.token_hex(12)
    return render_template_string(LAYOUT.replace("BODY", body), csrf=session["csrf"], nonce=g.nonce, **kw)

LAYOUT = """<!doctype html><meta charset=utf-8><meta name=viewport content="width=device-width,initial-scale=1">
<title>Bonner Portal</title><style>
:root{--ink:#14332b;--paper:#f3f6f4;--card:#fff;--gold:#e8b931;--line:#cbd8d2}
*{box-sizing:border-box}body{margin:0;background:var(--paper);color:var(--ink);font:16px/1.55 "Segoe UI",system-ui,sans-serif}
header{background:var(--ink);color:#fff;padding:14px 5vw;display:flex;gap:20px;flex-wrap:wrap;align-items:center;border-bottom:6px solid var(--gold)}
header b{font:700 1.4rem Georgia,serif;margin-right:auto}header a{color:#fff}
main{max-width:860px;margin:auto;padding:24px 5vw}h1,h2{font-family:Georgia,serif}
input,select,button{font:inherit;padding:9px 12px;border:1px solid var(--line);border-radius:4px;max-width:100%}
button{background:var(--ink);color:#fff;cursor:pointer}:focus-visible{outline:3px solid var(--gold)}
form.stack{display:grid;gap:10px;max-width:360px}li{margin:6px 0;overflow-wrap:anywhere}
#log{background:var(--card);border:1px solid var(--line);height:55vh;overflow:auto;padding:12px;margin:12px 0}
#send{display:flex;gap:8px}#text{flex:1;min-width:0}a{color:var(--ink)}</style>
<header><b>Bonner Portal</b>{% if g.user %}<a href="/">Chat</a><a href="/resources">Resources</a>
{% if g.user.admin %}<a href="/admin">Members</a>{% endif %}
<form method=post action="/logout"><input type=hidden name=csrf value="{{csrf}}"><button>Sign out {{g.user.name}}</button></form>{% endif %}</header>
<main>BODY</main>"""

@app.route("/login", methods=["GET", "POST"])
def login():
    error = ""
    if request.method == "POST":
        f = request.form
        uid, secret, new = f.get("uid", "").strip().upper(), f.get("secret", ""), f.get("new", "")
        rows = q("SELECT * FROM users WHERE id=? AND active=1", uid)
        u = rows[0] if rows else None
        stored = u and (u["pw"] or u["code"])
        if u and u["locked"] > time.time():
            error = "Sign-in failed. Check your details or try again in 15 minutes."
        elif u is None or not stored or not check_password_hash(stored, secret):
            if u:
                fails = u["fails"] + 1
                q("UPDATE users SET fails=?, locked=? WHERE id=?", fails % 5,
                  time.time() + 900 if fails >= 5 else 0, uid)
            error = "Sign-in failed. Check your details or try again in 15 minutes."
        elif not u["pw"] and len(new) < 12:
            error = "First sign-in: also choose a password of at least 12 characters."
        else:
            if not u["pw"]:
                q("UPDATE users SET pw=?, code=NULL WHERE id=?", generate_password_hash(new), uid)
            q("UPDATE users SET fails=0, locked=0 WHERE id=?", uid)
            session.clear()
            session.permanent = True
            session.update(uid=uid, ver=u["ver"])
            return redirect("/")
    return page("""<h1>Sign in</h1><p>{{error}}</p><form method=post class=stack>
<input type=hidden name=csrf value="{{csrf}}"><input name=uid placeholder="Bonner ID" required>
<input name=secret type=password placeholder="Password or one-time code" required>
<input name=new type=password placeholder="New password (first sign-in only)">
<button>Sign in</button></form>""", error=error)

@app.post("/logout")
def logout():
    q("UPDATE users SET ver=ver+1 WHERE id=?", g.user["id"])
    session.clear()
    return redirect("/login")

@app.get("/")
def chat():
    return page("""<h1>Chat</h1><label>Channel <select id=ch>{% for c in channels %}<option>{{c}}</option>{% endfor %}</select></label>
<div id=log aria-live=polite></div><form id=send><input id=text maxlength=1000 placeholder="Write a message" required><button>Send</button></form>
<script nonce="{{nonce}}">
const $=i=>document.getElementById(i);let last=0,busy=false;
async function load(){if(busy)return;busy=true;const c=$('ch').value;try{
const r=await fetch(`/api/${c}?after=${last}`);if(r.redirected)return location.reload();
for(const m of await r.json()){if(c!==$('ch').value)break;const p=document.createElement('p'),b=document.createElement('b');
b.textContent=`${m.name} (${m.user}) `;p.append(b,m.body);$('log').append(p);last=m.n;$('log').scrollTop=1e9}}finally{busy=false}}
$('ch').onchange=()=>{last=0;$('log').textContent='';load()};
$('send').onsubmit=async e=>{e.preventDefault();const r=await fetch(`/api/${$('ch').value}`,{method:'POST',
headers:{'X-CSRF':'{{csrf}}','Content-Type':'application/json'},body:JSON.stringify({body:$('text').value})});
if(r.ok){$('text').value='';load()}else alert('Message not sent. Reload and try again.')};
load();setInterval(load,3000)</script>""", channels=CHANNELS)

@app.route("/api/<channel>", methods=["GET", "POST"])
def api(channel):
    if channel not in CHANNELS:
        abort(404)
    if request.method == "POST":
        data = request.get_json(silent=True)
        body = str(data.get("body", "")).strip() if isinstance(data, dict) else ""
        recent = q("SELECT COUNT(*) FROM messages WHERE user=? AND at>?", g.user["id"], time.time() - 60)[0][0]
        if not body or len(body) > 1000 or recent >= 30:
            abort(400)
        q("INSERT INTO messages(channel,user,body,at) VALUES(?,?,?,?)", channel, g.user["id"], body, time.time())
        return "", 204
    after = request.args.get("after", 0, int)
    rows = q("""SELECT * FROM (SELECT n,user,name,body FROM messages JOIN users ON id=user
        WHERE channel=? AND n>? ORDER BY n DESC LIMIT 100) ORDER BY n""", channel, after)
    return jsonify([dict(r) for r in rows])

@app.route("/resources", methods=["GET", "POST"])
def resources():
    if request.method == "POST":
        if not g.user["admin"]:
            abort(403)
        f = request.form
        url = f.get("url", "").strip()
        if not url.startswith(("https://", "http://")) or f.get("category") not in CATEGORIES:
            abort(400)
        q("INSERT OR REPLACE INTO resources(category,title,url,deadline) VALUES(?,?,?,?)",
          f["category"], f.get("title", "")[:150], url, f.get("deadline", ""))
        return redirect("/resources")
    term = request.args.get("s", "")
    rows = q("SELECT * FROM resources WHERE title LIKE ? ORDER BY deadline='', deadline, title", f"%{term}%")
    return page("""<h1>Resources</h1><form><input name=s placeholder="Search titles" value="{{term}}"> <button>Search</button></form>
{% for c in cats %}{% set items = rows|selectattr('category','equalto',c)|list %}{% if items %}<h2>{{c}}</h2><ul>
{% for r in items %}<li><a href="{{r.url}}" target=_blank rel=noopener>{{r.title}}</a>{% if r.deadline %}, deadline {{r.deadline}}{% endif %}</li>{% endfor %}</ul>{% endif %}{% endfor %}
{% if g.user.admin %}<h2>Add a resource</h2><form method=post class=stack><input type=hidden name=csrf value="{{csrf}}">
<input name=title placeholder=Title required><input name=url type=url placeholder=https:// required>
<select name=category>{% for c in cats %}<option>{{c}}</option>{% endfor %}</select>
<label>Deadline (optional) <input name=deadline type=date></label><button>Add resource</button></form>{% endif %}""",
        rows=rows, cats=CATEGORIES, term=term)

@app.route("/admin", methods=["GET", "POST"])
def admin():
    if not g.user["admin"]:
        abort(403)
    note = ""
    if request.method == "POST":
        f = request.form
        if f.get("name", "").strip():
            uid, code = invite(f["name"].strip())
            note = f"Give {f['name']} this ID: {uid} and one-time code: {code} (shown only once)"
        elif f.get("disable") and f["disable"] != g.user["id"]:
            q("UPDATE users SET active=0 WHERE id=?", f["disable"])
    return page("""<h1>Members</h1><p>{{note}}</p><form method=post><input type=hidden name=csrf value="{{csrf}}">
<input name=name placeholder="Student name" required> <button>Create invite</button></form><ul>
{% for u in users %}<li>{{u.name}}, {{u.id}}{% if not u.active %} (disabled){% elif u.id != g.user.id %}
<form method=post style=display:inline><input type=hidden name=csrf value="{{csrf}}"><button name=disable value="{{u.id}}">Disable</button></form>{% endif %}</li>{% endfor %}</ul>""",
        note=note, users=q("SELECT * FROM users ORDER BY name"))

def import_scout(path):
    """Add rows a reviewer marked approve or edit in a Scout drafts CSV."""
    count = 0
    with open(path, newline="", encoding="utf-8-sig") as handle:
        for row in csv.DictReader(handle):
            ok = (row.get("review_status") or "").strip().lower() in {"approve","approved","yes","y","edit","edited","approve with edits"}
            url = (row.get("source_url") or "").strip()
            if ok and url.startswith(("https://", "http://")):
                due = row.get("deadline", "")
                q("INSERT OR REPLACE INTO resources(category,title,url,deadline) VALUES(?,?,?,?)",
                  "From the Scout", row.get("title", "")[:150], url, "" if due == "not stated" else due)
                count += 1
    return count

if __name__ == "__main__":
    args = sys.argv[1:]
    if args[:1] in (["invite"], ["import"]) and len(args) > 1:
        with app.app_context():
            if args[0] == "invite":
                print("Bonner ID: %s\nOne-time code: %s" % invite(args[1], "--admin" in args))
            else:
                print(f"Imported {import_scout(args[1])} approved listings")
    else:
        from waitress import serve
        print("Bonner Portal at http://127.0.0.1:8000")
        serve(app, host="127.0.0.1", port=8000)
