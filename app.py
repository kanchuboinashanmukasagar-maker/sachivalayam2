import os
import sqlite3
from datetime import datetime
from functools import wraps

from flask import Flask, abort, flash, g, redirect, render_template, request, session, url_for
from werkzeug.security import check_password_hash, generate_password_hash


BASE_DIR = os.path.abspath(os.path.dirname(__file__))
DB_PATH = os.path.join(BASE_DIR, "sachivalayam.db")

app = Flask(__name__)
app.config["SECRET_KEY"] = os.environ.get("SECRET_KEY", "dev-secret-change-me")
app.config["DEMO_MODE"] = os.environ.get("DEMO_MODE", "1") == "1"


def now():
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(DB_PATH)
        g.db.row_factory = sqlite3.Row
    return g.db


@app.teardown_appcontext
def close_db(_error=None):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def execute(sql, params=()):
    db = get_db()
    db.execute(sql, params)
    db.commit()


def one(sql, params=()):
    return get_db().execute(sql, params).fetchone()


def all_rows(sql, params=()):
    return get_db().execute(sql, params).fetchall()


def audit(action, details="", user_id=None):
    actor = user_id or session.get("user_id")
    execute(
        "INSERT INTO audit_logs (user_id, action, details, created_at) VALUES (?, ?, ?, ?)",
        (actor, action, details, now()),
    )


def current_user():
    user_id = session.get("user_id")
    if not user_id:
        return None
    return one("SELECT * FROM users WHERE id = ?", (user_id,))


@app.context_processor
def inject_globals():
    return {"current_user": current_user(), "demo_mode": app.config["DEMO_MODE"]}


def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if not current_user():
            return redirect(url_for("login"))
        return view(*args, **kwargs)

    return wrapped


def roles_required(*roles):
    def decorator(view):
        @wraps(view)
        def wrapped(*args, **kwargs):
            user = current_user()
            if not user:
                return redirect(url_for("login"))
            if user["role"] not in roles or user["active_status"] != "ACTIVE":
                return render_template("access_denied.html"), 403
            return view(*args, **kwargs)

        return wrapped

    return decorator


def init_db():
    with sqlite3.connect(DB_PATH) as db:
        db.executescript(
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                full_name TEXT NOT NULL,
                email TEXT NOT NULL UNIQUE,
                password_hash TEXT NOT NULL,
                role TEXT NOT NULL,
                department TEXT,
                mobile_number TEXT,
                address TEXT,
                village TEXT,
                employee_id TEXT UNIQUE,
                district TEXT,
                mandal TEXT,
                village_ward TEXT,
                active_status TEXT NOT NULL DEFAULT 'ACTIVE',
                created_at TEXT NOT NULL,
                last_login TEXT
            );

            CREATE TABLE IF NOT EXISTS admin_requests (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER,
                full_name TEXT NOT NULL,
                email TEXT NOT NULL UNIQUE,
                mobile_number TEXT,
                employee_id TEXT NOT NULL UNIQUE,
                department TEXT,
                district TEXT,
                mandal TEXT,
                village_ward TEXT,
                status TEXT NOT NULL DEFAULT 'PENDING_APPROVAL',
                verification_remarks TEXT,
                verification_date TEXT,
                verified_by INTEGER,
                archived INTEGER NOT NULL DEFAULT 0,
                submitted_date TEXT NOT NULL,
                FOREIGN KEY(user_id) REFERENCES users(id)
            );

            CREATE TABLE IF NOT EXISTS complaints (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                complaint_no TEXT UNIQUE,
                citizen_id INTEGER NOT NULL,
                title TEXT NOT NULL,
                category TEXT NOT NULL,
                description TEXT NOT NULL,
                location TEXT,
                status TEXT NOT NULL DEFAULT 'SUBMITTED',
                assigned_admin_id INTEGER,
                assigned_officer_id INTEGER,
                assigned_at TEXT,
                assignment_remarks TEXT,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS service_applications (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                application_no TEXT UNIQUE,
                citizen_id INTEGER NOT NULL,
                service_type TEXT NOT NULL,
                district TEXT,
                village TEXT,
                documents TEXT,
                status TEXT NOT NULL DEFAULT 'SUBMITTED',
                assigned_admin_id INTEGER,
                assigned_officer_id INTEGER,
                assigned_at TEXT,
                assignment_remarks TEXT,
                officer_remarks TEXT,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS timelines (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                entity_type TEXT NOT NULL,
                entity_id INTEGER NOT NULL,
                status TEXT NOT NULL,
                remarks TEXT,
                updated_by INTEGER,
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS notifications (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL,
                message TEXT NOT NULL,
                is_read INTEGER NOT NULL DEFAULT 0,
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS audit_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER,
                action TEXT NOT NULL,
                details TEXT,
                archived INTEGER NOT NULL DEFAULT 0,
                created_at TEXT NOT NULL
            );
            """
        )
        if app.config["DEMO_MODE"]:
            exists = db.execute("SELECT id FROM users WHERE role = 'GOVERNMENT_AUTHORITY'").fetchone()
            if not exists:
                db.execute(
                    """
                    INSERT INTO users
                    (full_name, email, password_hash, role, department, active_status, created_at)
                    VALUES (?, ?, ?, 'GOVERNMENT_AUTHORITY', 'State IT Authority', 'ACTIVE', ?)
                    """,
                    (
                        "Government Authority",
                        "authority@sachivalayam.gov",
                        generate_password_hash("Authority@123"),
                        now(),
                    ),
                )
        db.commit()


init_db()


def create_notification(user_id, message):
    if user_id:
        execute(
            "INSERT INTO notifications (user_id, message, created_at) VALUES (?, ?, ?)",
            (user_id, message, now()),
        )


def complaint_with_officer(where, params=()):
    return all_rows(
        f"""
        SELECT c.*, citizen.full_name AS citizen_name,
               officer.full_name AS officer_name, officer.department AS officer_department,
               admin.full_name AS admin_name
        FROM complaints c
        JOIN users citizen ON citizen.id = c.citizen_id
        LEFT JOIN users officer ON officer.id = c.assigned_officer_id
        LEFT JOIN users admin ON admin.id = c.assigned_admin_id
        {where}
        ORDER BY c.updated_at DESC
        """,
        params,
    )


def services_with_officer(where, params=()):
    return all_rows(
        f"""
        SELECT s.*, citizen.full_name AS citizen_name,
               officer.full_name AS officer_name, officer.department AS officer_department,
               admin.full_name AS admin_name
        FROM service_applications s
        JOIN users citizen ON citizen.id = s.citizen_id
        LEFT JOIN users officer ON officer.id = s.assigned_officer_id
        LEFT JOIN users admin ON admin.id = s.assigned_admin_id
        {where}
        ORDER BY s.updated_at DESC
        """,
        params,
    )


def active_officers():
    officers = all_rows(
        "SELECT id, full_name, department, email FROM users WHERE role = 'OFFICER' AND active_status = 'ACTIVE' ORDER BY full_name"
    )
    app.logger.info("Officer count=%s ids=%s names=%s", len(officers), [o["id"] for o in officers], [o["full_name"] for o in officers])
    return officers


@app.route("/")
def home():
    if current_user():
        return redirect(url_for("dashboard"))
    return redirect(url_for("login"))


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        email = request.form["email"].strip().lower()
        password = request.form["password"]
        user = one("SELECT * FROM users WHERE email = ?", (email,))
        if not user or not check_password_hash(user["password_hash"], password):
            flash("Invalid email or password.", "error")
            return redirect(url_for("login"))
        if user["active_status"] == "PENDING_APPROVAL":
            session["pending_email"] = user["email"]
            return redirect(url_for("pending_approval"))
        if user["active_status"] != "ACTIVE":
            flash("Account is not active.", "error")
            return redirect(url_for("login"))
        session.clear()
        session["user_id"] = user["id"]
        execute("UPDATE users SET last_login = ? WHERE id = ?", (now(), user["id"]))
        audit("Login", f"{user['email']} logged in", user["id"])
        return redirect(url_for("dashboard"))
    return render_template("login.html")


@app.route("/logout")
@login_required
def logout():
    audit("Logout", "User logged out")
    session.clear()
    return redirect(url_for("login"))


@app.route("/pending-approval")
def pending_approval():
    return render_template("pending.html", email=session.get("pending_email"))


@app.route("/register/citizen", methods=["GET", "POST"])
def register_citizen():
    if request.method == "POST":
        if request.form["password"] != request.form["confirm_password"]:
            flash("Passwords must match.", "error")
            return redirect(url_for("register_citizen"))
        try:
            execute(
                """
                INSERT INTO users
                (full_name, email, password_hash, role, mobile_number, address, village, active_status, created_at)
                VALUES (?, ?, ?, 'CITIZEN', ?, ?, ?, 'ACTIVE', ?)
                """,
                (
                    request.form["full_name"],
                    request.form["email"].strip().lower(),
                    generate_password_hash(request.form["password"]),
                    request.form.get("mobile_number"),
                    request.form.get("address"),
                    request.form.get("village"),
                    now(),
                ),
            )
            audit("Citizen Registration", request.form["email"].strip().lower(), None)
            flash("Citizen registration complete. Please login.", "success")
            return redirect(url_for("login"))
        except sqlite3.IntegrityError:
            flash("Email already exists.", "error")
    return render_template("register_citizen.html")


@app.route("/register/admin", methods=["GET", "POST"])
def register_admin():
    if request.method == "POST":
        employee_id = request.form["employee_id"].strip()
        email = request.form["email"].strip().lower()
        if len(request.form["password"]) < 8:
            flash("Password must be at least 8 characters.", "error")
            return redirect(url_for("register_admin"))
        if request.form["password"] != request.form["confirm_password"]:
            flash("Passwords must match.", "error")
            return redirect(url_for("register_admin"))
        try:
            db = get_db()
            cursor = db.execute(
                """
                INSERT INTO users
                (full_name, email, password_hash, role, department, mobile_number, employee_id,
                 district, mandal, village_ward, active_status, created_at)
                VALUES (?, ?, ?, 'ADMIN', ?, ?, ?, ?, ?, ?, 'PENDING_APPROVAL', ?)
                """,
                (
                    request.form["full_name"],
                    email,
                    generate_password_hash(request.form["password"]),
                    request.form["department"],
                    request.form["mobile_number"],
                    employee_id,
                    request.form["district"],
                    request.form["mandal"],
                    request.form["village_ward"],
                    now(),
                ),
            )
            user_id = cursor.lastrowid
            db.execute(
                """
                INSERT INTO admin_requests
                (user_id, full_name, email, mobile_number, employee_id, department, district, mandal,
                 village_ward, status, submitted_date)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'PENDING_APPROVAL', ?)
                """,
                (
                    user_id,
                    request.form["full_name"],
                    email,
                    request.form["mobile_number"],
                    employee_id,
                    request.form["department"],
                    request.form["district"],
                    request.form["mandal"],
                    request.form["village_ward"],
                    now(),
                ),
            )
            db.commit()
            audit("Admin Registration", f"Request created for {email}", user_id)
            flash("Admin registration submitted. Please wait for Government Authority approval.", "success")
            return redirect(url_for("login"))
        except sqlite3.IntegrityError:
            flash("Email or Employee ID already exists.", "error")
    return render_template("register_admin.html")


@app.route("/dashboard")
@login_required
def dashboard():
    user = current_user()
    if user["active_status"] == "PENDING_APPROVAL":
        return redirect(url_for("pending_approval"))
    routes = {
        "GOVERNMENT_AUTHORITY": "authority_dashboard",
        "ADMIN": "admin_dashboard",
        "OFFICER": "officer_dashboard",
        "CITIZEN": "citizen_dashboard",
    }
    return redirect(url_for(routes.get(user["role"], "login")))


@app.route("/authority")
@roles_required("GOVERNMENT_AUTHORITY")
def authority_dashboard():
    stats = {
        "pending_admins": one("SELECT COUNT(*) AS n FROM admin_requests WHERE status = 'PENDING_APPROVAL' AND archived = 0")["n"],
        "complaints": one("SELECT COUNT(*) AS n FROM complaints")["n"],
        "services": one("SELECT COUNT(*) AS n FROM service_applications")["n"],
        "audit": one("SELECT COUNT(*) AS n FROM audit_logs WHERE archived = 0")["n"],
    }
    return render_template("authority_dashboard.html", stats=stats)


@app.route("/authority/admin-requests")
@roles_required("GOVERNMENT_AUTHORITY")
def authority_admin_requests():
    status = request.args.get("status", "PENDING_APPROVAL")
    archived = 1 if request.args.get("archived") == "1" else 0
    rows = all_rows(
        "SELECT * FROM admin_requests WHERE status = ? AND archived = ? ORDER BY submitted_date DESC",
        (status, archived),
    )
    return render_template("admin_requests.html", rows=rows, status=status, archived=archived)


@app.route("/authority/admin-requests/<int:request_id>/<action>", methods=["POST"])
@roles_required("GOVERNMENT_AUTHORITY")
def authority_admin_request_action(request_id, action):
    req = one("SELECT * FROM admin_requests WHERE id = ?", (request_id,))
    app.logger.info("Admin request action=%s received_id=%s lookup=%s", action, request_id, dict(req) if req else None)
    if not req:
        flash("Registration not found.", "error")
        return redirect(url_for("authority_admin_requests"))
    remarks = request.form.get("remarks", "")
    if action == "approve":
        execute(
            "UPDATE admin_requests SET status = 'APPROVED', verification_remarks = ?, verification_date = ?, verified_by = ? WHERE id = ?",
            (remarks, now(), session["user_id"], request_id),
        )
        execute("UPDATE users SET active_status = 'ACTIVE' WHERE id = ?", (req["user_id"],))
        create_notification(req["user_id"], "Your Admin registration has been approved.")
        audit("Admin Approval", f"Approved admin request {request_id}: {req['email']}")
        flash("Admin approved and login enabled.", "success")
    elif action == "reject":
        execute(
            "UPDATE admin_requests SET status = 'REJECTED', verification_remarks = ?, verification_date = ?, verified_by = ? WHERE id = ?",
            (remarks, now(), session["user_id"], request_id),
        )
        execute("UPDATE users SET active_status = 'REJECTED' WHERE id = ?", (req["user_id"],))
        audit("Admin Rejection", f"Rejected admin request {request_id}: {req['email']}")
        flash("Admin request rejected.", "success")
    elif action == "archive":
        execute("UPDATE admin_requests SET archived = 1 WHERE id = ?", (request_id,))
        audit("Admin Request Archive", f"Archived admin request {request_id}")
        flash("Request hidden from normal lists.", "success")
    elif action == "restore":
        execute("UPDATE admin_requests SET archived = 0 WHERE id = ?", (request_id,))
        audit("Admin Request Restore", f"Restored admin request {request_id}")
        flash("Request restored.", "success")
    return redirect(url_for("authority_admin_requests", status=req["status"] if action in ("archive", "restore") else "PENDING_APPROVAL"))


@app.route("/authority/complaints")
@roles_required("GOVERNMENT_AUTHORITY")
def authority_complaints():
    rows = complaint_with_officer("")
    return render_template("complaints.html", rows=rows, can_assign=False, title="All Complaints")


@app.route("/authority/services")
@roles_required("GOVERNMENT_AUTHORITY")
def authority_services():
    rows = services_with_officer("")
    return render_template("services.html", rows=rows, officers=active_officers(), can_assign=True, title="Service Applications")


@app.route("/authority/services/<int:service_id>/assign", methods=["POST"])
@roles_required("GOVERNMENT_AUTHORITY")
def authority_assign_service(service_id):
    return assign_service(service_id, allow_reassign=True, redirect_endpoint="authority_services")


@app.route("/authority/audit-logs")
@roles_required("GOVERNMENT_AUTHORITY")
def authority_audit_logs():
    archived = 1 if request.args.get("archived") == "1" else 0
    rows = all_rows(
        """
        SELECT a.*, u.full_name AS user_name
        FROM audit_logs a
        LEFT JOIN users u ON u.id = a.user_id
        WHERE a.archived = ?
        ORDER BY a.created_at DESC
        """,
        (archived,),
    )
    return render_template("audit_logs.html", rows=rows, archived=archived)


@app.route("/authority/audit-logs/<int:log_id>/<action>", methods=["POST"])
@roles_required("GOVERNMENT_AUTHORITY")
def authority_audit_log_action(log_id, action):
    if action == "archive":
        execute("UPDATE audit_logs SET archived = 1 WHERE id = ?", (log_id,))
        audit("Audit Log Archive", f"Archived audit log {log_id}")
    elif action == "restore":
        execute("UPDATE audit_logs SET archived = 0 WHERE id = ?", (log_id,))
        audit("Audit Log Restore", f"Restored audit log {log_id}")
    return redirect(url_for("authority_audit_logs"))


@app.route("/admin")
@roles_required("ADMIN")
def admin_dashboard():
    stats = {
        "officers": one("SELECT COUNT(*) AS n FROM users WHERE role = 'OFFICER' AND active_status = 'ACTIVE'")["n"],
        "complaints": one("SELECT COUNT(*) AS n FROM complaints")["n"],
        "services": one("SELECT COUNT(*) AS n FROM service_applications")["n"],
    }
    return render_template("admin_dashboard.html", stats=stats)


@app.route("/admin/officers", methods=["GET", "POST"])
@roles_required("ADMIN")
def admin_officers():
    if request.method == "POST":
        try:
            execute(
                """
                INSERT INTO users
                (full_name, email, password_hash, role, department, mobile_number, active_status, created_at)
                VALUES (?, ?, ?, 'OFFICER', ?, ?, 'ACTIVE', ?)
                """,
                (
                    request.form["full_name"],
                    request.form["email"].strip().lower(),
                    generate_password_hash(request.form["password"]),
                    request.form["department"],
                    request.form["mobile_number"],
                    now(),
                ),
            )
            audit("Officer Creation", f"Created officer {request.form['email'].strip().lower()}")
            flash("Officer created.", "success")
        except sqlite3.IntegrityError:
            flash("Officer email already exists.", "error")
    rows = active_officers()
    return render_template("officers.html", rows=rows)


@app.route("/admin/complaints")
@roles_required("ADMIN")
def admin_complaints():
    rows = complaint_with_officer("")
    return render_template("complaints.html", rows=rows, officers=active_officers(), can_assign=True, title="Complaint Assignment")


@app.route("/admin/complaints/<int:complaint_id>/assign", methods=["POST"])
@roles_required("ADMIN")
def admin_assign_complaint(complaint_id):
    complaint = one("SELECT * FROM complaints WHERE id = ?", (complaint_id,))
    if not complaint:
        abort(404)
    user = current_user()
    if complaint["assigned_admin_id"] and complaint["assigned_admin_id"] != user["id"]:
        flash("Already assigned by another Admin. Only the original Admin or Government Authority can reassign.", "error")
        return redirect(url_for("admin_complaints"))
    officer_id = request.form.get("assigned_officer_id")
    officer = one("SELECT * FROM users WHERE id = ? AND role = 'OFFICER' AND active_status = 'ACTIVE'", (officer_id,))
    app.logger.info("Complaint assignment payload complaint=%s admin=%s officer=%s officer_lookup=%s", complaint_id, user["id"], officer_id, dict(officer) if officer else None)
    if not officer:
        flash("Selected officer was not found.", "error")
        return redirect(url_for("admin_complaints"))
    execute(
        """
        UPDATE complaints
        SET assigned_officer_id = ?, assigned_admin_id = ?, assigned_at = ?, assignment_remarks = ?,
            status = 'ASSIGNED', updated_at = ?
        WHERE id = ?
        """,
        (officer_id, user["id"], now(), request.form.get("assignment_remarks", ""), now(), complaint_id),
    )
    execute(
        "INSERT INTO timelines (entity_type, entity_id, status, remarks, updated_by, created_at) VALUES ('COMPLAINT', ?, 'ASSIGNED', ?, ?, ?)",
        (complaint_id, request.form.get("assignment_remarks", ""), user["id"], now()),
    )
    create_notification(officer_id, f"Complaint {complaint['complaint_no']} assigned to you.")
    create_notification(complaint["citizen_id"], f"Complaint {complaint['complaint_no']} assigned to {officer['full_name']}.")
    audit("Complaint Assignment", f"Complaint {complaint_id} assigned to officer {officer_id}")
    flash("Complaint assigned.", "success")
    return redirect(url_for("admin_complaints"))


@app.route("/admin/services")
@roles_required("ADMIN")
def admin_services():
    rows = services_with_officer("")
    return render_template("services.html", rows=rows, officers=active_officers(), can_assign=True, title="Service Assignment")


@app.route("/admin/services/<int:service_id>/assign", methods=["POST"])
@roles_required("ADMIN")
def admin_assign_service(service_id):
    return assign_service(service_id, allow_reassign=False, redirect_endpoint="admin_services")


def assign_service(service_id, allow_reassign, redirect_endpoint):
    service = one("SELECT * FROM service_applications WHERE id = ?", (service_id,))
    if not service:
        abort(404)
    user = current_user()
    if service["assigned_admin_id"] and service["assigned_admin_id"] != user["id"] and not allow_reassign:
        flash("Already assigned by another Admin. Only the original Admin or Government Authority can reassign.", "error")
        return redirect(url_for(redirect_endpoint))
    officer_id = request.form.get("assigned_officer_id")
    officer = one("SELECT * FROM users WHERE id = ? AND role = 'OFFICER' AND active_status = 'ACTIVE'", (officer_id,))
    app.logger.info(
        "Service assignment payload service=%s actor=%s officer=%s officer_lookup=%s",
        service_id,
        user["id"],
        officer_id,
        dict(officer) if officer else None,
    )
    if not officer:
        flash("Selected officer was not found.", "error")
        return redirect(url_for(redirect_endpoint))
    execute(
        """
        UPDATE service_applications
        SET assigned_officer_id = ?, assigned_admin_id = ?, assigned_at = ?, assignment_remarks = ?,
            status = CASE WHEN status = 'SUBMITTED' THEN 'UNDER_VERIFICATION' ELSE status END,
            updated_at = ?
        WHERE id = ?
        """,
        (officer_id, user["id"], now(), request.form.get("assignment_remarks", ""), now(), service_id),
    )
    execute(
        "INSERT INTO timelines (entity_type, entity_id, status, remarks, updated_by, created_at) VALUES ('SERVICE', ?, 'ASSIGNED', ?, ?, ?)",
        (service_id, request.form.get("assignment_remarks", ""), user["id"], now()),
    )
    create_notification(officer_id, f"Service application {service['application_no']} assigned to you.")
    create_notification(service["citizen_id"], f"Service application {service['application_no']} assigned to {officer['full_name']}.")
    audit("Service Assignment", f"Service {service_id} assigned to officer {officer_id}")
    flash("Service application assigned.", "success")
    return redirect(url_for(redirect_endpoint))


@app.route("/officer")
@roles_required("OFFICER")
def officer_dashboard():
    user = current_user()
    complaints = complaint_with_officer("WHERE c.assigned_officer_id = ?", (user["id"],))
    services = services_with_officer("WHERE s.assigned_officer_id = ?", (user["id"],))
    return render_template("officer_dashboard.html", complaints=complaints, services=services)


@app.route("/citizen")
@roles_required("CITIZEN")
def citizen_dashboard():
    user = current_user()
    complaints = complaint_with_officer("WHERE c.citizen_id = ?", (user["id"],))
    services = services_with_officer("WHERE s.citizen_id = ?", (user["id"],))
    return render_template("citizen_dashboard.html", complaints=complaints, services=services)


@app.route("/citizen/complaints/new", methods=["GET", "POST"])
@roles_required("CITIZEN")
def citizen_new_complaint():
    if request.method == "POST":
        db = get_db()
        user = current_user()
        created = now()
        cursor = db.execute(
            """
            INSERT INTO complaints
            (citizen_id, title, category, description, location, status, created_at, updated_at)
            VALUES (?, ?, ?, ?, ?, 'SUBMITTED', ?, ?)
            """,
            (
                user["id"],
                request.form["title"],
                request.form["category"],
                request.form["description"],
                request.form.get("location"),
                created,
                created,
            ),
        )
        complaint_id = cursor.lastrowid
        complaint_no = f"CMP{complaint_id:05d}"
        db.execute("UPDATE complaints SET complaint_no = ? WHERE id = ?", (complaint_no, complaint_id))
        db.execute(
            "INSERT INTO timelines (entity_type, entity_id, status, remarks, updated_by, created_at) VALUES ('COMPLAINT', ?, 'SUBMITTED', 'Complaint submitted', ?, ?)",
            (complaint_id, user["id"], created),
        )
        db.commit()
        audit("Complaint Submitted", complaint_no)
        flash("Complaint submitted.", "success")
        return redirect(url_for("citizen_dashboard"))
    return render_template("new_complaint.html")


@app.route("/citizen/services/new", methods=["GET", "POST"])
@roles_required("CITIZEN")
def citizen_new_service():
    if request.method == "POST":
        db = get_db()
        user = current_user()
        created = now()
        cursor = db.execute(
            """
            INSERT INTO service_applications
            (citizen_id, service_type, district, village, documents, status, created_at, updated_at)
            VALUES (?, ?, ?, ?, ?, 'SUBMITTED', ?, ?)
            """,
            (
                user["id"],
                request.form["service_type"],
                request.form.get("district"),
                request.form.get("village"),
                request.form.get("documents"),
                created,
                created,
            ),
        )
        service_id = cursor.lastrowid
        app_no = f"APP{service_id:05d}"
        db.execute("UPDATE service_applications SET application_no = ? WHERE id = ?", (app_no, service_id))
        db.execute(
            "INSERT INTO timelines (entity_type, entity_id, status, remarks, updated_by, created_at) VALUES ('SERVICE', ?, 'SUBMITTED', 'Application submitted', ?, ?)",
            (service_id, user["id"], created),
        )
        db.commit()
        audit("Service Application Submitted", app_no)
        flash("Service application submitted.", "success")
        return redirect(url_for("citizen_dashboard"))
    return render_template("new_service.html")


@app.route("/complaints/<int:complaint_id>")
@login_required
def complaint_detail(complaint_id):
    row = complaint_with_officer("WHERE c.id = ?", (complaint_id,))
    if not row:
        abort(404)
    user = current_user()
    complaint = row[0]
    if user["role"] == "CITIZEN" and complaint["citizen_id"] != user["id"]:
        return render_template("access_denied.html"), 403
    if user["role"] == "OFFICER" and complaint["assigned_officer_id"] != user["id"]:
        return render_template("access_denied.html"), 403
    timeline = all_rows("SELECT t.*, u.full_name AS user_name FROM timelines t LEFT JOIN users u ON u.id = t.updated_by WHERE entity_type = 'COMPLAINT' AND entity_id = ? ORDER BY created_at", (complaint_id,))
    return render_template("complaint_detail.html", row=complaint, timeline=timeline)


@app.route("/services/<int:service_id>")
@login_required
def service_detail(service_id):
    row = services_with_officer("WHERE s.id = ?", (service_id,))
    if not row:
        abort(404)
    user = current_user()
    service = row[0]
    if user["role"] == "CITIZEN" and service["citizen_id"] != user["id"]:
        return render_template("access_denied.html"), 403
    if user["role"] == "OFFICER" and service["assigned_officer_id"] != user["id"]:
        return render_template("access_denied.html"), 403
    timeline = all_rows("SELECT t.*, u.full_name AS user_name FROM timelines t LEFT JOIN users u ON u.id = t.updated_by WHERE entity_type = 'SERVICE' AND entity_id = ? ORDER BY created_at", (service_id,))
    return render_template("service_detail.html", row=service, timeline=timeline)


@app.route("/change-password", methods=["GET", "POST"])
@login_required
def change_password():
    user = current_user()
    if request.method == "POST":
        if not check_password_hash(user["password_hash"], request.form["current_password"]):
            flash("Current password is incorrect.", "error")
        elif len(request.form["new_password"]) < 8:
            flash("New password must be at least 8 characters.", "error")
        elif request.form["new_password"] != request.form["confirm_password"]:
            flash("Passwords must match.", "error")
        else:
            execute("UPDATE users SET password_hash = ? WHERE id = ?", (generate_password_hash(request.form["new_password"]), user["id"]))
            audit("Password Change", "Password changed")
            flash("Password changed.", "success")
            return redirect(url_for("dashboard"))
    return render_template("change_password.html")


if __name__ == "__main__":
    app.run(debug=True)
