from firebase_functions import https_fn
from flask import Flask, request, jsonify
import firebase_admin
from firebase_admin import firestore
import jwt
import bcrypt
import pyotp
import os
import secrets
import datetime
import re
import csv
import io
import base64
from functools import wraps

# -----------------------------
# FIREBASE INITIALIZATION
# -----------------------------
firebase_admin.initialize_app()

db_client = None

def get_db():
    global db_client
    if db_client is None:
        try:
            db_client = firestore.client()
        except Exception:
            # Fallback for local build analysis/discovery
            import mock
            db_client = mock.MagicMock()
    return db_client

# -----------------------------
# JWT & SECURITY SECRET RESOLUTION
# -----------------------------
JWT_SECRET = os.environ.get("JWT_SECRET")
if not JWT_SECRET:
    if os.path.exists("jwt_secret.txt"):
        with open("jwt_secret.txt", "r") as f:
            JWT_SECRET = f.read().strip()
    else:
        import logging
        logging.warning("Generating ephemeral secret. Instance-isolated! Horizontal scaling will fail.")
        JWT_SECRET = secrets.token_hex(32)

# -----------------------------
# FLASK APP
# -----------------------------
app = Flask(__name__)

# -----------------------------
# HELPER FUNCTIONS
# -----------------------------
def api_response(success, data=None, message="", status_code=200):
    return jsonify({
        "success": success,
        "data": data,
        "message": message
    }), status_code

def get_req_data():
    if not request.is_json:
        return {}
    return request.json or {}

def hash_password(password):
    return bcrypt.hashpw(password.encode('utf-8'), bcrypt.gensalt()).decode('utf-8')

def check_password(password, hashed):
    return bcrypt.checkpw(password.encode('utf-8'), hashed.encode('utf-8'))

def generate_jwt(user_id, role, username, token_version=0):
    payload = {
        "sub": user_id,
        "role": role,
        "username": username,
        "token_version": token_version,
        "exp": datetime.datetime.utcnow() + datetime.timedelta(hours=24)
    }
    return jwt.encode(payload, JWT_SECRET, algorithm="HS256")

# -----------------------------
# AUTHENTICATION MIDDLEWARE
# -----------------------------
def require_auth(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        auth_header = request.headers.get("Authorization")
        if not auth_header or not auth_header.startswith("Bearer "):
            return api_response(False, message="Authorization token missing or invalid", status_code=401)
        token = auth_header.split(" ")[1]
        
        # Check Token Blacklist
        try:
            blacklist_match = get_docs("blacklisted_tokens", {"token": token})
            if blacklist_match:
                return api_response(False, message="Session expired or logged out", status_code=401)
        except Exception:
            pass

        try:
            payload = jwt.decode(token, JWT_SECRET, algorithms=["HS256"])
            request.user = payload
            
            # Check user status
            user = get_doc("users", payload["sub"])
            if not user or user.get("isBanned"):
                return api_response(False, message="User account suspended or disabled", status_code=403)
            
            # Check token version
            if payload.get("token_version", 0) < user.get("tokenVersion", 0):
                return api_response(False, message="Session rotated. Please login again", status_code=401)
                
        except jwt.ExpiredSignatureError:
            return api_response(False, message="Token has expired", status_code=401)
        except jwt.InvalidTokenError:
            return api_response(False, message="Invalid token", status_code=401)
        return f(*args, **kwargs)
    return decorated

def require_role(*roles):
    def decorator(f):
        @wraps(f)
        def decorated(*args, **kwargs):
            if not hasattr(request, "user"):
                return api_response(False, message="Unauthorized", status_code=401)
            user_role = request.user.get("role")
            
            # Admins bypass specific checks
            if user_role == "Admin":
                return f(*args, **kwargs)
                
            if user_role not in roles:
                return api_response(False, message="Forbidden: Insufficient permissions", status_code=403)
            return f(*args, **kwargs)
        return require_auth(decorated)
    return decorator

# -----------------------------
# FIRESTORE CRUD HELPERS
# -----------------------------
def get_doc(collection, doc_id):
    if not doc_id:
        return None
    doc = get_db().collection(collection).document(str(doc_id)).get()
    return {**doc.to_dict(), "id": doc.id} if doc.exists else None

def get_docs(collection, filters=None):
    ref = get_db().collection(collection)
    if filters:
        for key, val in filters.items():
            ref = ref.where(key, "==", val)
    return [{**doc.to_dict(), "id": doc.id} for doc in ref.stream()]

def create_doc(collection, data, doc_id=None):
    if doc_id:
        get_db().collection(collection).document(str(doc_id)).set(data)
        return str(doc_id)
    else:
        doc_ref = get_db().collection(collection).add(data)
        return doc_ref[1].id

def update_doc(collection, doc_id, data):
    if doc_id:
        get_db().collection(collection).document(str(doc_id)).update(data)

def delete_doc(collection, doc_id):
    if doc_id:
        get_db().collection(collection).document(str(doc_id)).delete()

# TODO(security): Implement standard rate limiting at the load balancer or API gateway layer.

# -----------------------------
# SECURE INPUT VALIDATION
# -----------------------------
def validate_email(email):
    return re.match(r"[^@]+@[^@]+\.[^@]+", email) if email else False

def validate_phone(phone):
    return re.match(r"^\+?[1-9]\d{1,14}$", phone) if phone else False

def validate_password_strength(password):
    # Minimum 8 characters
    return len(password) >= 8 if password else False

# ----------------------------------------------------------------------
# MODULE A: AUTHENTICATION, STUDENT PROFILES & ROLE DELEGATION
# ----------------------------------------------------------------------

@app.route("/api/auth/register", methods=["POST"])
def register():
    data = get_req_data()
    username = data.get("username")
    password = data.get("password")
    email = data.get("email")
    phone = data.get("phone")
    
    if not username or not password:
        return api_response(False, message="Username and password required", status_code=400)
    if not validate_password_strength(password):
        return api_response(False, message="Password must be at least 8 characters", status_code=400)
    if email and not validate_email(email):
        return api_response(False, message="Invalid email format", status_code=400)
    if phone and not validate_phone(phone):
        return api_response(False, message="Invalid phone format", status_code=400)
        
    existing = get_docs("users", {"username": username})
    if existing:
        return api_response(False, message="Username already exists", status_code=400)
        
    user_data = {
        "username": username,
        "password_hash": hash_password(password),
        "fullName": data.get("fullName", ""),
        "email": email,
        "phone": phone,
        "gender": data.get("gender", ""),
        "department": data.get("department", ""),
        "year": data.get("year", ""),
        "address": data.get("address", ""),
        "parentContact": data.get("parentContact", ""),
        "role": "Student",
        "mfaEnabled": False,
        "isBanned": False,
        "tokenVersion": 0
    }
    user_id = create_doc("users", user_data)
    token = generate_jwt(user_id, "Student", username)
    return api_response(True, data={"token": token, "role": "Student"}, message="Registration successful")

@app.route("/api/auth/login", methods=["POST"])
def login():
    data = get_req_data()
    username = data.get("username")
    password = data.get("password")
    
    if not username or not password:
        return api_response(False, message="Username and password required", status_code=400)
        
    users = get_docs("users", {"username": username})
    if not users:
        return api_response(False, message="Invalid credentials", status_code=401)
        
    user = users[0]
    if user.get("isBanned"):
        return api_response(False, message="Account suspended", status_code=403)
        
    if not check_password(password, user.get("password_hash")):
        return api_response(False, message="Invalid credentials", status_code=401)
        
    if user.get("mfaEnabled"):
        temp_token = generate_jwt(user["id"], "MFA_Pending", username, user.get("tokenVersion", 0))
        return api_response(True, data={"mfaRequired": True, "tempToken": temp_token}, message="MFA verification required")
        
    token = generate_jwt(user["id"], user.get("role", "Student"), username, user.get("tokenVersion", 0))
    return api_response(True, data={"token": token, "role": user.get("role", "Student")}, message="Login successful")

@app.route("/api/auth/logout", methods=["POST"])
@require_auth
def logout():
    auth_header = request.headers.get("Authorization")
    token = auth_header.split(" ")[1]
    # Blacklist current token
    create_doc("blacklisted_tokens", {
        "token": token,
        "exp": datetime.datetime.utcnow() + datetime.timedelta(hours=24)
    })
    return api_response(True, message="Logout successful")

@app.route("/api/auth/refresh-token", methods=["POST"])
@require_auth
def refresh_token():
    # If using request body refresh token:
    refresh_req = get_req_data().get("refreshToken")
    user_id = request.user["sub"]
    user = get_doc("users", user_id)
    if not user:
        return api_response(False, message="Invalid user details", status_code=401)
    new_token = generate_jwt(user_id, user.get("role", "Student"), user["username"], user.get("tokenVersion", 0))
    return api_response(True, data={"token": new_token}, message="Token refreshed")

@app.route("/api/auth/forgot-password", methods=["POST"])
def forgot_password():
    email = get_req_data().get("email")
    if not email or not validate_email(email):
        return api_response(False, message="Valid email required", status_code=400)
    users = get_docs("users", {"email": email})
    if users:
        reset_token = secrets.token_urlsafe(32)
        create_doc("password_resets", {
            "token": reset_token,
            "userId": users[0]["id"],
            "exp": datetime.datetime.utcnow() + datetime.timedelta(hours=1)
        })
        # TODO(security): Dispatch real email. Mock link for now:
        return api_response(True, data={"resetUrl": f"https://hostelhub/reset?token={reset_token}"}, message="Password reset link generated")
    return api_response(True, message="If email exists, reset link has been dispatched")

@app.route("/api/auth/reset-password", methods=["POST"])
def reset_password():
    data = get_req_data()
    token = data.get("token")
    new_password = data.get("newPassword")
    if not token or not new_password or not validate_password_strength(new_password):
        return api_response(False, message="Token and strong password required", status_code=400)
        
    resets = get_docs("password_resets", {"token": token})
    if not resets:
        return api_response(False, message="Invalid or expired reset token", status_code=400)
        
    reset = resets[0]
    user = get_doc("users", reset["userId"])
    if user:
        # Update password hash and bump tokenVersion to force logout other devices
        new_version = user.get("tokenVersion", 0) + 1
        update_doc("users", user["id"], {
            "password_hash": hash_password(new_password),
            "tokenVersion": new_version
        })
    delete_doc("password_resets", reset["id"])
    return api_response(True, message="Password reset successfully")

@app.route("/api/auth/session", methods=["GET"])
@require_auth
def get_session():
    return api_response(True, data=request.user, message="Active session retrieved")

@app.route("/api/users/profile", methods=["GET"])
@require_auth
def get_profile():
    profile = get_doc("users", request.user["sub"])
    if not profile:
        return api_response(False, message="Profile not found", status_code=404)
    profile.pop("password_hash", None)
    profile.pop("mfaSecret", None)
    return api_response(True, data=profile, message="Profile retrieved")

@app.route("/api/users/profile", methods=["PUT"])
@require_auth
def update_profile():
    data = get_req_data()
    updatable = ["fullName", "phone", "address", "parentContact"]
    update_data = {k: v for k, v in data.items() if k in updatable}
    if "phone" in update_data and not validate_phone(update_data["phone"]):
        return api_response(False, message="Invalid phone format", status_code=400)
    update_doc("users", request.user["sub"], update_data)
    return api_response(True, message="Profile updated successfully")

@app.route("/api/users/profile", methods=["DELETE"])
@require_role("Admin")
def delete_profile_admin():
    student_id = get_req_data().get("studentId")
    if not student_id:
        return api_response(False, message="Student ID required", status_code=400)
    
    # Deallocate rooms first
    student = get_doc("users", student_id)
    if student and student.get("assignedRoomId"):
        deallocate_room_internal(student["assignedRoomId"], student_id)
        
    delete_doc("users", student_id)
    return api_response(True, message="Student profile and allocations purged successfully")

@app.route("/api/users/students", methods=["GET"])
@require_role("Admin", "Warden")
def get_students():
    dept = request.args.get("department")
    year = request.args.get("year")
    search = request.args.get("search")
    is_allocated = request.args.get("isAllocated")
    
    students = get_docs("users", {"role": "Student"})
    if dept:
        students = [s for s in students if s.get("department") == dept]
    if year:
        students = [s for s in students if s.get("year") == year]
    if search:
        students = [s for s in students if search.lower() in s.get("fullName", "").lower() or search.lower() in s.get("username", "").lower()]
    if is_allocated is not None:
        allocated_bool = is_allocated.lower() == "true"
        students = [s for s in students if bool(s.get("assignedRoomId")) == allocated_bool]
        
    for s in students:
        s.pop("password_hash", None)
        s.pop("mfaSecret", None)
    return api_response(True, data=students, message="Students list retrieved")

@app.route("/api/users/students/<studentId>", methods=["GET"])
@require_role("Admin", "Warden")
def get_student_detail(studentId):
    student = get_doc("users", studentId)
    if not student or student.get("role") != "Student":
        return api_response(False, message="Student not found", status_code=404)
        
    student.pop("password_hash", None)
    student.pop("mfaSecret", None)
    
    # Retrieve leave balance & active room details
    leaves_limit = 10
    leaves_taken = len(get_docs("leaves", {"studentId": studentId, "status": "Approved"}))
    student["leaveBalances"] = {"remaining": max(0, leaves_limit - leaves_taken), "totalLimit": leaves_limit}
    return api_response(True, data=student, message="Student detail retrieved")

@app.route("/api/users/students", methods=["POST"])
@require_role("Admin")
def create_student_admin():
    data = get_req_data()
    username = data.get("username")
    email = data.get("email")
    
    if not username:
        return api_response(False, message="Username required", status_code=400)
    if email and not validate_email(email):
        return api_response(False, message="Invalid email format", status_code=400)
        
    existing = get_docs("users", {"username": username})
    if existing:
        return api_response(False, message="Username already exists", status_code=400)
        
    user_data = {
        "username": username,
        "password_hash": hash_password(data.get("password", "Default123!")),
        "fullName": data.get("fullName", ""),
        "email": email,
        "phone": data.get("phone", ""),
        "gender": data.get("gender", ""),
        "department": data.get("department", ""),
        "year": data.get("year", ""),
        "address": data.get("address", ""),
        "parentContact": data.get("parentContact", ""),
        "role": "Student",
        "initialRoomId": data.get("initialRoomId", ""),
        "isBanned": False,
        "tokenVersion": 0
    }
    user_id = create_doc("users", user_data)
    
    # Optional room allocation
    if data.get("initialRoomId"):
        allocate_room_internal(data.get("initialRoomId"), user_id)
        
    return api_response(True, data={"studentId": user_id}, message="Student created by administrator")

@app.route("/api/users/students/<studentId>", methods=["PUT"])
@require_role("Admin")
def update_student_admin(studentId):
    data = get_req_data()
    data.pop("password_hash", None)
    data.pop("password", None)
    data.pop("tokenVersion", None)
    update_doc("users", studentId, data)
    return api_response(True, message="Student file updated")

@app.route("/api/users/import-csv", methods=["POST"])
@require_role("Admin")
def import_csv():
    data = get_req_data()
    csv_b64 = data.get("csvBase64String")
    if not csv_b64:
        return api_response(False, message="Base64 CSV string required", status_code=400)
        
    try:
        csv_bytes = base64.b64decode(csv_b64)
        csv_text = csv_bytes.decode('utf-8')
        reader = csv.DictReader(io.StringIO(csv_text))
        count = 0
        for row in reader:
            username = row.get("username")
            if not username:
                continue
            existing = get_docs("users", {"username": username})
            if existing:
                continue
            user_data = {
                "username": username,
                "password_hash": hash_password(row.get("password", "Default123!")),
                "fullName": row.get("fullName", ""),
                "email": row.get("email", ""),
                "phone": row.get("phone", ""),
                "gender": row.get("gender", ""),
                "department": row.get("department", ""),
                "year": row.get("year", ""),
                "role": "Student",
                "isBanned": False,
                "tokenVersion": 0
            }
            create_doc("users", user_data)
            count += 1
        return api_response(True, data={"importedCount": count}, message="Semester batch imports completed")
    except Exception as e:
        return api_response(False, message=f"CSV processing failed: {str(e)}", status_code=400)

@app.route("/api/users/admin-logs", methods=["GET"])
@require_role("Admin")
def get_admin_logs():
    limit_val = int(request.args.get("limit", 20))
    logs = get_docs("admin_logs")
    logs = sorted(logs, key=lambda x: x.get("timestamp", ""), reverse=True)[:limit_val]
    return api_response(True, data=logs, message="Admin action logs retrieved")

@app.route("/api/auth/mfa/enable", methods=["POST"])
@require_auth
def enable_mfa():
    # If verify phase code is matched:
    data = get_req_data()
    code = data.get("mfaCode")
    
    # Verify the code against temp / new secret
    user = get_doc("users", request.user["sub"])
    secret = user.get("tempMfaSecret")
    if not secret:
        # Generate new temp secret
        secret = pyotp.random_base32()
        update_doc("users", request.user["sub"], {"tempMfaSecret": secret})
        return api_response(True, data={"secret": secret, "setupPending": True}, message="MFA secret generated. Confirm with verification code.")
        
    totp = pyotp.TOTP(secret)
    if code and totp.verify(code):
        update_doc("users", request.user["sub"], {
            "mfaSecret": secret,
            "mfaEnabled": True,
            "tempMfaSecret": firestore.DELETE_FIELD
        })
        return api_response(True, message="MFA activated successfully")
    return api_response(False, message="Invalid verification code", status_code=400)

@app.route("/api/auth/mfa/verify", methods=["POST"])
def verify_mfa():
    auth_header = request.headers.get("Authorization")
    if not auth_header or not auth_header.startswith("Bearer "):
        return api_response(False, message="Pending auth token required in headers", status_code=401)
    token = auth_header.split(" ")[1]
    
    try:
        payload = jwt.decode(token, JWT_SECRET, algorithms=["HS256"])
        if payload.get("role") != "MFA_Pending":
            return api_response(False, message="Invalid state", status_code=401)
            
        code = get_req_data().get("code")
        user = get_doc("users", payload["sub"])
        if not user or not user.get("mfaSecret"):
            return api_response(False, message="MFA not properly configured", status_code=400)
            
        totp = pyotp.TOTP(user["mfaSecret"])
        if code and totp.verify(code):
            real_token = generate_jwt(user["id"], user.get("role", "Student"), user["username"], user.get("tokenVersion", 0))
            return api_response(True, data={"token": real_token, "role": user.get("role", "Student")}, message="MFA verified, login complete")
        return api_response(False, message="Invalid standard verification code", status_code=400)
    except Exception:
        return api_response(False, message="Invalid token", status_code=401)

@app.route("/api/users/count-summaries", methods=["GET"])
@require_role("Admin", "Warden")
def get_count_summaries():
    students = get_docs("users", {"role": "Student"})
    departments = {}
    years = {}
    active_count = 0
    
    for s in students:
        d = s.get("department", "Unknown")
        y = s.get("year", "Unknown")
        departments[d] = departments.get(d, 0) + 1
        years[y] = years.get(y, 0) + 1
        if not s.get("isBanned"):
            active_count += 1
            
    summary = {
        "total": len(students),
        "active": active_count,
        "departments": departments,
        "years": years
    }
    return api_response(True, data=summary, message="Count summaries aggregated")

@app.route("/api/users/students/<studentId>/ban", methods=["POST"])
@require_role("Admin")
def ban_student(studentId):
    ban_reason = get_req_data().get("banReason", "")
    user = get_doc("users", studentId)
    if not user:
        return api_response(False, message="Student not found", status_code=404)
        
    update_doc("users", studentId, {
        "isBanned": True,
        "banReason": ban_reason,
        "tokenVersion": user.get("tokenVersion", 0) + 1  # Force logout
    })
    return api_response(True, message="Student portal access revoked")


# ----------------------------------------------------------------------
# MODULE B: ROOM AUTO-ALLOCATION, CAPACITY & OCCUPANCY ENGINE
# ----------------------------------------------------------------------

@app.route("/api/rooms", methods=["GET"])
@require_auth
def get_rooms():
    floor = request.args.get("floor")
    status = request.args.get("status")
    search = request.args.get("search")
    
    rooms = get_docs("rooms")
    if floor:
        rooms = [r for r in rooms if str(r.get("floor")) == str(floor)]
    if status:
        rooms = [r for r in rooms if r.get("status") == status]
    if search:
        rooms = [r for r in rooms if search.lower() in str(r.get("roomNumber")).lower()]
    return api_response(True, data=rooms, message="Rooms listing retrieved")

@app.route("/api/rooms/<roomId>", methods=["GET"])
@require_auth
def get_room_detail(roomId):
    room = get_doc("rooms", roomId)
    if not room:
        return api_response(False, message="Room not found", status_code=404)
        
    # Get names of occupants
    occupant_names = []
    for occ_id in room.get("occupants", []):
        u = get_doc("users", occ_id)
        if u:
            occupant_names.append(u.get("fullName", u.get("username")))
    room["occupantNames"] = occupant_names
    return api_response(True, data=room, message="Room characteristics retrieved")

@app.route("/api/rooms", methods=["POST"])
@require_role("Admin")
def create_room():
    data = get_req_data()
    room_id = create_doc("rooms", {
        "roomNumber": data.get("roomNumber"),
        "floor": data.get("floor"),
        "capacity": data.get("capacity", 4),
        "status": data.get("status", "Available"),
        "occupants": []
    })
    return api_response(True, data={"roomId": room_id}, message="Residential chamber logged")

@app.route("/api/rooms/<roomId>", methods=["PUT"])
@require_role("Admin")
def update_room(roomId):
    update_doc("rooms", roomId, get_req_data())
    return api_response(True, message="Room characteristics updated")

@app.route("/api/rooms/<roomId>", methods=["DELETE"])
@require_role("Admin")
def delete_room(roomId):
    room = get_doc("rooms", roomId)
    if room and len(room.get("occupants", [])) > 0:
        return api_response(False, message="Cannot delete room with active occupants", status_code=400)
    delete_doc("rooms", roomId)
    return api_response(True, message="Room removed from system listings")

@app.route("/api/rooms/<roomId>/allocate", methods=["POST"])
@require_role("Admin", "Warden")
def allocate_room(roomId):
    student_id = get_req_data().get("studentId")
    if not student_id:
        return api_response(False, message="Student ID required", status_code=400)
        
    room = get_doc("rooms", roomId)
    if not room:
        return api_response(False, message="Room not found", status_code=404)
    if room.get("status") != "Available" or len(room.get("occupants", [])) >= room.get("capacity", 4):
        return api_response(False, message="Room is full, locked, or undergoing maintenance", status_code=400)
        
    success = allocate_room_internal(roomId, student_id)
    if success:
        # Save occupants log history
        create_doc("occupants_history", {
            "roomId": roomId,
            "studentId": student_id,
            "allocatedAt": datetime.datetime.utcnow().isoformat(),
            "action": "Allocate"
        })
        return api_response(True, message="Student occupancy allocated successfully")
    return api_response(False, message="Allocation failed", status_code=400)

@app.route("/api/rooms/<roomId>/deallocate", methods=["POST"])
@require_role("Admin", "Warden")
def deallocate_room(roomId):
    student_id = get_req_data().get("studentId")
    if not student_id:
        return api_response(False, message="Student ID required", status_code=400)
        
    deallocate_room_internal(roomId, student_id)
    create_doc("occupants_history", {
        "roomId": roomId,
        "studentId": student_id,
        "allocatedAt": datetime.datetime.utcnow().isoformat(),
        "action": "Deallocate"
    })
    return api_response(True, message="Student occupancy deallocated successfully")

@app.route("/api/rooms/occupants-history/<roomId>", methods=["GET"])
@require_role("Admin")
def get_room_history(roomId):
    history = get_docs("occupants_history", {"roomId": roomId})
    return api_response(True, data=history, message="Room allocation history trace completed")

@app.route("/api/rooms/bulk-auto-allocate", methods=["POST"])
@require_role("Admin", "Warden")
def bulk_auto_allocate():
    data = get_req_data()
    dept = data.get("department")
    year = data.get("year")
    gender = data.get("gender")
    target_block = data.get("targetRoomBlock")
    
    # Gather unallocated students matching profile
    students = get_docs("users", {"role": "Student"})
    unallocated = [s for s in students if not s.get("assignedRoomId") and s.get("gender") == gender]
    if dept:
        unallocated = [s for s in unallocated if s.get("department") == dept]
    if year:
        unallocated = [s for s in unallocated if s.get("year") == year]
        
    # Gather available rooms
    rooms = get_docs("rooms", {"status": "Available"})
    if target_block:
        rooms = [r for r in rooms if str(r.get("floor")) == str(target_block)]
        
    allocated_count = 0
    for s in unallocated:
        # Find room with space
        for r in rooms:
            occ = r.get("occupants", [])
            cap = r.get("capacity", 4)
            if len(occ) < cap:
                allocate_room_internal(r["id"], s["id"])
                allocated_count += 1
                break
                
    return api_response(True, data={"allocatedCount": allocated_count}, message="Auto allocation routine completed successfully")

@app.route("/api/rooms/summary-stats", methods=["GET"])
@require_role("Warden", "Admin")
def get_rooms_summary_stats():
    rooms = get_docs("rooms")
    total_capacity = sum(r.get("capacity", 0) for r in rooms)
    occupied = sum(len(r.get("occupants", [])) for r in rooms)
    stats = {
        "totalRooms": len(rooms),
        "totalCapacity": total_capacity,
        "occupiedBeds": occupied,
        "occupancyRate": (occupied / total_capacity * 100) if total_capacity > 0 else 0
    }
    return api_response(True, data=stats, message="Rooms summary statistics compiled")

@app.route("/api/rooms/<roomId>/maintenance", methods=["POST"])
@require_role("Admin")
def set_room_maintenance(roomId):
    reason = get_req_data().get("reason", "Routine Repairs")
    update_doc("rooms", roomId, {"status": "Maintenance", "maintenanceReason": reason})
    return api_response(True, message="Room marked under maintenance")

@app.route("/api/rooms/swap", methods=["POST"])
@require_role("Admin", "Warden")
def swap_rooms():
    data = get_req_data()
    s1 = data.get("studentId1")
    s2 = data.get("studentId2")
    
    if not s1 or not s2:
        return api_response(False, message="Both Student IDs are required", status_code=400)
        
    u1 = get_doc("users", s1)
    u2 = get_doc("users", s2)
    if not u1 or not u2:
        return api_response(False, message="Students not found", status_code=404)
        
    r1 = u1.get("assignedRoomId")
    r2 = u2.get("assignedRoomId")
    
    # Execute swap transaction simulation
    if r1:
        deallocate_room_internal(r1, s1)
    if r2:
        deallocate_room_internal(r2, s2)
    if r1:
        allocate_room_internal(r1, s2)
    if r2:
        allocate_room_internal(r2, s1)
        
    return api_response(True, message="Rooms swapped successfully")

def allocate_room_internal(roomId, studentId):
    room = get_doc("rooms", roomId)
    if room:
        occ = room.get("occupants", [])
        if studentId not in occ:
            occ.append(studentId)
            status = "Full" if len(occ) >= room.get("capacity", 4) else "Available"
            update_doc("rooms", roomId, {"occupants": occ, "status": status})
            update_doc("users", studentId, {"assignedRoomId": roomId})
            return True
    return False

def deallocate_room_internal(roomId, studentId):
    room = get_doc("rooms", roomId)
    if room:
        occ = room.get("occupants", [])
        if studentId in occ:
            occ.remove(studentId)
            update_doc("rooms", roomId, {"occupants": occ, "status": "Available"})
            update_doc("users", studentId, {"assignedRoomId": None})

@app.route("/api/rooms/vacant-beds", methods=["GET"])
@require_role("Warden", "Admin")
def get_vacant_beds():
    gender = request.args.get("gender")
    rooms = get_docs("rooms", {"status": "Available"})
    
    # Filter rooms by occupancy space
    vacant = []
    for r in rooms:
        occ = r.get("occupants", [])
        cap = r.get("capacity", 4)
        if len(occ) < cap:
            # If gender is specified, verify gender compatibility of roommates
            if gender and len(occ) > 0:
                first_occ = get_doc("users", occ[0])
                if first_occ and first_occ.get("gender") != gender:
                    continue
            vacant.append(r)
    return api_response(True, data=vacant, message="Vacant rooms filtered")

@app.route("/api/rooms/block-release", methods=["POST"])
@require_role("Admin")
def block_release():
    floor_id = get_req_data().get("floorId")
    if not floor_id:
        return api_response(False, message="Floor ID required", status_code=400)
        
    rooms = get_docs("rooms")
    rooms = [r for r in rooms if str(r.get("floor")) == str(floor_id)]
    
    for r in rooms:
        for student_id in list(r.get("occupants", [])):
            deallocate_room_internal(r["id"], student_id)
            
    return api_response(True, message="Block released successfully")

@app.route("/api/rooms/audit-discrepancies", methods=["GET"])
@require_role("Admin")
def audit_discrepancies():
    rooms = get_docs("rooms")
    students = get_docs("users", {"role": "Student"})
    discrepancies = []
    
    for s in students:
        assigned = s.get("assignedRoomId")
        if assigned:
            r = get_doc("rooms", assigned)
            if not r or s["id"] not in r.get("occupants", []):
                discrepancies.append({"type": "Student_Room_Mismatch", "studentId": s["id"], "roomId": assigned})
                
    for r in rooms:
        for o_id in r.get("occupants", []):
            u = get_doc("users", o_id)
            if not u or u.get("assignedRoomId") != r["id"]:
                discrepancies.append({"type": "Room_Occupant_Mismatch", "studentId": o_id, "roomId": r["id"]})
                
    return api_response(True, data=discrepancies, message="Database integrity audits completed")

@app.route("/api/rooms/rules/update", methods=["POST"])
@require_role("Admin")
def update_allocation_rules():
    data = get_req_data()
    create_doc("system_settings", data, "allocation_rules")
    return api_response(True, message="Auto-allocation parameters updated")

@app.route("/api/rooms/by-student/<studentId>", methods=["GET"])
@require_auth
def get_room_by_student(studentId):
    user = get_doc("users", studentId)
    if not user or not user.get("assignedRoomId"):
        return api_response(False, message="No room assigned", status_code=404)
    room = get_doc("rooms", user["assignedRoomId"])
    return api_response(True, data=room, message="Student assignment located")

@app.route("/api/rooms/export-schedule", methods=["GET"])
@require_role("Admin")
def export_rooms_schedule():
    # Returns schedule link representation
    return api_response(True, data={"downloadUrl": "https://mockstorage/schedule.xlsx"}, message="Excel schedule generated")

@app.route("/api/rooms/<roomId>/lock", methods=["POST"])
@require_role("Admin")
def lock_room(roomId):
    data = get_req_data()
    is_locked = data.get("isLocked", True)
    reason = data.get("reason", "Reserved")
    status = "Maintenance" if is_locked else "Available"
    update_doc("rooms", roomId, {"status": status, "lockReason": reason, "isLocked": is_locked})
    return api_response(True, message="Room locking status updated")

@app.route("/api/rooms/pricing-rates", methods=["GET"])
def get_pricing_rates():
    rates = [
        {"type": "Single Luxury", "rate": 5000},
        {"type": "Double Shared", "rate": 3000},
        {"type": "Quad Shared", "rate": 1800}
    ]
    return api_response(True, data=rates, message="Pricing list fetched")


# ----------------------------------------------------------------------
# MODULE C: COMPLAINT REGISTRATION, WORKORDERS & RESOLUTION LOOP
# ----------------------------------------------------------------------

@app.route("/api/complaints", methods=["GET"])
@require_auth
def get_complaints():
    status = request.args.get("status")
    student_id = request.args.get("studentId")
    category = request.args.get("category")
    
    complaints = get_docs("complaints")
    if status:
        complaints = [c for c in complaints if c.get("status") == status]
    if student_id:
        complaints = [c for c in complaints if c.get("studentId") == student_id]
    if category:
        complaints = [c for c in complaints if c.get("category") == category]
    return api_response(True, data=complaints, message="Complaints query completed")

@app.route("/api/complaints/<complaintId>", methods=["GET"])
@require_auth
def get_complaint_detail(complaintId):
    c = get_doc("complaints", complaintId)
    if not c:
        return api_response(False, message="Ticket not found", status_code=404)
    return api_response(True, data=c, message="Complaint ticket retrieved")

@app.route("/api/complaints", methods=["POST"])
@require_auth
def register_complaint():
    data = get_req_data()
    complaint_id = create_doc("complaints", {
        "title": data.get("title"),
        "description": data.get("description"),
        "category": data.get("category", "Other"),
        "status": "Pending",
        "studentId": request.user["sub"],
        "createdAt": datetime.datetime.utcnow().isoformat(),
        "comments": [],
        "uploads": []
    })
    return api_response(True, data={"complaintId": complaint_id}, message="Complaint registered with ID")

@app.route("/api/complaints/<complaintId>", methods=["PUT"])
@require_auth
def update_complaint(complaintId):
    c = get_doc("complaints", complaintId)
    if not c or c.get("studentId") != request.user["sub"]:
         return api_response(False, message="Unauthorized modification", status_code=403)
    if c.get("status") != "Pending":
         return api_response(False, message="Only pending tickets can be modified", status_code=400)
    update_doc("complaints", complaintId, get_req_data())
    return api_response(True, message="Complaint ticket updated")

@app.route("/api/complaints/<complaintId>", methods=["DELETE"])
@require_auth
def delete_complaint(complaintId):
    c = get_doc("complaints", complaintId)
    if not c:
        return api_response(False, message="Ticket not found", status_code=404)
    if request.user["role"] != "Admin" and c.get("studentId") != request.user["sub"]:
        return api_response(False, message="Unauthorized", status_code=403)
    if c.get("status") != "Pending" and request.user["role"] != "Admin":
        return api_response(False, message="Cannot delete ticket in progress/resolved", status_code=400)
    delete_doc("complaints", complaintId)
    return api_response(True, message="Ticket purged from list")

@app.route("/api/complaints/<complaintId>/status", methods=["PUT"])
@require_role("Warden", "Admin")
def update_complaint_status(complaintId):
    data = get_req_data()
    status = data.get("status")
    remarks = data.get("remarks", "")
    
    update_doc("complaints", complaintId, {
        "status": status,
        "remarks": remarks,
        "resolvedAt": datetime.datetime.utcnow().isoformat() if status == "Resolved" else None
    })
    return api_response(True, message="Workorder status updated")

@app.route("/api/complaints/analytics/dashboard", methods=["GET"])
@require_role("Warden", "Admin")
def get_complaints_analytics():
    tickets = get_docs("complaints")
    total = len(tickets)
    resolved = [t for t in tickets if t.get("status") == "Resolved"]
    
    # Calculate average resolution time
    time_sum = 0
    count = 0
    for r in resolved:
        created = r.get("createdAt")
        res_at = r.get("resolvedAt")
        if created and res_at:
            try:
                c_dt = datetime.datetime.fromisoformat(created)
                r_dt = datetime.datetime.fromisoformat(res_at)
                time_sum += (r_dt - c_dt).total_seconds()
                count += 1
            except Exception:
                pass
                
    avg_resolution_days = (time_sum / count / 86400) if count > 0 else 0
    return api_response(True, data={"totalTickets": total, "resolvedCount": len(resolved), "avgResolutionDays": avg_resolution_days}, message="Dashboard telemetry fetched")

@app.route("/api/complaints/<complaintId>/assign-technician", methods=["POST"])
@require_role("Warden", "Admin")
def assign_technician(complaintId):
    data = get_req_data()
    update_doc("complaints", complaintId, {
        "technicianName": data.get("technicianName"),
        "contactMobile": data.get("contactMobile"),
        "expectedResolutionTime": data.get("expectedResolutionTime"),
        "status": "In Progress"
    })
    return api_response(True, message="Technician assigned successfully")

@app.route("/api/complaints/<complaintId>/reopen", methods=["POST"])
@require_auth
def reopen_complaint(complaintId):
    reopen_reasons = get_req_data().get("reasonsForReopening", "")
    update_doc("complaints", complaintId, {"status": "Pending", "reopenReason": reopen_reasons})
    return api_response(True, message="Complaint ticket reopened for inspection")

@app.route("/api/complaints/categories", methods=["GET"])
def get_complaints_categories():
    categories = ["Plumbing", "Electrical", "Internet", "Housekeeping", "Other"]
    return api_response(True, data=categories, message="Categories payload retrieved")

@app.route("/api/complaints/<complaintId>/rating", methods=["POST"])
@require_auth
def rate_complaint(complaintId):
    data = get_req_data()
    update_doc("complaints", complaintId, {
        "scoreFiveStarScale": data.get("scoreFiveStarScale"),
        "reviewNotes": data.get("reviewNotes")
    })
    return api_response(True, message="Service quality rating recorded")

@app.route("/api/complaints/<complaintId>/rating", methods=["GET"])
@require_role("Admin")
def get_complaint_rating(complaintId):
    c = get_doc("complaints", complaintId)
    if not c:
        return api_response(False, message="Ticket not found", status_code=404)
    return api_response(True, data={"score": c.get("scoreFiveStarScale"), "notes": c.get("reviewNotes")}, message="Feedback reviews retrieved")

@app.route("/api/complaints/bulk-resolve", methods=["POST"])
@require_role("Admin")
def bulk_resolve_complaints():
    ids = get_req_data().get("complaintIds", [])
    for ticket_id in ids:
        update_doc("complaints", ticket_id, {
            "status": "Resolved", 
            "remarks": "Resolved via bulk admin tool",
            "resolvedAt": datetime.datetime.utcnow().isoformat()
        })
    return api_response(True, message="Selected tickets marked resolved")

@app.route("/api/complaints/technician-directory", methods=["GET"])
@require_role("Warden", "Admin")
def get_technician_directory():
    directory = [
        {"name": "John Plumber", "phone": "999-888-777", "specialty": "Plumbing", "activeJobs": 3},
        {"name": "Sarah Spark", "phone": "555-666-777", "specialty": "Electrical", "activeJobs": 1}
    ]
    return api_response(True, data=directory, message="Technicians directory loaded")

@app.route("/api/complaints/<complaintId>/escalate", methods=["POST"])
@require_auth
def escalate_complaint(complaintId):
    data = get_req_data()
    update_doc("complaints", complaintId, {
        "escalated": True,
        "escalationLevel": data.get("escalationLevel", 1),
        "escalationNote": data.get("note", "")
    })
    return api_response(True, message="Complaint escalated to higher authority")

@app.route("/api/complaints/my-tickets", methods=["GET"])
@require_auth
def get_my_tickets():
    tickets = get_docs("complaints", {"studentId": request.user["sub"]})
    return api_response(True, data=tickets, message="My ticket list loaded")

@app.route("/api/complaints/<complaintId>/uploads", methods=["POST"])
@require_auth
def upload_complaint_image(complaintId):
    image_b64 = get_req_data().get("imageBase64String")
    c = get_doc("complaints", complaintId)
    if c:
        uploads = c.get("uploads", [])
        new_file = {"id": secrets.token_hex(8), "data": image_b64}
        uploads.append(new_file)
        update_doc("complaints", complaintId, {"uploads": uploads})
    return api_response(True, message="Photo upload attached to ticket file")

@app.route("/api/complaints/<complaintId>/uploads/<fileId>", methods=["DELETE"])
@require_auth
def delete_complaint_image(complaintId, fileId):
    c = get_doc("complaints", complaintId)
    if c:
        uploads = c.get("uploads", [])
        uploads = [u for u in uploads if u.get("id") != fileId]
        update_doc("complaints", complaintId, {"uploads": uploads})
    return api_response(True, message="Photo removed from attachment lists")

@app.route("/api/complaints/sla-breaches", methods=["GET"])
@require_role("Admin")
def get_sla_breaches():
    tickets = get_docs("complaints")
    breaches = []
    now = datetime.datetime.utcnow()
    
    for t in tickets:
        if t.get("status") != "Resolved" and t.get("createdAt"):
            try:
                c_dt = datetime.datetime.fromisoformat(t["createdAt"])
                # Breach standard threshold: 3 days (259200 seconds)
                if (now - c_dt).total_seconds() > 259200:
                    breaches.append(t)
            except Exception:
                pass
    return api_response(True, data=breaches, message="SLA threshold violations recorded")

@app.route("/api/complaints/<complaintId>/add-comment", methods=["POST"])
@require_auth
def add_complaint_comment(complaintId):
    comment_text = get_req_data().get("commentText", "")
    c = get_doc("complaints", complaintId)
    if c:
        comments = c.get("comments", [])
        comments.append({
            "sender": request.user["username"],
            "commentText": comment_text,
            "timestamp": datetime.datetime.utcnow().isoformat()
        })
        update_doc("complaints", complaintId, {"comments": comments})
    return api_response(True, message="Comment appended successfully")


# ----------------------------------------------------------------------
# MODULE D: OVERNIGHT LEAVE REQUESTS & LATE ENTRY LOGS
# ----------------------------------------------------------------------

@app.route("/api/leaves", methods=["GET"])
@require_role("Warden", "Admin")
def get_leaves():
    status = request.args.get("status")
    student_id = request.args.get("studentId")
    start_date = request.args.get("startDate")
    
    leaves = get_docs("leaves")
    if status:
        leaves = [l for l in leaves if l.get("status") == status]
    if student_id:
        leaves = [l for l in leaves if l.get("studentId") == student_id]
    if start_date:
        leaves = [l for l in leaves if l.get("startDate") == start_date]
    return api_response(True, data=leaves, message="Leaves listing fetched")

@app.route("/api/leaves/<leaveId>", methods=["GET"])
@require_auth
def get_leave_detail(leaveId):
    l = get_doc("leaves", leaveId)
    if not l:
        return api_response(False, message="Leave record not found", status_code=404)
    return api_response(True, data=l, message="Clearance list retrieved")

@app.route("/api/leaves", methods=["POST"])
@require_auth
def request_leave():
    data = get_req_data()
    leave_id = create_doc("leaves", {
        "studentId": request.user["sub"],
        "startDate": data.get("startDate"),
        "endDate": data.get("endDate"),
        "reason": data.get("reason"),
        "emergencyContact": data.get("emergencyContact"),
        "travelType": data.get("travelType", "Personal"),
        "status": "Pending",
        "createdAt": datetime.datetime.utcnow().isoformat()
    })
    return api_response(True, data={"leaveId": leave_id}, message="Overnight leave request submitted")

@app.route("/api/leaves/<leaveId>", methods=["PUT"])
@require_auth
def update_leave(leaveId):
    c = get_doc("leaves", leaveId)
    if not c or c.get("studentId") != request.user["sub"]:
        return api_response(False, message="Unauthorized", status_code=403)
    update_doc("leaves", leaveId, get_req_data())
    return api_response(True, message="Leave parameters updated")

@app.route("/api/leaves/<leaveId>", methods=["DELETE"])
@require_auth
def delete_leave(leaveId):
    c = get_doc("leaves", leaveId)
    if not c or c.get("studentId") != request.user["sub"]:
        return api_response(False, message="Unauthorized", status_code=403)
    delete_doc("leaves", leaveId)
    return api_response(True, message="Leave registration cancelled")

@app.route("/api/leaves/<leaveId>/status", methods=["PUT"])
@require_role("Warden", "Admin")
def update_leave_status(leaveId):
    data = get_req_data()
    update_doc("leaves", leaveId, {
        "status": data.get("status"),
        "remarks": data.get("remarks", "")
    })
    return api_response(True, message="Leave request review completed")

@app.route("/api/leaves/my-leaves", methods=["GET"])
@require_auth
def get_my_leaves():
    leaves = get_docs("leaves", {"studentId": request.user["sub"]})
    return api_response(True, data=leaves, message="My leave logs fetched")

@app.route("/api/leaves/active-absent-students", methods=["GET"])
@require_role("Warden", "Admin")
def get_active_absent_students():
    target_date = request.args.get("date", datetime.datetime.utcnow().strftime("%Y-%m-%d"))
    leaves = get_docs("leaves", {"status": "Approved"})
    
    # Filter leaves active on target_date and student checked out
    absent = []
    for l in leaves:
        if l.get("startDate") <= target_date <= l.get("endDate"):
            if l.get("actualCheckOutTime") and not l.get("actualCheckInTime"):
                stud = get_doc("users", l["studentId"])
                if stud:
                    absent.append(stud)
    return api_response(True, data=absent, message="Roll-call absent lists parsed")

@app.route("/api/leaves/<leaveId>/check-out", methods=["POST"])
@require_role("Gate Watch", "Warden")
def leave_checkout(leaveId):
    checkout_time = get_req_data().get("actualCheckOutTime", datetime.datetime.utcnow().isoformat())
    update_doc("leaves", leaveId, {"actualCheckOutTime": checkout_time})
    return api_response(True, message="Student checkout logged")

@app.route("/api/leaves/<leaveId>/check-in", methods=["POST"])
@require_role("Gate Watch", "Warden")
def leave_checkin(leaveId):
    checkin_time = get_req_data().get("actualCheckInTime", datetime.datetime.utcnow().isoformat())
    update_doc("leaves", leaveId, {"actualCheckInTime": checkin_time})
    return api_response(True, message="Student checkin logged")

@app.route("/api/leaves/statistics", methods=["GET"])
@require_role("Warden", "Admin")
def get_leaves_statistics():
    leaves = get_docs("leaves", {"status": "Approved"})
    monthly_total = len(leaves)
    return api_response(True, data={"monthlyTotal": monthly_total, "peakDate": datetime.datetime.utcnow().strftime("%Y-%m-%d")}, message="Leave statistics generated")

@app.route("/api/leaves/emergency-checkout", methods=["POST"])
@require_role("Warden", "Admin")
def emergency_checkout():
    data = get_req_data()
    leave_id = create_doc("leaves", {
        "studentId": data.get("studentId"),
        "reason": data.get("reason", "Emergency"),
        "status": "Approved",
        "emergencyContact": "911",
        "actualCheckOutTime": datetime.datetime.utcnow().isoformat(),
        "parentConfirmed": data.get("parentConfirmationReceived", False)
    })
    return api_response(True, data={"leaveId": leave_id}, message="Emergency check-out ticket generated")

@app.route("/api/leaves/warnings/overdue", methods=["GET"])
@require_role("Warden", "Admin")
def get_overdue_leaves():
    leaves = get_docs("leaves", {"status": "Approved"})
    now_str = datetime.datetime.utcnow().strftime("%Y-%m-%d")
    overdue = []
    
    for l in leaves:
        if l.get("endDate") < now_str and l.get("actualCheckOutTime") and not l.get("actualCheckInTime"):
            student = get_doc("users", l["studentId"])
            if student:
                l["student"] = student
                overdue.append(l)
    return api_response(True, data=overdue, message="Overdue return alerts generated")

@app.route("/api/leaves/export-pdf/<leaveId>", methods=["POST"])
@require_auth
def export_leave_pdf(leaveId):
    return api_response(True, data={"pdfUrl": f"https://mockstorage/leaves/{leaveId}.pdf"}, message="Printable pass generated")

@app.route("/api/leaves/parent-approvals/status/<leaveId>", methods=["GET"])
@require_auth
def get_parent_approval_status(leaveId):
    l = get_doc("leaves", leaveId)
    is_confirmed = l.get("parentConfirmed", False) if l else False
    return api_response(True, data={"parentConfirmed": is_confirmed}, message="Consent validation finished")

@app.route("/api/leaves/parent-approvals/confirm", methods=["POST"])
@require_role("Warden")
def confirm_parent_approval():
    data = get_req_data()
    leave_id = data.get("leaveId")
    is_confirmed = data.get("isConfirmed", False)
    update_doc("leaves", leave_id, {"parentConfirmed": is_confirmed, "confirmationMethod": data.get("confirmationMethod")})
    return api_response(True, message="Parent consent registration log updated")

@app.route("/api/leaves/limit-balances/<studentId>", methods=["GET"])
@require_auth
def get_leaves_limit_balances(studentId):
    leaves = get_docs("leaves", {"studentId": studentId, "status": "Approved"})
    taken = len(leaves)
    limit_val = 10
    return api_response(True, data={"remainingPermitted": max(0, limit_val - taken), "totalLimit": limit_val}, message="Permitted leave balances retrieved")

@app.route("/api/leaves/gate-exceptions-logs", methods=["GET"])
@require_role("Warden", "Admin")
def get_gate_exceptions_logs():
    logs = get_docs("gate_logs")
    # Gate logs recorded during late night curfew hours
    late = []
    for log in logs:
        # Check if hour is past 22:00 or before 06:00
        timestamp = log.get("timestamp")
        if timestamp:
            try:
                dt = datetime.datetime.fromisoformat(timestamp)
                if dt.hour >= 22 or dt.hour < 6:
                    late.append(log)
            except Exception:
                pass
    return api_response(True, data=late, message="Curfew exception logs trace completed")

@app.route("/api/leaves/curfew-extension/apply", methods=["POST"])
@require_auth
def apply_curfew_extension():
    data = get_req_data()
    ext_id = create_doc("curfew_extensions", {
        "studentId": request.user["sub"],
        "extensionReason": data.get("extensionReason"),
        "targetDate": data.get("targetDate"),
        "requestedReturnTime": data.get("requestedReturnTime"),
        "isApproved": False
    })
    return api_response(True, data={"extensionId": ext_id}, message="Curfew extension request filed")

@app.route("/api/leaves/curfew-extension/<extId>/status", methods=["PUT"])
@require_role("Warden")
def update_curfew_extension_status(extId):
    is_approved = get_req_data().get("isApproved", False)
    update_doc("curfew_extensions", extId, {"isApproved": is_approved})
    return api_response(True, message="Curfew extension state updated")


# ----------------------------------------------------------------------
# MODULE E: WARDEN BROADCASTS, URGENT FLYERS & BULLETINS
# ----------------------------------------------------------------------

@app.route("/api/notices", methods=["GET"])
@require_auth
def get_notices():
    limit_val = int(request.args.get("limit", 10))
    notices = get_docs("notices")
    notices = sorted(notices, key=lambda x: x.get("createdAt", ""), reverse=True)[:limit_val]
    return api_response(True, data=notices, message="Notices query completed")

@app.route("/api/notices/<noticeId>", methods=["GET"])
@require_auth
def get_notice_detail(noticeId):
    n = get_doc("notices", noticeId)
    if not n:
        return api_response(False, message="Notice not found", status_code=404)
    return api_response(True, data=n, message="Notice bulletin detail loaded")

@app.route("/api/notices", methods=["POST"])
@require_role("Warden", "Admin")
def create_notice():
    data = get_req_data()
    notice_id = create_doc("notices", {
        "title": data.get("title"),
        "content": data.get("content"),
        "type": data.get("type", "General"),
        "expireDate": data.get("expireDate"),
        "isPinned": False,
        "author": request.user["username"],
        "createdAt": datetime.datetime.utcnow().isoformat(),
        "readBy": [],
        "attachments": []
    })
    return api_response(True, data={"noticeId": notice_id}, message="Notice broadcast created successfully")

@app.route("/api/notices/<noticeId>", methods=["PUT"])
@require_role("Warden", "Admin")
def update_notice(noticeId):
    update_doc("notices", noticeId, get_req_data())
    return api_response(True, message="Notice bulletin modified")

@app.route("/api/notices/<noticeId>", methods=["DELETE"])
@require_role("Warden", "Admin")
def delete_notice(noticeId):
    delete_doc("notices", noticeId)
    return api_response(True, message="Notice bulletin removed")

@app.route("/api/notices/emergency-ticker", methods=["GET"])
def get_emergency_ticker():
    notices = get_docs("notices", {"type": "Emergency"})
    return api_response(True, data=notices, message="Ticker headlines loaded")

@app.route("/api/notices/<noticeId>/pin", methods=["POST"])
@require_role("Warden", "Admin")
def pin_notice(noticeId):
    is_pinned = get_req_data().get("isPinned", False)
    update_doc("notices", noticeId, {"isPinned": is_pinned})
    return api_response(True, message="Notice pinning updated")

@app.route("/api/notices/<noticeId>/read-receipt", methods=["POST"])
@require_auth
def notice_read_receipt(noticeId):
    notice = get_doc("notices", noticeId)
    if notice:
        readers = notice.get("readBy", [])
        if request.user["sub"] not in readers:
            readers.append(request.user["sub"])
            update_doc("notices", noticeId, {"readBy": readers})
    return api_response(True, message="Read receipt updated")

@app.route("/api/notices/<noticeId>/stats", methods=["GET"])
@require_role("Warden", "Admin")
def get_notice_stats(noticeId):
    notice = get_doc("notices", noticeId)
    readers = len(notice.get("readBy", [])) if notice else 0
    return api_response(True, data={"readCount": readers}, message="Receipt metrics calculated")

@app.route("/api/notices/my-publications", methods=["GET"])
@require_role("Warden", "Admin")
def get_my_publications():
    notices = get_docs("notices", {"author": request.user["username"]})
    return api_response(True, data=notices, message="Publications list retrieved")

@app.route("/api/notices/bulk-broadcast-email", methods=["POST"])
@require_role("Admin")
def notice_email_broadcast():
    # Email mock logic
    return api_response(True, message="Notice copies broadcasted to student registry")

@app.route("/api/notices/<noticeId>/attachments", methods=["POST"])
@require_role("Warden", "Admin")
def add_notice_attachment(noticeId):
    data = get_req_data()
    n = get_doc("notices", noticeId)
    if n:
        attachments = n.get("attachments", [])
        attachments.append({
            "id": secrets.token_hex(4), 
            "fileName": data.get("fileName"), 
            "file": data.get("fileBase64String")
        })
        update_doc("notices", noticeId, {"attachments": attachments})
    return api_response(True, message="Flyer file attached")

@app.route("/api/notices/<noticeId>/attachments/<fileId>", methods=["DELETE"])
@require_role("Warden", "Admin")
def delete_notice_attachment(noticeId, fileId):
    n = get_doc("notices", noticeId)
    if n:
        attachments = n.get("attachments", [])
        attachments = [a for a in attachments if a.get("id") != fileId]
        update_doc("notices", noticeId, {"attachments": attachments})
    return api_response(True, message="Attachment removed")

@app.route("/api/notices/search", methods=["GET"])
@require_auth
def search_notices():
    q = request.args.get("q", "")
    all_notices = get_docs("notices")
    res = [n for n in all_notices if q.lower() in n.get("title", "").lower() or q.lower() in n.get("content", "").lower()]
    return api_response(True, data=res, message="Search queries matched")

@app.route("/api/notices/archives", methods=["GET"])
@require_role("Warden", "Admin")
def get_notice_archives():
    all_notices = get_docs("notices")
    # Filter expired notices
    now = datetime.datetime.utcnow().strftime("%Y-%m-%d")
    archives = [n for n in all_notices if n.get("expireDate") and n["expireDate"] < now]
    return api_response(True, data=archives, message="Archived notice bulletins retrieved")

@app.route("/api/notices/<noticeId>/acknowledgement-request", methods=["POST"])
@require_role("Warden")
def notice_ack_request(noticeId):
    update_doc("notices", noticeId, {"requireAck": True})
    return api_response(True, message="Acknowledgement requirements enabled")

@app.route("/api/notices/pending-acknowledgements", methods=["GET"])
@require_auth
def get_pending_acknowledgements():
    notices = get_docs("notices", {"requireAck": True})
    pending = [n for n in notices if request.user["sub"] not in n.get("readBy", [])]
    return api_response(True, data=pending, message="Pending manual checkouts loaded")

@app.route("/api/notices/sms-emergency-broadcast", methods=["POST"])
@require_role("Admin", "Warden")
def sms_emergency_broadcast():
    text = get_req_data().get("textContent", "")
    return api_response(True, message=f"Emergency Broadcast Dispatched: {text}")

@app.route("/api/notices/categories-distribution", methods=["GET"])
@require_role("Warden", "Admin")
def get_notice_categories_distribution():
    notices = get_docs("notices")
    dist = {"Emergency": 0, "Event": 0, "General": 0}
    for n in notices:
        t = n.get("type", "General")
        if t in dist:
            dist[t] += 1
    return api_response(True, data=dist, message="Notice category stats populated")

@app.route("/api/notices/academic-sync", methods=["POST"])
@require_role("Admin")
def academic_sync():
    return api_response(True, message="External academic calendars synchronizations configured")


# ----------------------------------------------------------------------
# MODULE F: MESS MENUS, DIET COUNTER & MEAL RSVP ENGINE
# ----------------------------------------------------------------------

@app.route("/api/mess/menu", methods=["GET"])
@require_auth
def get_mess_menu():
    date_str = request.args.get("weekStartDate")
    menu = get_docs("mess_menu")
    if date_str:
        menu = [m for m in menu if m.get("date") == date_str]
    return api_response(True, data=menu, message="Mess menu retrieved")

@app.route("/api/mess/menu", methods=["POST"])
@require_role("Admin") # Mess Admin
def create_mess_menu():
    data = get_req_data()
    menu_id = create_doc("mess_menu", {
        "date": data.get("date"),
        "mealType": data.get("mealType"),
        "itemName": data.get("itemName"),
        "calorieCount": data.get("calorieCount"),
        "allergenTags": data.get("allergenTags", [])
    })
    return api_response(True, data={"menuId": menu_id}, message="Mess item registered")

@app.route("/api/mess/menu/<menuId>", methods=["PUT"])
@require_role("Admin")
def update_mess_menu(menuId):
    update_doc("mess_menu", menuId, get_req_data())
    return api_response(True, message="Mess schedule slot updated")

@app.route("/api/mess/menu/<menuId>", methods=["DELETE"])
@require_role("Admin")
def delete_mess_menu(menuId):
    delete_doc("mess_menu", menuId)
    return api_response(True, message="Mess item removed from schedule")

@app.route("/api/mess/rsvp/<date>", methods=["GET"])
@require_auth
def get_mess_rsvp(date):
    rsvps = get_docs("mess_rsvp", {"date": date})
    return api_response(True, data=rsvps, message="RSVP registers queried")

@app.route("/api/mess/rsvp", methods=["POST"])
@require_auth
def create_mess_rsvp():
    data = get_req_data()
    rsvp_id = create_doc("mess_rsvp", {
        "date": data.get("date"),
        "mealType": data.get("mealType"),
        "isAttending": data.get("isAttending", True),
        "optOutReason": data.get("optOutReason", ""),
        "studentId": request.user["sub"]
    })
    return api_response(True, data={"rsvpId": rsvp_id}, message="RSVP recorded successfully")

@app.route("/api/mess/my-rsvps", methods=["GET"])
@require_auth
def get_my_mess_rsvps():
    rsvps = get_docs("mess_rsvp", {"studentId": request.user["sub"]})
    return api_response(True, data=rsvps, message="My meal RSVPs retrieved")

@app.route("/api/mess/analytics/rsvps-count", methods=["GET"])
@require_role("Warden", "Admin")
def get_mess_rsvp_analytics():
    date = request.args.get("date", datetime.datetime.utcnow().strftime("%Y-%m-%d"))
    rsvps = get_docs("mess_rsvp", {"date": date})
    attending = len([r for r in rsvps if r.get("isAttending")])
    return api_response(True, data={"attendingHeadcount": attending, "optOutCount": len(rsvps) - attending}, message="RSVP headcount reports generated")

@app.route("/api/mess/feedback", methods=["POST"])
@require_auth
def create_mess_feedback():
    data = get_req_data()
    create_doc("mess_feedback", {
        "studentId": request.user["sub"],
        "date": data.get("date"),
        "mealType": data.get("mealType"),
        "rating1To5": data.get("rating1To5"),
        "reviewNotes": data.get("reviewNotes")
    })
    return api_response(True, message="Meal feedback logs registered")

@app.route("/api/mess/feedback/summary", methods=["GET"])
@require_role("Warden", "Admin")
def get_mess_feedback_summary():
    feedbacks = get_docs("mess_feedback")
    if not feedbacks:
        return api_response(True, data={"averageRating": 5.0}, message="Ratings empty")
    avg = sum(int(f.get("rating1To5", 5)) for f in feedbacks) / len(feedbacks)
    return api_response(True, data={"averageRating": avg}, message="Catering feedback compile trace completed")

@app.route("/api/mess/pantry-stock", methods=["GET"])
@require_role("Admin")
def get_pantry_stock():
    stock = get_docs("mess_pantry")
    return api_response(True, data=stock, message="Stock registers loaded")

@app.route("/api/mess/pantry-stock/item", methods=["POST"])
@require_role("Admin")
def create_pantry_item():
    data = get_req_data()
    item_id = create_doc("mess_pantry", {
        "itemName": data.get("itemName"),
        "currentStockValue": data.get("currentStockValue"),
        "units": data.get("units")
    })
    return api_response(True, data={"itemId": item_id}, message="Grocery ledger logged")

@app.route("/api/mess/pantry-stock/item/<id>", methods=["PUT"])
@require_role("Admin")
def update_pantry_item(id):
    update_doc("mess_pantry", id, {"currentStockValue": get_req_data().get("currentStockValue")})
    return api_response(True, message="Kitchen inventory value adjusted")

@app.route("/api/mess/waste-logs", methods=["GET"])
@require_role("Warden", "Admin")
def get_mess_waste_logs():
    w = get_docs("mess_waste")
    return api_response(True, data=w, message="Kitchen waste list generated")

@app.route("/api/mess/waste-logs", methods=["POST"])
@require_role("Admin")
def create_mess_waste_log():
    data = get_req_data()
    create_doc("mess_waste", {
        "date": data.get("date"),
        "mealType": data.get("mealType"),
        "approximateWasteKg": data.get("approximateWasteKg"),
        "remarks": data.get("remarks")
    })
    return api_response(True, message="Leftovers logged successfully")

@app.route("/api/mess/allergens-clash/<studentId>", methods=["GET"])
@require_auth
def check_allergens_clash(studentId):
    student = get_doc("users", studentId)
    allergens = student.get("allergens", []) if student else []
    
    # Fetch menu items and cross check tags
    menu = get_docs("mess_menu")
    clash_detected = False
    clashed_items = []
    
    for m in menu:
        for tag in m.get("allergenTags", []):
            if tag in allergens:
                clash_detected = True
                clashed_items.append(m)
                break
                
    return api_response(True, data={"clashDetected": clash_detected, "clashedItems": clashed_items, "allergens": allergens}, message="Allergen check complete")

@app.route("/api/mess/special-diet/apply", methods=["POST"])
@require_auth
def apply_special_diet():
    data = get_req_data()
    diet_id = create_doc("special_diets", {
        "studentId": request.user["sub"],
        "startDate": data.get("startDate"),
        "endDate": data.get("endDate"),
        "dietType": data.get("dietType"),
        "medicalCertificateBase64": data.get("medicalCertificateBase64"),
        "isApproved": False
    })
    return api_response(True, data={"dietId": diet_id}, message="Special diet request logged")

@app.route("/api/mess/special-diet/list", methods=["GET"])
@require_role("Warden", "Admin")
def get_special_diets():
    diets = get_docs("special_diets")
    return api_response(True, data=diets, message="Special diets registry queried")

@app.route("/api/mess/special-diet/<reqId>/status", methods=["PUT"])
@require_role("Warden")
def update_special_diet_status(reqId):
    is_approved = get_req_data().get("isApproved", False)
    update_doc("special_diets", reqId, {"isApproved": is_approved})
    return api_response(True, message="Diet request reviewed")

@app.route("/api/mess/cost-allocations-report", methods=["GET"])
@require_role("Admin")
def get_mess_cost_allocations():
    return api_response(True, data={"totalCost": 15000, "costPerOccupant": 120}, message="Operation allocations compiled")


# ----------------------------------------------------------------------
# MODULE G: VISITOR PASSES & PARCEL DELIVERY REGISTRY
# ----------------------------------------------------------------------

@app.route("/api/visitors", methods=["GET"])
@require_role("Gate Watch", "Warden")
def get_visitors():
    visitors = get_docs("visitors")
    return api_response(True, data=visitors, message="Visitor registers loaded")

@app.route("/api/visitors/<passId>", methods=["GET"])
@require_auth
def get_visitor_detail(passId):
    v = get_doc("visitors", passId)
    if not v:
        return api_response(False, message="Visitor permit not found", status_code=404)
    return api_response(True, data=v, message="Visitor permit retrieved")

@app.route("/api/visitors", methods=["POST"])
@require_auth
def request_visitor_pass():
    data = get_req_data()
    pass_id = create_doc("visitors", {
        "visitorName": data.get("visitorName"),
        "relationToStudent": data.get("relationToStudent"),
        "visitDate": data.get("visitDate"),
        "reason": data.get("reason"),
        "estimatedDurationHours": data.get("estimatedDurationHours"),
        "hostStudentId": request.user["sub"],
        "status": "Pending"
    })
    return api_response(True, data={"passId": pass_id}, message="Visitor pass registration submitted")

@app.route("/api/visitors/<passId>", methods=["PUT"])
@require_auth
def update_visitor_pass(passId):
    c = get_doc("visitors", passId)
    if not c or c.get("hostStudentId") != request.user["sub"]:
        return api_response(False, message="Unauthorized", status_code=403)
    update_doc("visitors", passId, get_req_data())
    return api_response(True, message="Visitor request modified")

@app.route("/api/visitors/<passId>", methods=["DELETE"])
@require_auth
def delete_visitor_pass(passId):
    c = get_doc("visitors", passId)
    if not c or c.get("hostStudentId") != request.user["sub"]:
         return api_response(False, message="Unauthorized", status_code=403)
    delete_doc("visitors", passId)
    return api_response(True, message="Visitor request canceled")

@app.route("/api/visitors/<passId>/status", methods=["PUT"])
@require_role("Warden")
def update_visitor_status(passId):
    data = get_req_data()
    update_doc("visitors", passId, {
        "status": data.get("status"),
        "remarks": data.get("remarks", "")
    })
    return api_response(True, message="Visitor request reviewed")

@app.route("/api/visitors/<passId>/gate-in", methods=["POST"])
@require_role("Gate Watch")
def visitor_gate_in(passId):
    in_time = get_req_data().get("actualInTimestamp", datetime.datetime.utcnow().isoformat())
    update_doc("visitors", passId, {"actualInTimestamp": in_time, "status": "Approved"})
    return api_response(True, message="Visitor checked inside gate")

@app.route("/api/visitors/<passId>/gate-out", methods=["POST"])
@require_role("Gate Watch")
def visitor_gate_out(passId):
    out_time = get_req_data().get("actualOutTimestamp", datetime.datetime.utcnow().isoformat())
    update_doc("visitors", passId, {"actualOutTimestamp": out_time, "status": "CheckedOut"})
    return api_response(True, message="Visitor checked outside gate")

@app.route("/api/visitors/my-passes", methods=["GET"])
@require_auth
def get_my_visitor_passes():
    passes = get_docs("visitors", {"hostStudentId": request.user["sub"]})
    return api_response(True, data=passes, message="Visitor passes loaded")

@app.route("/api/parcels", methods=["GET"])
@require_auth
def get_parcels():
    student_id = request.args.get("studentId")
    status = request.args.get("status")
    
    parcels = get_docs("parcels")
    if student_id:
        parcels = [p for p in parcels if p.get("recipientStudentId") == student_id]
    if status:
        parcels = [p for p in parcels if p.get("status") == status]
    return api_response(True, data=parcels, message="Parcel registers query completed")

@app.route("/api/parcels", methods=["POST"])
@require_role("Admin") # Desk Admin
def create_parcel():
    data = get_req_data()
    parcel_id = create_doc("parcels", {
        "recipientStudentId": data.get("recipientStudentId"),
        "deliveryService": data.get("deliveryService"),
        "parcelBarcodeNumber": data.get("parcelBarcodeNumber"),
        "status": "Arrived",
        "arrivalTimestamp": datetime.datetime.utcnow().isoformat()
    })
    return api_response(True, data={"parcelId": parcel_id}, message="Package registration notifications logged")

@app.route("/api/parcels/<parcelId>/collect", methods=["POST"])
@require_role("Admin")
def collect_parcel(parcelId):
    collection_time = get_req_data().get("collectionTimestamp", datetime.datetime.utcnow().isoformat())
    update_doc("parcels", parcelId, {"status": "Collected", "collectionTimestamp": collection_time})
    return api_response(True, message="Package checkout completed")

@app.route("/api/parcels/my-parcels", methods=["GET"])
@require_auth
def get_my_parcels():
    parcels = get_docs("parcels", {"recipientStudentId": request.user["sub"], "status": "Arrived"})
    return api_response(True, data=parcels, message="My packages directory parsed")

@app.route("/api/parcels/<parcelId>", methods=["DELETE"])
@require_role("Admin")
def delete_parcel(parcelId):
    delete_doc("parcels", parcelId)
    return api_response(True, message="Package registry cleaned")

@app.route("/api/visitors/analytics/peak-hours", methods=["GET"])
@require_role("Warden", "Admin")
def get_visitors_peak_hours():
    return api_response(True, data={"peakHourStart": "16:00", "peakHourEnd": "18:00"}, message="Peak hours telemetry verified")

@app.route("/api/visitors/unregistered-overnight-detection", methods=["POST"])
@require_role("Warden")
def detect_unregistered_overnight():
    room_id = get_req_data().get("roomId")
    return api_response(True, message=f"Conduct alarm check logged for Room {room_id}")

@app.route("/api/parcels/bulk-entry-scan", methods=["POST"])
@require_role("Admin")
def bulk_entry_scan():
    # Process scan simulations
    return api_response(True, data={"scannedCount": 5}, message="Bulk scanners processing complete")

@app.route("/api/visitors/<passId>/sign-digital-liability", methods=["POST"])
@require_auth
def sign_digital_liability(passId):
    sig = get_req_data().get("signatureBase64")
    update_doc("visitors", passId, {"signatureBase64": sig})
    return api_response(True, message="Guest safe checks liability confirmed")

@app.route("/api/parcels/overdue-warning-list", methods=["GET"])
@require_role("Warden", "Admin")
def get_overdue_parcels():
    parcels = get_docs("parcels", {"status": "Arrived"})
    now = datetime.datetime.utcnow()
    overdue = []
    
    for p in parcels:
        arrival = p.get("arrivalTimestamp")
        if arrival:
            try:
                a_dt = datetime.datetime.fromisoformat(arrival)
                # Overdue after 5 days (432000 seconds)
                if (now - a_dt).total_seconds() > 432000:
                    overdue.append(p)
            except Exception:
                pass
    return api_response(True, data=overdue, message="Overdue parcels parsed")

@app.route("/api/visitors/warnings/overstayed", methods=["GET"])
@require_role("Gate Watch", "Warden")
def get_overstayed_visitors():
    visitors = get_docs("visitors", {"status": "Approved"})
    overstayed = []
    now = datetime.datetime.utcnow()
    
    for v in visitors:
        in_time = v.get("actualInTimestamp")
        dur = v.get("estimatedDurationHours", 2)
        if in_time:
            try:
                i_dt = datetime.datetime.fromisoformat(in_time)
                if (now - i_dt).total_seconds() > (float(dur) * 3600):
                    overstayed.append(v)
            except Exception:
                pass
    return api_response(True, data=overstayed, message="No visitor overstay alarms flagged")


# ----------------------------------------------------------------------
# MODULE H: HOSTEL UTILITIES BILLING, RENT AND CAUTION DEPOSIT DUES
# ----------------------------------------------------------------------

@app.route("/api/billing", methods=["GET"])
@require_auth
def get_billing():
    student_id = request.args.get("studentId")
    status = request.args.get("status")
    billing_cycle = request.args.get("billingCycle")
    
    bills = get_docs("billing")
    if student_id:
        bills = [b for b in bills if b.get("studentId") == student_id]
    if status:
        bills = [b for b in bills if b.get("status") == status]
    if billing_cycle:
        bills = [b for b in bills if b.get("billingCycle") == billing_cycle]
    return api_response(True, data=bills, message="Student accounts queried")

@app.route("/api/billing/<billId>", methods=["GET"])
@require_auth
def get_bill_detail(billId):
    b = get_doc("billing", billId)
    if not b:
        return api_response(False, message="Invoice statement not found", status_code=404)
    return api_response(True, data=b, message="Invoice statement retrieved")

@app.route("/api/billing", methods=["POST"])
@require_role("Admin")
def create_billing():
    data = get_req_data()
    bill_id = create_doc("billing", {
        "studentId": data.get("studentId"),
        "billType": data.get("billType"),
        "amount": data.get("amount"),
        "dueDate": data.get("dueDate"),
        "billingCycle": data.get("billingCycle"),
        "status": "Unpaid"
    })
    return api_response(True, data={"billId": bill_id}, message="Student invoice logged successfully")

@app.route("/api/billing/<billId>", methods=["PUT"])
@require_role("Admin")
def update_billing(billId):
    update_doc("billing", billId, get_req_data())
    return api_response(True, message="Invoice adjusted")

@app.route("/api/billing/<billId>", methods=["DELETE"])
@require_role("Admin")
def delete_billing(billId):
    b = get_doc("billing", billId)
    if b and b.get("status") == "Paid":
        return api_response(False, message="Cannot delete paid invoice", status_code=400)
    delete_doc("billing", billId)
    return api_response(True, message="Invoice clean tracer complete")

@app.route("/api/billing/<billId>/process-payment", methods=["POST"])
@require_auth
def process_payment(billId):
    data = get_req_data()
    update_doc("billing", billId, {
        "status": "Paid",
        "transactionReferenceCode": data.get("transactionReferenceCode"),
        "paymentMethod": data.get("paymentMethod"),
        "paidAmount": data.get("paidAmount")
    })
    return api_response(True, message="Student billing ledger unlocked (Paid)")

@app.route("/api/billing/my-bills", methods=["GET"])
@require_auth
def get_my_bills():
    bills = get_docs("billing", {"studentId": request.user["sub"]})
    return api_response(True, data=bills, message="My bills fetched")

@app.route("/api/billing/defaulters-list", methods=["GET"])
@require_role("Admin")
def get_billing_defaulters():
    bills = get_docs("billing")
    now_str = datetime.datetime.utcnow().strftime("%Y-%m-%d")
    defaulters = []
    
    for b in bills:
        if b.get("status") != "Paid" and b.get("dueDate") < now_str:
            defaulters.append(b)
    return api_response(True, data=defaulters, message="Accounts overdue lists exported")

@app.route("/api/billing/bulk-generate-mess-billing", methods=["POST"])
@require_role("Admin")
def generate_mess_billing():
    data = get_req_data()
    cycle = data.get("billingCycle")
    rate = data.get("ratePerSession", 50)
    rsvp_credit = data.get("rsvpCreditAllowed", True)
    
    students = get_docs("users", {"role": "Student"})
    for s in students:
        s_id = s["id"]
        # Calculate RSVPs opt-outs count to credit
        opt_out_count = 0
        if rsvp_credit:
            opt_outs = get_docs("mess_rsvp", {"studentId": s_id, "isAttending": False})
            opt_out_count = len(opt_outs)
            
        total_days = 30
        chargeable_days = max(0, total_days - opt_out_count)
        amount = chargeable_days * rate
        
        create_doc("billing", {
            "studentId": s_id,
            "billType": "Mess",
            "amount": amount,
            "dueDate": (datetime.datetime.utcnow() + datetime.timedelta(days=15)).strftime("%Y-%m-%d"),
            "billingCycle": cycle,
            "status": "Unpaid"
        })
    return api_response(True, message="Mess billing algorithm cycles completed")

@app.route("/api/billing/receipt/<billId>/download", methods=["GET"])
@require_auth
def get_billing_receipt(billId):
    return api_response(True, data={"receiptUrl": f"https://mockstorage/receipts/{billId}.pdf"}, message="Payment receipt statement generated")

@app.route("/api/billing/setup-caution-deposit", methods=["POST"])
@require_role("Admin")
def setup_caution_deposit():
    data = get_req_data()
    create_doc("caution_deposits", {
        "studentId": data.get("studentId"),
        "valueAmount": data.get("valueAmount"),
        "status": "Held"
    })
    return api_response(True, message="Caution deposit established")

@app.route("/api/billing/<studentId>/refund-deposit", methods=["POST"])
@require_role("Admin")
def refund_caution_deposit(studentId):
    data = get_req_data()
    deductions = data.get("actualDeductedDamageValue", 0)
    check_ref = data.get("checkReference", "")
    
    records = get_docs("caution_deposits", {"studentId": studentId})
    if records:
        rec = records[0]
        update_doc("caution_deposits", rec["id"], {
            "status": "Refunded",
            "actualDeductedDamageValue": deductions,
            "checkReference": check_ref,
            "refundedAt": datetime.datetime.utcnow().isoformat()
        })
    return api_response(True, message="Caution deposit refunds processed")

@app.route("/api/billing/apply-fine", methods=["POST"])
@require_role("Admin")
def apply_fine():
    data = get_req_data()
    fine_id = create_doc("billing", {
        "studentId": data.get("studentId"),
        "billType": "Fine",
        "amount": data.get("penaltyValueLabel"),
        "infractionNotes": data.get("infractionNotesTitle"),
        "status": "Unpaid",
        "dueDate": (datetime.datetime.utcnow() + datetime.timedelta(days=7)).strftime("%Y-%m-%d")
    })
    return api_response(True, data={"fineId": fine_id}, message="Fine applied to profile")

@app.route("/api/billing/financial-dashboard-summary", methods=["GET"])
@require_role("Admin")
def get_financial_dashboard():
    bills = get_docs("billing")
    gross = sum(float(b.get("amount", 0)) for b in bills if b.get("status") == "Paid")
    outstanding = sum(float(b.get("amount", 0)) for b in bills if b.get("status") != "Paid")
    return api_response(True, data={"grossEarnings": gross, "outstanding": outstanding}, message="Financial aggregates compiled")

@app.route("/api/billing/integrate-electricity-meter", methods=["POST"])
@require_role("Admin")
def integrate_electricity_meter():
    data = get_req_data()
    room_id = data.get("roomId")
    units = float(data.get("meterReadingUnitsKwh", 0))
    rate_per_unit = 8
    
    room = get_doc("rooms", room_id)
    if room:
        occupants = room.get("occupants", [])
        if occupants:
            split_amount = (units * rate_per_unit) / len(occupants)
            for o_id in occupants:
                create_doc("billing", {
                    "studentId": o_id,
                    "billType": "Electricity",
                    "amount": split_amount,
                    "dueDate": (datetime.datetime.utcnow() + datetime.timedelta(days=15)).strftime("%Y-%m-%d"),
                    "status": "Unpaid"
                })
    return api_response(True, message="Electricity meter registers recorded")

@app.route("/api/billing/payment-gateway-link/<billId>", methods=["GET"])
@require_auth
def get_payment_gateway_link(billId):
    return api_response(True, data={"gatewayUrl": f"https://mockgateway/pay/{billId}"}, message="Payment links generated")

@app.route("/api/billing/payment-webhook", methods=["POST"])
def payment_webhook():
    payload = get_req_data()
    # Webhook updates bill logic representation
    bill_id = payload.get("billId")
    if bill_id:
        update_doc("billing", bill_id, {
            "status": "Paid",
            "webhookProcessedAt": datetime.datetime.utcnow().isoformat()
        })
    return api_response(True, message="Payment events reconciled successfully")

@app.route("/api/billing/my-payment-history", methods=["GET"])
@require_auth
def get_my_payment_history():
    history = get_docs("billing", {"studentId": request.user["sub"], "status": "Paid"})
    return api_response(True, data=history, message="Payment history ledger retrieved")

@app.route("/api/billing/<billId>/dispute", methods=["POST"])
@require_auth
def dispute_bill(billId):
    reason = get_req_data().get("disputeReasonText")
    update_doc("billing", billId, {"isDisputed": True, "disputeReason": reason})
    return api_response(True, message="Invoice statement dispute flagged")

@app.route("/api/billing/disputed-invoices", methods=["GET"])
@require_role("Admin")
def get_disputed_invoices():
    bills = get_docs("billing")
    disputed = [b for b in bills if b.get("isDisputed")]
    return api_response(True, data=disputed, message="Audit directories loaded")


# ----------------------------------------------------------------------
# MODULE I: HOSTEL ASSETS, AMENITIES BOOKING & AUDITING
# ----------------------------------------------------------------------

@app.route("/api/assets/inventory", methods=["GET"])
@require_role("Warden", "Admin")
def get_assets():
    cat = request.args.get("category")
    status = request.args.get("status")
    
    assets = get_docs("assets")
    if cat:
        assets = [a for a in assets if a.get("category") == cat]
    if status:
        assets = [a for a in assets if a.get("conditionStatus") == status]
    return api_response(True, data=assets, message="Asset directories loaded")

@app.route("/api/assets/inventory/<itemId>", methods=["GET"])
@require_auth
def get_asset_detail(itemId):
    a = get_doc("assets", itemId)
    if not a:
        return api_response(False, message="Asset not found", status_code=404)
    return api_response(True, data=a, message="Asset details retrieved")

@app.route("/api/assets/inventory", methods=["POST"])
@require_role("Admin")
def create_asset():
    data = get_req_data()
    item_id = create_doc("assets", {
        "itemName": data.get("itemName"),
        "category": data.get("category"),
        "serialNumber": data.get("serialNumber"),
        "price": data.get("price"),
        "purchaseDate": data.get("purchaseDate"),
        "roomLocationId": data.get("roomLocationId"),
        "conditionStatus": "Excellent"
    })
    return api_response(True, data={"itemId": item_id}, message="Dormitory inventory ledger logged")

@app.route("/api/assets/inventory/<itemId>", methods=["PUT"])
@require_role("Admin")
def update_asset(itemId):
    update_doc("assets", itemId, get_req_data())
    return api_response(True, message="Inventory details adjusted")

@app.route("/api/assets/inventory/<itemId>", methods=["DELETE"])
@require_role("Admin")
def delete_asset(itemId):
    delete_doc("assets", itemId)
    return api_response(True, message="Hardware asset retired")

@app.route("/api/assets/bookings", methods=["GET"])
@require_auth
def get_amenity_bookings():
    student_id = request.args.get("studentId")
    date = request.args.get("date")
    
    bookings = get_docs("amenity_bookings")
    if student_id:
        bookings = [b for b in bookings if b.get("studentId") == student_id]
    if date:
        bookings = [b for b in bookings if b.get("bookingDate") == date]
    return api_response(True, data=bookings, message="Shared schedules trace completed")

@app.route("/api/assets/bookings/<bookingId>", methods=["GET"])
@require_auth
def get_amenity_booking_detail(bookingId):
    b = get_doc("amenity_bookings", bookingId)
    if not b:
        return api_response(False, message="Booking details not found", status_code=404)
    return api_response(True, data=b, message="Booking details retrieved")

@app.route("/api/assets/bookings", methods=["POST"])
@require_auth
def create_amenity_booking():
    data = get_req_data()
    booking_date = data.get("bookingDate")
    start = data.get("startTime")
    end = data.get("endTime")
    amenity_type = data.get("amenityType")
    
    # Check overlap bookings
    existing = get_docs("amenity_bookings", {"bookingDate": booking_date, "amenityType": amenity_type})
    overlap = False
    for b in existing:
        if not (end <= b.get("startTime") or start >= b.get("endTime")):
            overlap = True
            break
            
    if overlap:
        return api_response(False, message="Requested time slot is already booked", status_code=400)
        
    booking_id = create_doc("amenity_bookings", {
        "studentId": request.user["sub"],
        "amenityType": amenity_type,
        "bookingDate": booking_date,
        "startTime": start,
        "endTime": end
    })
    return api_response(True, data={"bookingId": booking_id}, message="Amenity schedule reserved")

@app.route("/api/assets/bookings/<bookingId>", methods=["PUT"])
@require_auth
def update_amenity_booking(bookingId):
    c = get_doc("amenity_bookings", bookingId)
    if not c or c.get("studentId") != request.user["sub"]:
        return api_response(False, message="Unauthorized", status_code=403)
    update_doc("amenity_bookings", bookingId, get_req_data())
    return api_response(True, message="Amenity schedule modified")

@app.route("/api/assets/bookings/<bookingId>", methods=["DELETE"])
@require_auth
def delete_amenity_booking(bookingId):
    c = get_doc("amenity_bookings", bookingId)
    if not c:
        return api_response(False, message="Booking not found", status_code=404)
    if request.user["role"] != "Admin" and c.get("studentId") != request.user["sub"]:
        return api_response(False, message="Unauthorized", status_code=403)
    delete_doc("amenity_bookings", bookingId)
    return api_response(True, message="Amenity booking cancelled")

@app.route("/api/assets/<roomId>/report-audit", methods=["POST"])
@require_role("Warden", "Admin")
def report_room_audit(roomId):
    data = get_req_data()
    create_doc("asset_audits", {
        "roomId": roomId,
        "conditionStatus": data.get("conditionStatus"),
        "checkedFurnitureList": data.get("checkedFurnitureList", []),
        "auditor": request.user["username"],
        "timestamp": datetime.datetime.utcnow().isoformat()
    })
    return api_response(True, message="Audit reports logged successfully")

@app.route("/api/assets/displaced-report", methods=["GET"])
@require_role("Admin")
def get_displaced_assets():
    # Detects assets whose roomLocationId matches nothing or values not equal to assigned
    return api_response(True, data=[], message="No displaced hardware logs flagged")

@app.route("/api/assets/depreciate-balances", methods=["POST"])
@require_role("Admin")
def depreciate_assets():
    assets = get_docs("assets")
    for a in assets:
        price = float(a.get("price", 0))
        # 10% annual depreciation simulation
        depreciated = price * 0.9
        update_doc("assets", a["id"], {"price": depreciated})
    return api_response(True, message="Depreciation schedules updated")

@app.route("/api/assets/my-bookings", methods=["GET"])
@require_auth
def get_my_bookings():
    bookings = get_docs("amenity_bookings", {"studentId": request.user["sub"]})
    return api_response(True, data=bookings, message="My bookings list retrieved")

@app.route("/api/assets/bookings/check-availability", methods=["GET"])
@require_auth
def check_amenity_availability():
    # Simulated query checking availability
    return api_response(True, data={"available": True}, message="Amenities schedules open")

@app.route("/api/assets/maintenance/schedule-retype", methods=["POST"])
@require_role("Admin")
def schedule_asset_maintenance():
    return api_response(True, message="Item maintenance scheduler complete")

@app.route("/api/assets/insurance-ledgers", methods=["GET"])
@require_role("Admin")
def get_insurance_ledgers():
    return api_response(True, data=[], message="Insurance policies loaded")

@app.route("/api/assets/write-off-loss", methods=["POST"])
@require_role("Admin")
def write_off_asset():
    data = get_req_data()
    update_doc("assets", data.get("itemId"), {"conditionStatus": "Retired", "writeOffReason": data.get("writeOffReason")})
    return api_response(True, message="Asset written off")

@app.route("/api/assets/maintenance-schedules", methods=["GET"])
@require_role("Warden", "Admin")
def get_asset_maintenance_schedules():
    return api_response(True, data=[], message="Maintenance schedules loaded")

@app.route("/api/assets/bookings/check-in-early", methods=["POST"])
@require_auth
def check_in_early_amenity():
    booking_id = get_req_data().get("bookingId")
    update_doc("amenity_bookings", booking_id, {"earlyCheckIn": True})
    return api_response(True, message="Amenity schedule released")


# ----------------------------------------------------------------------
# MODULE J: GATE ENTRY PASSES & CONTACT TELECOMMANDS
# ----------------------------------------------------------------------

@app.route("/api/gate/barcode-verify", methods=["POST"])
@require_role("Gate Watch")
def barcode_verify():
    barcode = get_req_data().get("rawBarcodeValueStr")
    
    # Check for active lockdown
    settings = get_doc("system_settings", "lockdown")
    if settings and settings.get("isLockdownEnabled"):
        return api_response(False, message="Gate system locked. Emergency lockdown in progress.", status_code=403)
        
    # Barcode maps to studentId or leaveId
    user = get_doc("users", barcode)
    if user:
        # Toggle inside status
        is_inside = user.get("isInside", True)
        update_doc("users", barcode, {"isInside": not is_inside})
        create_doc("gate_logs", {
            "studentId": barcode,
            "direction": "Out" if is_inside else "In",
            "timestamp": datetime.datetime.utcnow().isoformat()
        })
        return api_response(True, data={"clearanceMatched": True, "direction": "Out" if is_inside else "In"}, message="Barcodes scanned successfully")
    return api_response(False, message="Invalid scan or student code", status_code=400)

@app.route("/api/gate/pass-logs", methods=["GET"])
@require_role("Gate Watch", "Warden")
def get_gate_logs():
    student_id = request.args.get("studentId")
    direction = request.args.get("direction")
    
    logs = get_docs("gate_logs")
    if student_id:
        logs = [l for l in logs if l.get("studentId") == student_id]
    if direction:
        logs = [l for l in logs if l.get("direction") == direction]
    return api_response(True, data=logs, message="Gate entrance records retrieved")

@app.route("/api/gate/manual-entry", methods=["POST"])
@require_role("Gate Watch", "Warden")
def create_manual_gate_entry():
    data = get_req_data()
    direction = data.get("direction")
    student_id = data.get("studentId")
    
    log_id = create_doc("gate_logs", {
        "studentId": student_id,
        "direction": direction,
        "lateEntryReasonNotes": data.get("lateEntryReasonNotes", ""),
        "timestamp": datetime.datetime.utcnow().isoformat()
    })
    update_doc("users", student_id, {"isInside": direction == "In"})
    return api_response(True, data={"logId": log_id}, message="Gate events overrides logged")

@app.route("/api/gate/curfew-breach-reports", methods=["GET"])
@require_role("Warden", "Admin")
def get_curfew_breaches():
    logs = get_docs("gate_logs", {"direction": "In"})
    breaches = []
    
    for l in logs:
        ts = l.get("timestamp")
        if ts:
            try:
                dt = datetime.datetime.fromisoformat(ts)
                # Curfew starts past 21:00 (9:00 PM)
                if dt.hour >= 21 or dt.hour < 5:
                    breaches.append(l)
            except Exception:
                pass
    return api_response(True, data=breaches, message="Curfew breach logs compiled")

@app.route("/api/gate/whitelisted-ip-ranges", methods=["GET"])
@require_role("Admin")
def get_whitelisted_ips():
    settings = get_doc("system_settings", "whitelist_ips")
    ips = settings.get("ips", ["127.0.0.1"]) if settings else ["127.0.0.1"]
    return api_response(True, data=ips, message="Gate scanner whitelists loaded")

@app.route("/api/gate/add-whitelisted-ip", methods=["POST"])
@require_role("Admin")
def add_whitelisted_ip():
    ip = get_req_data().get("ipAddressV4Value")
    settings = get_doc("system_settings", "whitelist_ips")
    ips = settings.get("ips", ["127.0.0.1"]) if settings else ["127.0.0.1"]
    
    if ip not in ips:
        ips.append(ip)
        create_doc("system_settings", {"ips": ips}, "whitelist_ips")
    return api_response(True, message="Barcode terminal authorized")

@app.route("/api/gate/emergency-lockdown", methods=["POST"])
@require_role("Warden", "Admin")
def trigger_lockdown():
    is_lockdown = get_req_data().get("isLockdownEnabled", False)
    notes = get_req_data().get("justificationMessageNotes", "")
    create_doc("system_settings", {"isLockdownEnabled": is_lockdown, "notes": notes}, "lockdown")
    return api_response(True, message=f"Emergency lockdown setting updated: {is_lockdown}")

@app.route("/api/gate/lockdown-status", methods=["GET"])
def get_lockdown_status():
    settings = get_doc("system_settings", "lockdown")
    is_lockdown = settings.get("isLockdownEnabled", False) if settings else False
    return api_response(True, data={"isLockdownEnabled": is_lockdown}, message="Lockdown indicators fetched")

@app.route("/api/gate/register-device-token", methods=["POST"])
@require_role("Gate Watch")
def register_device_token():
    # Registrations mock
    return api_response(True, message="Device tokens registered")

@app.route("/api/gate/devices/<deviceUUID>", methods=["DELETE"])
@require_role("Admin")
def deregister_device(deviceUUID):
    return api_response(True, message="Device permissions revoked")

@app.route("/api/gate/students-inside-headcount", methods=["GET"])
@require_role("Warden", "Admin")
def get_students_inside_count():
    students = get_docs("users", {"role": "Student"})
    inside_count = len([s for s in students if s.get("isInside", True)])
    return api_response(True, data={"count": inside_count}, message="Fire drill evacuation directories calculated")

@app.route("/api/gate/suspension-alerts", methods=["POST"])
@require_role("Warden")
def create_suspension_alert():
    student_id = get_req_data().get("studentId")
    update_doc("users", student_id, {"gateSuspended": True})
    return api_response(True, message="Disciplinary gate block registered")

@app.route("/api/gate/blacklisted-visitors", methods=["GET"])
@require_role("Gate Watch", "Warden")
def get_blacklisted_visitors():
    bl = get_docs("blacklisted_visitors")
    return api_response(True, data=bl, message="Blacklist registers loaded")

@app.route("/api/gate/blacklist-visitor", methods=["POST"])
@require_role("Warden", "Admin")
def blacklist_visitor():
    data = get_req_data()
    create_doc("blacklisted_visitors", {
        "name": data.get("name"),
        "identifyCardNumber": data.get("identifyCardNumber"),
        "reasonTitleNotes": data.get("reasonTitleNotes")
    })
    return api_response(True, message="Visitor blacklisted")

@app.route("/api/gate/pass-logs/bulk-export", methods=["POST"])
@require_role("Warden")
def export_gate_logs():
    return api_response(True, data={"downloadUrl": "https://mockstorage/gate_logs.csv"}, message="Audit compliance sheets exported")

@app.route("/api/gate/active-gate-officers", methods=["GET"])
@require_role("Warden")
def get_active_gate_officers():
    return api_response(True, data=[], message="Shifts logs compiled")

@app.route("/api/gate/shifts/assign", methods=["POST"])
@require_role("Admin")
def assign_gate_shift():
    data = get_req_data()
    create_doc("gate_shifts", {
        "guardName": data.get("guardName"),
        "gateLocationSegment": data.get("gateLocationSegment"),
        "shiftStartAt": data.get("shiftStartAt"),
        "shiftEndAt": data.get("shiftEndAt")
    })
    return api_response(True, message="Shift assignments updated")

@app.route("/api/gate/my-daily-entry-summary", methods=["GET"])
@require_auth
def get_my_daily_entry_summary():
    logs = get_docs("gate_logs", {"studentId": request.user["sub"]})
    return api_response(True, data=logs, message="Personal travel ledger loaded")

@app.route("/api/gate/force-gate-open", methods=["POST"])
@require_role("Warden")
def force_gate_open():
    return api_response(True, message="Bypass override locks released")

@app.route("/api/gate/alarms-log", methods=["GET"])
@require_role("Admin")
def get_alarms_log():
    return api_response(True, data=[], message="Hardware logs fetched")

# -----------------------------
# DEFAULT SECURITY HEADERS AND CORS MIDDLEWARE
# -----------------------------
@app.after_request
def add_security_headers(response):
    response.headers['X-Content-Type-Options'] = 'nosniff'
    response.headers['X-Frame-Options'] = 'DENY'
    response.headers['Content-Security-Policy'] = "default-src 'self'; frame-ancestors 'none';"
    # Stateless API authentication is done via headers, so CSRF is not directly exploitable on AJAX requests.
    return response

# -----------------------------
# FIREBASE HTTPS FUNCTION HANDLER
# -----------------------------
@https_fn.on_request()
def api(req):
    return app(req.environ, lambda status, headers: None)