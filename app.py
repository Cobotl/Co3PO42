import os
import secrets
from functools import wraps

from flask import (
    Flask,
    request,
    jsonify,
    send_from_directory,
    abort,
    render_template_string,
)
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename

from db import get_db, init_db

BASE_DIR = os.path.dirname(__file__)
GAMES_DIR = os.path.join(BASE_DIR, "uploads", "games")
IMAGES_DIR = os.path.join(BASE_DIR, "uploads", "images")

ALLOWED_GAME_EXT = {"zip", "tar", "gz", "7z"}
ALLOWED_IMAGE_EXT = {"png", "jpg", "jpeg", "gif", "webp"}

MAX_CONTENT_LENGTH = None

SITE_URL = "https://cobotl.github.io"

NOT_FOUND_HTML = """
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <title>Not found - COBOLT</title>
</head>
<body>
    <h1>404</h1>
    <p>This file doesn't exist, or it was removed.</p>
    <p><a href="{{ site_url }}">Back to COBOLT</a></p>
</body>
</html>
"""

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = MAX_CONTENT_LENGTH

@app.errorhandler(404)
def not_found(e):
    if request.accept_mimetypes.best == "text/html":
        return render_template_string(NOT_FOUND_HTML, site_url=SITE_URL), 404
    return jsonify({"error": "not found"}), 404

ALLOWED_ORIGINS = {
    "http://127.0.0.1:5500",
    "http://localhost:63342",   
    "https://cobotl.github.io", 
}

@app.after_request
def add_cors_headers(response):
    origin = request.headers.get("Origin")
    if origin in ALLOWED_ORIGINS:
        response.headers["Access-Control-Allow-Origin"] = origin
        response.headers["Access-Control-Allow-Headers"] = "Authorization, Content-Type"
        response.headers["Access-Control-Allow-Methods"] = "GET, POST, OPTIONS"
    return response

def allowed_file(filename, allowed_ext):
    return "." in filename and filename.rsplit(".", 1)[1].lower() in allowed_ext

def require_auth(f):
    @wraps(f)
    def wrapper(*args, **kwargs):
        auth_header = request.headers.get("Authorization", "")
        if not auth_header.startswith("Bearer "):
            return jsonify({"error": "missing or invalid Authorization header"}), 401
        token = auth_header.split(" ", 1)[1].strip()
        conn = get_db()
        row = conn.execute(
            "SELECT sessions.user_id, users.username, users.banned FROM sessions "
            "JOIN users ON users.id = sessions.user_id WHERE token = ?",
            (token,),
        ).fetchone()
        conn.close()
        if row is None:
            return jsonify({"error": "invalid or expired token"}), 401
        if row["banned"]:
            return jsonify({"error": "this account has been banned"}), 403
        request.user_id = row["user_id"]
        request.username = row["username"]
        return f(*args, **kwargs)
    return wrapper

def require_admin(f):
    @wraps(f)
    @require_auth
    def wrapper(*args, **kwargs):
        conn = get_db()
        row = conn.execute(
            "SELECT is_admin FROM users WHERE id = ?", (request.user_id,)
        ).fetchone()
        conn.close()
        if row is None or not row["is_admin"]:
            return jsonify({"error": "admins only"}), 403
        return f(*args, **kwargs)
    return wrapper

def require_cobolt(f):
    """Only the Cobolt account (the founder) may grant or revoke admin."""
    @wraps(f)
    @require_auth
    def wrapper(*args, **kwargs):
        if request.username != "Cobolt":
            return jsonify({"error": "only Cobolt can do this"}), 403
        return f(*args, **kwargs)
    return wrapper

@app.route("/api/register", methods=["POST"])
def register():
    data = request.get_json(silent=True) or {}
    username = (data.get("username") or "").strip()
    password = data.get("password") or ""
    if len(username) < 3:
        return jsonify({"error": "username must be at least 3 characters"}), 400
    if len(password) < 6:
        return jsonify({"error": "password must be at least 6 characters"}), 400
    conn = get_db()
    existing = conn.execute(
        "SELECT id FROM users WHERE username = ?", (username,)
    ).fetchone()
    if existing:
        conn.close()
        return jsonify({"error": "username already taken"}), 409
    password_hash = generate_password_hash(password)
    conn.execute(
        "INSERT INTO users (username, password_hash) VALUES (?, ?)",
        (username, password_hash),
    )
    conn.commit()
    conn.close()
    return jsonify({"message": "account created"}), 201

@app.route("/api/login", methods=["POST"])
def login():
    data = request.get_json(silent=True) or {}
    username = (data.get("username") or "").strip()
    password = data.get("password") or ""
    conn = get_db()
    user = conn.execute(
        "SELECT id, password_hash, banned FROM users WHERE username = ?", (username,)
    ).fetchone()
    if user is None or not check_password_hash(user["password_hash"], password):
        conn.close()
        return jsonify({"error": "invalid username or password"}), 401
    if user["banned"]:
        conn.close()
        return jsonify({"error": "this account has been banned"}), 403
    token = secrets.token_hex(32)
    conn.execute(
        "INSERT INTO sessions (token, user_id) VALUES (?, ?)",
        (token, user["id"]),
    )
    conn.commit()
    conn.close()
    return jsonify({"token": token, "username": username}), 200


@app.route("/api/logout", methods=["POST"])
@require_auth
def logout():
    auth_header = request.headers.get("Authorization", "")
    token = auth_header.split(" ", 1)[1].strip()
    conn = get_db()
    conn.execute("DELETE FROM sessions WHERE token = ?", (token,))
    conn.commit()
    conn.close()
    return jsonify({"message": "logged out"}), 200

@app.route("/api/posts", methods=["GET"])
def list_posts():
    conn = get_db()
    rows = conn.execute(
        "SELECT posts.id, posts.title, posts.body, posts.created_at, users.username "
        "FROM posts JOIN users ON users.id = posts.user_id "
        "ORDER BY posts.created_at DESC"
    ).fetchall()
    conn.close()
    return jsonify([dict(r) for r in rows]), 200

@app.route("/api/posts", methods=["POST"])
@require_auth
def create_post():
    data = request.get_json(silent=True) or {}
    title = (data.get("title") or "").strip()
    body = data.get("body") or ""
    if not title:
        return jsonify({"error": "title is required"}), 400
    conn = get_db()
    cur = conn.execute(
        "INSERT INTO posts (user_id, title, body) VALUES (?, ?, ?)",
        (request.user_id, title, body),
    )
    conn.commit()
    post_id = cur.lastrowid
    conn.close()
    return jsonify({"id": post_id, "message": "post created"}), 201

@app.route("/api/games", methods=["GET"])
def list_games():
    conn = get_db()
    rows = conn.execute(
        "SELECT games.id, games.title, games.description, games.filename, "
        "games.image_filename, games.created_at, users.username "
        "FROM games JOIN users ON users.id = games.user_id "
        "ORDER BY games.created_at DESC"
    ).fetchall()
    conn.close()
    return jsonify([dict(r) for r in rows]), 200


@app.route("/api/games/upload", methods=["POST"])
@require_auth
def upload_game():
    title = (request.form.get("title") or "").strip()
    description = request.form.get("description") or ""
    if not title:
        return jsonify({"error": "title is required"}), 400
    if "game_file" not in request.files:
        return jsonify({"error": "game_file is required"}), 400
    game_file = request.files["game_file"]
    if game_file.filename == "" or not allowed_file(game_file.filename, ALLOWED_GAME_EXT):
        return jsonify({"error": "invalid or missing game file (allowed: zip, tar, gz, 7z)"}), 400

    game_filename = secrets.token_hex(8) + "_" + secure_filename(game_file.filename)
    game_file.save(os.path.join(GAMES_DIR, game_filename))

    image_filename = None
    if "image_file" in request.files:
        image_file = request.files["image_file"]
        if image_file.filename != "":
            if not allowed_file(image_file.filename, ALLOWED_IMAGE_EXT):
                return jsonify({"error": "invalid image file type"}), 400
            image_filename = secrets.token_hex(8) + "_" + secure_filename(image_file.filename)
            image_file.save(os.path.join(IMAGES_DIR, image_filename))

    conn = get_db()
    cur = conn.execute(
        "INSERT INTO games (user_id, title, description, filename, image_filename) "
        "VALUES (?, ?, ?, ?, ?)",
        (request.user_id, title, description, game_filename, image_filename),
    )
    conn.commit()
    game_id = cur.lastrowid
    conn.close()
    return jsonify({"id": game_id, "message": "game uploaded"}), 201


@app.route("/api/games/<int:game_id>/download", methods=["GET"])
def download_game(game_id):
    conn = get_db()
    game = conn.execute("SELECT filename FROM games WHERE id = ?", (game_id,)).fetchone()
    conn.close()
    if game is None:
        abort(404)
    return send_from_directory(GAMES_DIR, game["filename"], as_attachment=True)

@app.route("/api/images/<path:filename>", methods=["GET"])
def get_image(filename):
    return send_from_directory(IMAGES_DIR, filename)

@app.route("/api/admin/users", methods=["GET"])
@require_admin
def list_users():
    conn = get_db()
    rows = conn.execute(
        "SELECT id, username, is_admin, banned, created_at FROM users ORDER BY id"
    ).fetchall()
    conn.close()
    return jsonify([dict(r) for r in rows]), 200


@app.route("/api/admin/users/<int:user_id>/grant", methods=["POST"])
@require_cobolt
def grant_admin(user_id):
    conn = get_db()
    user = conn.execute("SELECT username FROM users WHERE id = ?", (user_id,)).fetchone()
    if user is None:
        conn.close()
        return jsonify({"error": "user not found"}), 404
    conn.execute("UPDATE users SET is_admin = 1 WHERE id = ?", (user_id,))
    conn.commit()
    conn.close()
    return jsonify({"message": f"{user['username']} is now an admin"}), 200


@app.route("/api/admin/users/<int:user_id>/revoke", methods=["POST"])
@require_cobolt
def revoke_admin(user_id):
    conn = get_db()
    user = conn.execute("SELECT username FROM users WHERE id = ?", (user_id,)).fetchone()
    if user is None:
        conn.close()
        return jsonify({"error": "user not found"}), 404
    if user["username"] == "Cobolt":
        conn.close()
        return jsonify({"error": "Cobolt's admin status cannot be revoked"}), 400
    conn.execute("UPDATE users SET is_admin = 0 WHERE id = ?", (user_id,))
    conn.commit()
    conn.close()
    return jsonify({"message": f"{user['username']}'s admin access has been revoked"}), 200


@app.route("/api/admin/users/<int:user_id>/ban", methods=["POST"])
@require_admin
def ban_user(user_id):
    conn = get_db()
    user = conn.execute(
        "SELECT username, is_admin FROM users WHERE id = ?", (user_id,)
    ).fetchone()
    if user is None:
        conn.close()
        return jsonify({"error": "user not found"}), 404
    if user["is_admin"] and request.username != "Cobolt":
        conn.close()
        return jsonify({"error": "only Cobolt can ban an admin"}), 403
    if user["username"] == "Cobolt":
        conn.close()
        return jsonify({"error": "Cobolt cannot be banned"}), 400
    conn.execute("UPDATE users SET banned = 1 WHERE id = ?", (user_id,))
    conn.execute("DELETE FROM sessions WHERE user_id = ?", (user_id,))
    conn.commit()
    conn.close()
    return jsonify({"message": f"{user['username']} has been banned"}), 200

@app.route("/api/admin/users/<int:user_id>/unban", methods=["POST"])
@require_admin
def unban_user(user_id):
    conn = get_db()
    user = conn.execute("SELECT username FROM users WHERE id = ?", (user_id,)).fetchone()
    if user is None:
        conn.close()
        return jsonify({"error": "user not found"}), 404
    conn.execute("UPDATE users SET banned = 0 WHERE id = ?", (user_id,))
    conn.commit()
    conn.close()
    return jsonify({"message": f"{user['username']} has been unbanned"}), 200

@app.route("/api/health", methods=["GET"])
def health():
    return jsonify({"status": "ok"}), 200

init_db()
os.makedirs(GAMES_DIR, exist_ok=True)
os.makedirs(IMAGES_DIR, exist_ok=True)

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=True)
