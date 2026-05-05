"""Sample vulnerable Flask application for testing SecLoop.

Contains intentional vulnerabilities for demonstration purposes.
DO NOT deploy this code in production.
"""

from flask import Flask, request, redirect
import subprocess
import pickle
import hashlib

app = Flask(__name__)

# Hardcoded secret (CWE-798)
SECRET_KEY = "super-secret-key-12345"
DATABASE_PASSWORD = "admin123"


@app.route("/search")
def search():
    """SQL injection vulnerability (CWE-89)."""
    query = request.args.get("q", "")
    # BAD: String formatting in SQL query
    cursor = app.db.cursor()
    cursor.execute(f"SELECT * FROM products WHERE name LIKE '%{query}%'")
    return str(cursor.fetchall())


@app.route("/exec")
def execute_command():
    """Command injection vulnerability (CWE-78)."""
    cmd = request.args.get("cmd", "ls")
    # BAD: Unsanitized user input in shell command
    result = subprocess.run(cmd, shell=True, capture_output=True, text=True)
    return result.stdout


@app.route("/render")
def render_template():
    """XSS vulnerability (CWE-79)."""
    name = request.args.get("name", "")
    # BAD: User input directly in HTML without escaping
    return f"<h1>Hello, {name}!</h1>"


@app.route("/redirect")
def unsafe_redirect():
    """Open redirect vulnerability (CWE-601)."""
    url = request.args.get("url", "/")
    # BAD: User-controlled redirect target
    return redirect(url)


@app.route("/load")
def load_data():
    """Insecure deserialization (CWE-502)."""
    data = request.get_data()
    # BAD: Deserializing untrusted data
    obj = pickle.loads(data)
    return str(obj)


@app.route("/file")
def read_file():
    """Path traversal vulnerability (CWE-22)."""
    filename = request.args.get("name", "readme.txt")
    # BAD: User-controlled file path
    with open(f"/data/{filename}") as f:
        return f.read()


@app.route("/hash")
def hash_password():
    """Weak cryptography (CWE-328)."""
    password = request.args.get("pw", "")
    # BAD: Using MD5 for password hashing
    hashed = hashlib.md5(password.encode()).hexdigest()
    return {"hash": hashed}
