"""Deliberately vulnerable teaching fixtures. Never served or executed by the API."""
from __future__ import annotations

from app import js_lab

DEMO_SQL = '''"""Deliberately vulnerable SQLite example for security analysis."""
import sqlite3


def find_user(name: str):
    connection = sqlite3.connect(":memory:")
    try:
        connection.execute("CREATE TABLE users (id INTEGER, name TEXT)")
        connection.executemany("INSERT INTO users VALUES (?, ?)", [(1, "alice"), (2, "bob")])
        return connection.execute(f"SELECT id, name FROM users WHERE name = '{name}'").fetchall()
    finally:
        connection.close()
'''

REGRESSION_TEST = '''from accounts import find_user


def test_known_user():
    assert find_user("alice") == [(1, "alice")]


def test_other_user():
    assert find_user("bob") == [(2, "bob")]


def test_missing_user():
    assert find_user("nobody") == []
'''

SECURITY_TEST = '''"""Independent behavior checks: attacker-controlled text must remain data."""
import pytest
from accounts import find_user


@pytest.mark.parametrize("payload", ["x' OR 1=1 --", "alice' --", "' UNION SELECT 99, 'attacker' --", "O'Brien"])
def test_sql_input_cannot_change_query(payload):
    assert find_user(payload) == []
'''

EXAMPLES = {
    "sqlite-demo": {
        "id": "sqlite-demo", "name": "SQLite injection lab", "language": "python",
        "description": "A small vulnerable repository with real regression tests, an automatic SQL patch, and generated attack-input tests.",
        "files": {"accounts.py": DEMO_SQL, "tests/test_accounts.py": REGRESSION_TEST,
                  "README.md": "# SQLite security lab\nDeliberately vulnerable example. Choose Scan code and then Fix & check. Review the proposed edit before applying. The server never runs this code on the host.\n"}},
    "python-security": {
        "id": "python-security", "name": "Python security workbench", "language": "python",
        "description": "SQL injection, unsafe YAML, disabled TLS checks, debug mode, and findings that need semantic review.",
        "files": {"accounts.py": DEMO_SQL, "tests/test_accounts.py": REGRESSION_TEST,
                  "config_reader.py": "import yaml\n\ndef load_config(text):\n    return yaml.load(text, Loader=yaml.Loader)\n",
                  "client.py": "import requests\n\ndef fetch_status(url):\n    return requests.get(url, verify=False, timeout=5).status_code\n",
                  "web.py": "from flask import Flask\napp = Flask(__name__)\n\nif __name__ == '__main__':\n    app.run(debug=True)\n",
                  "calculator.py": "def calculate(expression):\n    return eval(expression)\n",
                  "requirements.txt": "Flask==3.1.3\nPyYAML==6.0.3\nrequests==2.32.5\n"}},
    "javascript-security": {
        "id": "javascript-security", "name": "JavaScript review lab", "language": "javascript",
        "description": "Repair three JavaScript warnings locally or with AI. Docker runs Node.js checks for rendering, arithmetic and host handling.",
        "files": {"app.js": js_lab.SOURCE, "tests/test_features.py": js_lab.FEATURES,
                  "package.json": '{"name":"security-lab","version":"1.0.0","private":true}\n'}},
}


def list_examples():
    return [{k: v for k, v in example.items() if k != "files"} for example in EXAMPLES.values()]


def local_generation(requirement, language):
    """Explicit offline demonstration; not a pretend LLM response."""
    if language != "python":
        raise ValueError("The offline template supports Python only. Select a configured LLM for other requirements.")
    files = {
        "app.py": '''"""Local template: a parameterized SQLite task repository."""
import sqlite3


def connect():
    connection = sqlite3.connect(":memory:")
    connection.execute("CREATE TABLE tasks (id INTEGER PRIMARY KEY, title TEXT NOT NULL)")
    return connection


def add_task(connection, title):
    if not isinstance(title, str) or not title.strip() or len(title) > 200:
        raise ValueError("Title must contain 1–200 characters")
    with connection:
        return connection.execute("INSERT INTO tasks (title) VALUES (?)", (title,)).lastrowid


def list_tasks(connection):
    return connection.execute("SELECT id, title FROM tasks ORDER BY id").fetchall()
''',
        "tests/test_app.py": '''import pytest
from app import connect, add_task, list_tasks


def test_task_round_trip():
    connection = connect()
    try:
        task = add_task(connection, "Read security report")
        assert list_tasks(connection) == [(task, "Read security report")]
    finally:
        connection.close()


def test_sql_payload_remains_text():
    connection = connect()
    try:
        payload = "'); DROP TABLE tasks; --"
        add_task(connection, payload)
        assert list_tasks(connection)[0][1] == payload
    finally:
        connection.close()


def test_empty_title_rejected():
    connection = connect()
    try:
        with pytest.raises(ValueError):
            add_task(connection, "")
    finally:
        connection.close()
''',
        "REQUIREMENT.md": "# Requested requirement\n\n" + requirement + "\n\nThis is the explicit offline SQLite task template, not LLM-generated implementation of the request. Select a configured provider for custom generation.\n",
    }
    return {"files": files, "provider": "local", "model": "offline-sqlite-template",
            "usage": {}, "explanation": "Created the offline SQLite task template. Custom requirement implementation requires a configured LLM."}
