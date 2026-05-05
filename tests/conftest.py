"""Shared test fixtures for SecLoop."""

from __future__ import annotations

from typing import TYPE_CHECKING

import pytest

from secloop.config import SecLoopConfig
from secloop.core.models import (
    Finding,
    Severity,
    TaintFlow,
    TaintSink,
    TaintSource,
    VulnerabilityClass,
)

if TYPE_CHECKING:
    from pathlib import Path


@pytest.fixture
def tmp_project(tmp_path: Path) -> Path:
    """Create a minimal project structure for testing."""
    src_dir = tmp_path / "src"
    src_dir.mkdir()

    (src_dir / "app.py").write_text(
        """from flask import Flask, request
import subprocess

app = Flask(__name__)

@app.route("/search")
def search():
    query = request.args.get("q")
    result = subprocess.run(f"grep {query} data.txt", shell=True, capture_output=True)
    return result.stdout.decode()

@app.route("/user/<user_id>")
def get_user(user_id):
    cursor = app.db.cursor()
    cursor.execute(f"SELECT * FROM users WHERE id = '{user_id}'")
    return cursor.fetchone()
"""
    )

    (src_dir / "utils.py").write_text(
        """import hashlib

def hash_password(password):
    return hashlib.md5(password.encode()).hexdigest()

SECRET_KEY = "super-secret-key-12345"

def validate_input(data):
    if not data:
        raise ValueError("Empty input")
    return data.strip()
"""
    )

    js_dir = tmp_path / "frontend"
    js_dir.mkdir()
    (js_dir / "api.js").write_text(
        """const express = require("express");
const app = express();

app.get("/api/data", (req, res) => {
    const userInput = req.query.filter;
    res.send(`<div>${userInput}</div>`);
});

app.post("/api/exec", (req, res) => {
    eval(req.body.code);
});
"""
    )

    return tmp_path


@pytest.fixture
def config(tmp_path: Path) -> SecLoopConfig:
    return SecLoopConfig(
        project_root=tmp_path,
        output_dir=tmp_path / ".secloop",
        db_url=f"sqlite:///{tmp_path}/.secloop/test.db",
        languages=["python", "javascript"],
    )


@pytest.fixture
def sample_finding() -> Finding:
    return Finding(
        vulnerability_class=VulnerabilityClass.SQL_INJECTION,
        severity=Severity.CRITICAL,
        file_path="src/app.py",
        start_line=14,
        message="SQL injection via string formatting",
        confidence=0.8,
    )


@pytest.fixture
def sample_taint_flow() -> TaintFlow:
    return TaintFlow(
        source=TaintSource(node_id="n1", label="request.args", source_type="http_param"),
        sink=TaintSink(node_id="n5", label="cursor.execute(", sink_type="sql_exec"),
        path=["n1", "n2", "n3", "n4", "n5"],
        vulnerability_class=VulnerabilityClass.SQL_INJECTION,
    )
