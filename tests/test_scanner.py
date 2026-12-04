import sqlite3
from pathlib import Path
from src.scanner.engine import scan_file, scan_directory
from src.database.db import save_scan_results


def test_detects_aws_and_stripe_keys(tmp_path: Path):
    """Garante que o motor detecta credenciais AWS e Stripe embutidas."""
    bad_file = tmp_path / "leaky.py"
    bad_file.write_text(
        'AWS_KEY = "AKIAIOSFODNN7EXAMPLE"\n'
        'STRIPE_KEY = "sk_live_51H8x92FakeKeyForTestingPurposes00"\n',
        encoding="utf-8",
    )

    findings = scan_file(bad_file)
    rule_ids = [f["rule_id"] for f in findings]

    assert "SEC-001" in rule_ids
    assert "SEC-002" in rule_ids


def test_ignores_safe_environment_variables(tmp_path: Path):
    """Garante que o uso correto de os.getenv não gera falsos positivos."""
    safe_file = tmp_path / "clean.py"
    safe_file.write_text(
        'import os\n'
        'API_KEY = os.getenv("STRIPE_API_KEY")\n'
        'DB_PASS = os.environ.get("DB_PASSWORD")\n',
        encoding="utf-8",
    )

    findings = scan_file(safe_file)
    assert len(findings) == 0


def test_database_persistence(tmp_path: Path):
    """Valida se a auditoria e suas falhas são gravadas corretamente no SQLite."""
    test_db = tmp_path / "test_audit.db"
    sample_findings = [
        {
            "rule_id": "SEC-001",
            "rule_name": "AWS Access Key ID",
            "severity": "HIGH",
            "cwe": "CWE-798",
            "file": "app.py",
            "line": 10,
            "snippet": 'AWS_KEY = "AKIAIOSFODNN7EXAMPLE"',
        }
    ]

    scan_id = save_scan_results("projeto_teste", sample_findings, db_path=test_db)
    assert scan_id == 1

    with sqlite3.connect(test_db) as conn:
        scan_row = conn.execute("SELECT target_directory, total_findings FROM scans WHERE id = ?", (scan_id,)).fetchone()
        finding_row = conn.execute("SELECT rule_id, line_number FROM findings WHERE scan_id = ?", (scan_id,)).fetchone()

    assert scan_row == ("projeto_teste", 1)
    assert finding_row == ("SEC-001", 10)