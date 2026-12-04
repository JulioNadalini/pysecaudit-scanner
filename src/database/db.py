import sqlite3
from datetime import datetime, timezone
from pathlib import Path

DB_PATH = Path("pysecaudit.db")


def get_connection(db_path: Path = DB_PATH) -> sqlite3.Connection:
    """Abre conexão com o SQLite e ativa suporte a chaves estrangeiras."""
    conn = sqlite3.connect(db_path)
    conn.execute("PRAGMA foreign_keys = ON;")
    return conn


def init_db(db_path: Path = DB_PATH) -> None:
    """Cria as tabelas de auditoria caso ainda não existam."""
    with get_connection(db_path) as conn:
        cursor = conn.cursor()

        cursor.execute("""
            CREATE TABLE IF NOT EXISTS scans (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                target_directory TEXT NOT NULL,
                scan_date TEXT NOT NULL,
                total_findings INTEGER NOT NULL
            );
        """)

        cursor.execute("""
            CREATE TABLE IF NOT EXISTS findings (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                scan_id INTEGER NOT NULL,
                rule_id TEXT NOT NULL,
                rule_name TEXT NOT NULL,
                severity TEXT NOT NULL,
                cwe TEXT NOT NULL,
                file_path TEXT NOT NULL,
                line_number INTEGER NOT NULL,
                snippet TEXT NOT NULL,
                FOREIGN KEY (scan_id) REFERENCES scans (id) ON DELETE CASCADE
            );
        """)
        conn.commit()


def save_scan_results(target_directory: str, findings: list[dict], db_path: Path = DB_PATH) -> int:
    """Salva uma varredura e todas as suas vulnerabilidades em uma única transação."""
    init_db(db_path)
    scan_date = datetime.now(timezone.utc).isoformat()

    with get_connection(db_path) as conn:
        cursor = conn.cursor()

        cursor.execute(
            """
            INSERT INTO scans (target_directory, scan_date, total_findings)
            VALUES (?, ?, ?)
            """,
            (target_directory, scan_date, len(findings)),
        )
        scan_id = cursor.lastrowid

        for item in findings:
            cursor.execute(
                """
                INSERT INTO findings (
                    scan_id, rule_id, rule_name, severity, cwe, file_path, line_number, snippet
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    scan_id,
                    item["rule_id"],
                    item["rule_name"],
                    item["severity"],
                    item["cwe"],
                    item["file"],
                    item["line"],
                    item["snippet"],
                ),
            )

        conn.commit()
        return scan_id