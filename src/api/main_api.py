from fastapi import FastAPI, HTTPException
from src.scanner.engine import scan_directory
from src.database.db import get_connection, init_db, save_scan_results

app = FastAPI(title="PySecAudit API", version="1.0.0")


@app.get("/health")
def health_check():
    """Avisa se o site/API está funcionando."""
    return {"status": "online"}


@app.post("/scans")
def run_scan(target_directory: str = "samples"):
    """Roda o scanner em uma pasta e salva no banco."""
    try:
        findings = scan_directory(target_directory)
    except FileNotFoundError:
        raise HTTPException(status_code=404, detail="Pasta não encontrada.")

    scan_id = save_scan_results(target_directory, findings)
    return {"scan_id": scan_id, "total_findings": len(findings), "findings": findings}


@app.get("/scans")
def list_scans():
    """Mostra a lista de todas as auditorias salvas no banco."""
    init_db()
    with get_connection() as conn:
        rows = conn.execute("SELECT id, target_directory, scan_date, total_findings FROM scans").fetchall()
    return [{"id": r[0], "pasta": r[1], "data": r[2], "falhas": r[3]} for r in rows]