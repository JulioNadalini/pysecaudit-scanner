import os
from pathlib import Path
from src.scanner.rules import SECURITY_RULES, IGNORED_DIRS, IGNORED_EXTENSIONS


def scan_file(file_path: Path) -> list[dict]:
    """Lê um único arquivo linha por linha e verifica se alguma regra foi violada."""
    findings = []

    try:
        with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
            for line_number, line_content in enumerate(f, start=1):
                for rule in SECURITY_RULES:
                    if rule["pattern"].search(line_content):
                        findings.append({
                            "rule_id": rule["id"],
                            "rule_name": rule["name"],
                            "severity": rule["severity"],
                            "cwe": rule["cwe"],
                            "file": str(file_path),
                            "line": line_number,
                            "snippet": line_content.strip(),
                            "description": rule["description"]
                        })
    except Exception as e:
        print(f"[AVISO] Não foi possível ler {file_path}: {e}")

    return findings


def scan_directory(target_dir: str) -> list[dict]:
    """Percorre recursivamente um diretório ignorando pastas irrelevantes."""
    all_findings = []
    root_path = Path(target_dir)

    if not root_path.exists():
        raise FileNotFoundError(f"O diretório '{target_dir}' não foi encontrado.")

    for current_root, dirs, files in os.walk(root_path):
        # Remove pastas ignoradas da busca (modifica a lista in-place)
        dirs[:] = [d for d in dirs if d not in IGNORED_DIRS]

        for file_name in files:
            file_path = Path(current_root) / file_name

            if file_path.suffix.lower() in IGNORED_EXTENSIONS:
                continue

            file_findings = scan_file(file_path)
            all_findings.extend(file_findings)

    return all_findings