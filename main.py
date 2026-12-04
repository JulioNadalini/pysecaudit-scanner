import sys
from src.scanner.engine import scan_directory
from src.database.db import save_scan_results


def main():
    target = sys.argv[1] if len(sys.argv) > 1 else "samples"

    print(f"\n🔍 Iniciando auditoria de segurança em: '{target}'...\n")
    findings = scan_directory(target)

    scan_id = save_scan_results(target, findings)

    if not findings:
        print(f"✅ Nenhuma vulnerabilidade encontrada! (Auditoria #{scan_id} salva no banco)")
        return

    print(f"⚠️  Foram encontradas {len(findings)} vulnerabilidades (Auditoria #{scan_id} salva no banco):\n")
    for item in findings:
        print(f"[{item['severity']}] {item['rule_id']} - {item['rule_name']} ({item['cwe']})")
        print(f"   Arquivo: {item['file']} (Linha {item['line']})")
        print(f"   Trecho:  {item['snippet']}")
        print("-" * 60)


if __name__ == "__main__":
    main()