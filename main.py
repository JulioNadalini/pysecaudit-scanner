import sys
from src.scanner.engine import scan_directory


def main():
    # Se nenhum diretório for passado, analisa a pasta 'samples' por padrão
    target = sys.argv[1] if len(sys.argv) > 1 else "samples"

    print(f"\n🔍 Iniciando auditoria de segurança em: '{target}'...\n")
    findings = scan_directory(target)

    if not findings:
        print("✅ Nenhuma vulnerabilidade encontrada!")
        return

    print(f"⚠️  Foram encontradas {len(findings)} vulnerabilidades:\n")
    for item in findings:
        print(f"[{item['severity']}] {item['rule_id']} - {item['rule_name']} ({item['cwe']})")
        print(f"   Arquivo: {item['file']} (Linha {item['line']})")
        print(f"   Trecho:  {item['snippet']}")
        print("-" * 60)


if __name__ == "__main__":
    main()