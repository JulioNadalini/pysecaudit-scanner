import re

# Dicionário de regras baseadas no OWASP / CWE-798 (Use of Hard-coded Credentials)
SECURITY_RULES = [
    {
        "id": "SEC-001",
        "name": "AWS Access Key ID",
        "severity": "HIGH",
        "cwe": "CWE-798",
        "pattern": re.compile(r"AKIA[0-9A-Z]{16}"),
        "description": "Chave de acesso da AWS exposta no código-fonte."
    },
    {
        "id": "SEC-002",
        "name": "Stripe Live Secret Key",
        "severity": "CRITICAL",
        "cwe": "CWE-798",
        "pattern": re.compile(r"sk_live_[0-9a-zA-Z]{24,}"),
        "description": "Chave secreta de produção da Stripe exposta."
    },
    {
        "id": "SEC-003",
        "name": "Hardcoded Database Credentials",
        "severity": "HIGH",
        "cwe": "CWE-259",
        "pattern": re.compile(r"(postgresql|mysql|mongodb):\/\/[^:]+:[^@]+@"),
        "description": "URL de banco de dados com usuário e senha embutidos."
    },
    {
        "id": "SEC-004",
        "name": "Generic Hardcoded Password/Secret",
        "severity": "MEDIUM",
        "cwe": "CWE-259",
        "pattern": re.compile(r"(?i)(password|passwd|secret|api_key)\s*=\s*['\"][^'\"]{8,}['\"]"),
        "description": "Possível senha ou chave de API atribuída diretamente a uma variável."
    }
]

# Pastas e extensões que o scanner deve ignorar
IGNORED_DIRS = {".git", "venv", "__pycache__", "node_modules", ".idea", ".vscode"}
IGNORED_EXTENSIONS = {".png", ".jpg", ".jpeg", ".gif", ".pdf", ".exe", ".sqlite", ".db"}