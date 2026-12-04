# Arquivo de exemplo simulando vazamento de credenciais
DATABASE_URL = "postgresql://admin:SuperSecretPass123@localhost:5432/prod_db"
AWS_ACCESS_KEY_ID = "AKIAIOSFODNN7EXAMPLE"
STRIPE_API_KEY = "sk_live_51H8x92FakeKeyForTestingPurposes00"

def conectar():
    print("Conectando ao sistema...")