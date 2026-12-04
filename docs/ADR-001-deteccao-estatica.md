# ADR 001: Uso de Expressões Regulares (Regex) e Análise de Entropia para Detecção de Segredos

## Status
Aceito

## Contexto
Ferramentas de análise estática de segurança (SAST) precisam identificar credenciais expostas (chaves de API, tokens, senhas hardcoded) sem executar o código-fonte analisado, evitando riscos de execução de código malicioso.

## Decisão
Implementar um motor híbrido em Python utilizando:
1. **Assinaturas baseadas em Regex (Expressões Regulares):** Para identificar padrões conhecidos de provedores (ex: chaves AWS `AKIA...`, tokens GitHub `ghp_...`, chaves privadas RSA).
2. **Listas de exclusão (Ignore lists):** Ignorar diretórios binários ou de dependências (`venv`, `.git`, `node_modules`) para otimizar performance e evitar falsos positivos.

## Consequências
- **Positivas:** Execução rápida, zero dependências externas para o núcleo de análise e alta precisão para formatos de chaves padronizados.
- **Negativas / Limitações:** Expressões regulares isoladas podem gerar falsos positivos em strings aleatórias ou falhar em senhas customizadas sem prefixo padrão (mitigação futura: adicionar cálculo de Entropia de Shannon).