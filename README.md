# Header Checker

Verificador de cabeçalhos de segurança HTTP em Python. Informe uma URL e o script mostra quais cabeçalhos importantes estão presentes ou ausentes na resposta do servidor, com a severidade de cada ausência e uma pontuação final.

## Cabeçalhos verificados

| Cabeçalho | Severidade se ausente |
| --- | --- |
| Content-Security-Policy | Alta |
| Strict-Transport-Security | Alta |
| X-Frame-Options | Média |
| X-Content-Type-Options | Média |
| Referrer-Policy | Baixa |
| Permissions-Policy | Baixa |

Além de verificar a presença, o script valida o valor: CSP muito permissivo (`*` ou `unsafe-inline`), HSTS com `max-age` menor que 1 ano, `X-Frame-Options` diferente de `DENY`/`SAMEORIGIN` e `X-Content-Type-Options` diferente de `nosniff` são marcados como **FRACO**.

## Como instalar

```bash
git clone https://github.com/BrunoCoelho-dev/header-checker.git
cd header-checker
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
```

## Como usar

```bash
# Uma URL
python checker.py https://exemplo.com

# Várias URLs de um arquivo (uma por linha)
python checker.py --file urls.txt

# Salvar o resultado em JSON
python checker.py https://exemplo.com --json resultado.json
python checker.py --file urls.txt --json resultado.json
```

## Exemplo de saída

```
Verificando https://github.com (status 200)
[FRACO] Content-Security-Policy - valor muito permissivo (usa * ou 'unsafe-inline')
[OK] Strict-Transport-Security
[OK] X-Frame-Options
[OK] X-Content-Type-Options
[OK] Referrer-Policy
[AUSENTE] Permissions-Policy (severidade Baixa) - Sem ele, o navegador não restringe recursos como camera e microfone.

Pontuação: 4/6 cabeçalhos OK
```

Se o servidor não responder com status 200, o script avisa que os cabeçalhos lidos podem ser de uma página de bloqueio ou erro e não são confiáveis. Se não conseguir conectar, mostra o erro sem quebrar.

## Por que esses cabeçalhos importam

A ausência deles pode facilitar ataques como clickjacking, XSS e downgrade de conexão. Este projeto faz só a verificação inicial, uma das primeiras etapas de um teste de segurança em aplicações web.

## Aviso de uso

Use apenas em ambientes autorizados, como laboratórios de estudo. Não use contra sistemas de terceiros sem permissão.

## Autor

Bruno Moraes, em busca da primeira oportunidade em segurança ofensiva.
