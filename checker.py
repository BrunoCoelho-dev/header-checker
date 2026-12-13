#!/usr/bin/env python3
"""Header Checker v2.0 - verifica cabecalhos de seguranca HTTP.

Uso:
    python checker.py https://exemplo.com
    python checker.py https://exemplo.com --json resultado.json
    python checker.py --file urls.txt --json resultado.json

Use apenas em ambientes autorizados, como laboratorios de estudo.
Nao use contra sistemas de terceiros sem permissao.
"""
import argparse
import json
import sys

import requests

# Severidade: o que acontece se o cabecalho estiver ausente
HEADERS = {
    "Content-Security-Policy": {
        "severity": "Alta",
        "risk": "Sem CSP, o site fica mais exposto a XSS e injecao de conteudo.",
        "validate": lambda v: ("FRACO", "valor muito permissivo (usa * ou 'unsafe-inline')")
        if ("*" in v or "unsafe-inline" in v) else ("OK", ""),
    },
    "Strict-Transport-Security": {
        "severity": "Alta",
        "risk": "Sem HSTS, um atacante pode forcar a conexao para HTTP (downgrade).",
        "validate": lambda v: ("FRACO", "max-age menor que 1 ano (31536000)")
        if "max-age=" in v and int(v.split("max-age=")[1].split(";")[0]) < 31536000
        else ("OK", ""),
    },
    "X-Frame-Options": {
        "severity": "Media",
        "risk": "Sem ele, o site pode ser embutido em iframe (clickjacking).",
        "validate": lambda v: ("OK", "") if v.strip().upper() in ("DENY", "SAMEORIGIN")
        else ("FRACO", "valor esperado: DENY ou SAMEORIGIN"),
    },
    "X-Content-Type-Options": {
        "severity": "Media",
        "risk": "Sem ele, o navegador pode interpretar arquivos de forma errada (MIME sniffing).",
        "validate": lambda v: ("OK", "") if v.strip().lower() == "nosniff"
        else ("FRACO", "valor esperado: nosniff"),
    },
    "Referrer-Policy": {
        "severity": "Baixa",
        "risk": "Sem ele, o navegador pode vazar a URL de origem para sites externos.",
        "validate": lambda v: ("OK", ""),
    },
    "Permissions-Policy": {
        "severity": "Baixa",
        "risk": "Sem ele, o navegador nao restringe recursos como camera e microfone.",
        "validate": lambda v: ("OK", ""),
    },
}


def normalize_url(url):
    if not url.startswith(("http://", "https://")):
        return "https://" + url
    return url


def check(url):
    url = normalize_url(url)
    result = {"url": url, "status": None, "headers": {}, "score": 0, "total": len(HEADERS)}
    try:
        resp = requests.get(url, timeout=10, headers={"User-Agent": "HeaderChecker/2.0"})
    except requests.RequestException as e:
        result["error"] = f"Nao foi possivel conectar: {e}"
        return result

    result["status"] = resp.status_code
    if resp.status_code != 200:
        result["warning"] = ("o servidor nao respondeu com 200. Os cabecalhos abaixo "
                             "podem ser de uma pagina de bloqueio ou erro e nao sao confiaveis.")

    for name, info in HEADERS.items():
        if name in resp.headers:
            status, detail = info["validate"](resp.headers[name])
            result["headers"][name] = {
                "present": True, "status": status,
                "severity": info["severity"], "value": resp.headers[name],
                "detail": detail,
            }
            if status == "OK":
                result["score"] += 1
        else:
            result["headers"][name] = {
                "present": False, "status": "AUSENTE",
                "severity": info["severity"], "risk": info["risk"],
            }
    return result


def print_result(result):
    print(f"Verificando {result['url']}", end="")
    if result.get("status"):
        print(f" (status {result['status']})")
    else:
        print()
    if result.get("error"):
        print(f"ERRO: {result['error']}\n")
        return
    if result.get("warning"):
        print(f"Aviso: {result['warning']}\n")

    for name, h in result["headers"].items():
        if h["present"]:
            line = f"[{h['status']}] {name}"
            if h.get("detail"):
                line += f" - {h['detail']}"
            print(line)
        else:
            print(f"[AUSENTE] {name} (severidade {h['severity']}) - {h['risk']}")
    print(f"\nPontuacao: {result['score']}/{result['total']} cabecalhos OK\n")


def main():
    parser = argparse.ArgumentParser(description="Verifica cabecalhos de seguranca HTTP.")
    parser.add_argument("url", nargs="?", help="URL para verificar")
    parser.add_argument("--file", help="Arquivo com uma URL por linha")
    parser.add_argument("--json", dest="json_out", help="Salvar o resultado em JSON")
    args = parser.parse_args()

    urls = []
    if args.file:
        try:
            with open(args.file) as f:
                urls = [l.strip() for l in f if l.strip() and not l.startswith("#")]
        except FileNotFoundError:
            print(f"Arquivo nao encontrado: {args.file}")
            sys.exit(1)
    if args.url:
        urls.append(args.url)
    if not urls:
        parser.print_help()
        sys.exit(1)

    results = [check(u) for u in urls]
    for r in results:
        print_result(r)

    if args.json_out:
        with open(args.json_out, "w") as f:
            json.dump(results if len(results) > 1 else results[0], f, indent=2, ensure_ascii=False)
        print(f"Resultado salvo em {args.json_out}")


if __name__ == "__main__":
    main()
