from __future__ import annotations
import argparse
import json
import os
from .db import init_db
from .investigation import investigate
from .ai import ask


def main() -> int:
    parser = argparse.ArgumentParser(prog="cti")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("init-db")
    ioc = sub.add_parser("analyze"); ioc.add_argument("indicator")
    ai = sub.add_parser("ask"); ai.add_argument("question"); ai.add_argument("--investigation-id", type=int)
    nw = sub.add_parser("news", help="Busca menções a um nome em feeds de notícia")
    nw.add_argument("term"); nw.add_argument("--days", type=int, default=7)
    sub.add_parser("news-watch", help="Coleta todos os termos monitorados (para agendar)")
    posture = sub.add_parser("posture", help="Analisa a postura externa de um domínio")
    posture.add_argument("domain")
    sub.add_parser("posture-watch", help="Analisa todos os domínios de postura cadastrados")
    sfs = sub.add_parser("spiderfoot-scan", help="Inicia um escaneamento no SpiderFoot externo (perfil passivo por padrão)")
    sfs.add_argument("alvo", help="Domínio a escanear")
    sfs.add_argument("--perfil", choices=["passivo", "ativo"], default="passivo")
    sfs.add_argument("--marca", help="Nome monitorado associado (padrão: primeiro rótulo do domínio)")
    sfs.add_argument("--nome", help="Nome do escaneamento no SpiderFoot")
    sfs.add_argument("--confirmar-ativo", action="store_true", dest="confirmar_ativo",
                     help="Confirma o perfil ativo (exige também a senha administrativa do cofre)")
    sfi = sub.add_parser("spiderfoot-import", help="Importa os achados de um escaneamento do SpiderFoot")
    sfi.add_argument("scan_id")
    sfi.add_argument("--marca", help="Nome monitorado que receberá os domínios parecidos")
    sfi.add_argument("--parcial", action="store_true", help="Importa mesmo com o escaneamento em andamento")
    ua = sub.add_parser("user-add", help="Cria um usuário do CTI (--admin: administrador; alternativa ao assistente de primeiro acesso do painel)")
    ua.add_argument("usuario")
    ua.add_argument("--admin", action="store_true", help="Papel admin (padrão: analista)")
    ua.add_argument("--password-stdin", action="store_true", dest="password_stdin",
                    help="Lê a senha da entrada padrão (automação); sem a opção, a senha é pedida sem eco")
    us = sub.add_parser("user-status", help="Mostra quantos usuários existem e se o primeiro acesso (criar o administrador) está pendente")
    us.add_argument("--json", action="store_true", dest="as_json")
    doctor = sub.add_parser("doctor", help="Valida configuração, arquivos, dependências e portas")
    doctor.add_argument("--json", action="store_true", dest="as_json")
    doctor.add_argument("--no-port-check", action="store_true")
    status = sub.add_parser("status", help="Mostra o estado local da API e dos dashboards")
    status.add_argument("--json", action="store_true", dest="as_json")
    # v2.4.0 — banco de dados (Elasticsearch 8.x / OpenSearch 2.x)
    for name, helptext in (("storage-status", "Mostra o backend, a fila do outbox e a saúde/índices do cluster"),
                           ("storage-init", "Cria modelos de índice, ILM/ISM e aliases no Elasticsearch/OpenSearch"),
                           ("storage-flush", "Envia ao cluster a fila de sincronização (outbox)")):
        sp = sub.add_parser(name, help=helptext)
        sp.add_argument("--to", choices=["elasticsearch", "opensearch"], help="Cluster de destino (padrão: CTI_STORAGE_BACKEND/CTI_ES_FLAVOR)")
        sp.add_argument("--json", action="store_true", dest="as_json")
        sp.add_argument("--vault-password-stdin", action="store_true", dest="vault_stdin", help="Lê a senha do cofre da entrada padrão")
        sp.add_argument("--sem-cofre", action="store_true", dest="no_vault", help="Não abre o cofre (cluster sem autenticação)")
    sm = sub.add_parser("storage-migrate", help="Migra os dados de inteligência do SQLite para o Elasticsearch/OpenSearch (idempotente)")
    sm.add_argument("--from", dest="src", choices=["sqlite"], default="sqlite")
    sm.add_argument("--to", choices=["elasticsearch", "opensearch"], default=None)
    sm.add_argument("--dry-run", action="store_true", dest="dry_run", help="Só planeja: contagens por tipo, nada é enviado")
    sm.add_argument("--batch", type=int, default=500, help="Linhas por lote do _bulk (10–5000)")
    sm.add_argument("--reset", action="store_true", help="Recomeça do zero (reenvia tudo; idempotente)")
    sm.add_argument("--tables", help="Tabelas/tipos separados por vírgula (padrão: todas)")
    sm.add_argument("--sample", type=int, default=10, help="Amostras por tabela na verificação por checksum")
    sm.add_argument("--json", action="store_true", dest="as_json")
    sm.add_argument("--vault-password-stdin", action="store_true", dest="vault_stdin")
    sm.add_argument("--sem-cofre", action="store_true", dest="no_vault")
    # v2.4.0 (etapa 4) — ferramentas ProjectDiscovery (só estado local; nada é executado contra alvos)
    pds = sub.add_parser("pd-status", help="Mostra estado, caminho e versão das ferramentas ProjectDiscovery (inclui tlsx, uncover, asnmap, vulnx, notify)")
    pds.add_argument("--json", action="store_true", dest="as_json")
    pds.add_argument("--versao", action="store_true", dest="with_version", help="Executa '<ferramenta> -version' (local, sem contatar alvos)")
    # v2.4.2 — apagar só o que foi pesquisado (substitui o script avulso limpar_pesquisas.py)
    cl = sub.add_parser("cleanup", help="Apaga só o que foi pesquisado/coletado; mantém usuários, cofre, configurações e listas")
    cl.add_argument("--simular", action="store_true", help="Mostra o que seria apagado, sem apagar nada")
    cl.add_argument("--incluir-grafo", action="store_true", dest="grafo", help="Apaga também o grafo de conhecimento")
    cl.add_argument("--incluir-takedown", action="store_true", dest="takedown", help="Apaga também os casos de takedown")
    cl.add_argument("--incluir-fila", action="store_true", dest="fila", help="Apaga também a fila de envio ao Falcon/Wazuh")
    mitre = cl.add_mutually_exclusive_group()
    mitre.add_argument("--manter-mitre", action="store_true", dest="manter_mitre", default=True,
                       help="Com --incluir-grafo, mantém a referência MITRE ATT&CK (padrão)")
    mitre.add_argument("--sem-mitre", action="store_false", dest="manter_mitre",
                       help="Com --incluir-grafo, apaga também a referência MITRE ATT&CK (recarregue com “Importar MITRE ATT&CK”)")
    cl.add_argument("--sem-backup", action="store_true", dest="sem_backup", help="Não faz a cópia de segurança antes de apagar")
    cl.add_argument("--sim", action="store_true", help="Não pede a confirmação (automação)")
    cl.add_argument("--json", action="store_true", dest="as_json")
    cl.add_argument("--vault-password-stdin", action="store_true", dest="vault_stdin",
                    help="Elasticsearch/OpenSearch: lê a senha do cofre da entrada padrão")
    cl.add_argument("--sem-cofre", action="store_true", dest="no_vault", help="Elasticsearch/OpenSearch: não abre o cofre")
    args = parser.parse_args()
    if args.command == "cleanup":
        return _cleanup(args)
    if args.command == "init-db":
        print(init_db())
    elif args.command == "analyze":
        print(json.dumps(investigate(args.indicator), ensure_ascii=False, indent=2))
    elif args.command == "ask":
        print(json.dumps(ask(args.question, args.investigation_id), ensure_ascii=False, indent=2))
    elif args.command == "news":
        from .news import collect
        print(json.dumps(collect(args.term, args.days), ensure_ascii=False, indent=2))
    elif args.command == "news-watch":
        from .news import run_watchlist
        print(json.dumps(run_watchlist(), ensure_ascii=False, indent=2))
    elif args.command == "posture":
        from .external_posture import scan_domain
        print(json.dumps(scan_domain(args.domain), ensure_ascii=False, indent=2))
    elif args.command == "posture-watch":
        from .external_posture import run_watchlist
        print(json.dumps(run_watchlist(), ensure_ascii=False, indent=2))
    elif args.command in {"spiderfoot-scan", "spiderfoot-import"}:
        return _spiderfoot(args)
    elif args.command == "user-add":
        return _user_add(args)
    elif args.command == "user-status":
        from . import auth
        st = auth.user_status() | {"auth_enabled": auth.enabled()}
        if args.as_json:
            print(json.dumps(st, ensure_ascii=False))
        elif st["needs_bootstrap"]:
            port = os.getenv("CTI_API_PORT", "8091")
            print(f"Nenhum usuário cadastrado. Primeiro acesso ao EASY CTI: abra http://127.0.0.1:{port}/ — "
                  "o próprio dashboard vai pedir para criar o usuário administrador e a senha.")
        else:
            print(f"{st['users']} usuário(s) cadastrado(s); {st['active_admins']} administrador(es) ativo(s).")
        return 0
    elif args.command.startswith("storage-"):
        return _storage(args)
    elif args.command == "doctor":
        from .runtime import doctor_report, print_report
        report = doctor_report(check_ports=not args.no_port_check)
        print_report(report, as_json=args.as_json)
        return 0 if report["ok"] else 2
    elif args.command == "pd-status":
        from . import pdtools
        st = pdtools.status()
        for tool, x in st.items():
            if args.with_version and x["installed"]:
                try:
                    x["version"] = pdtools.version(tool)["version"]
                except (pdtools.ToolMissing, pdtools.ToolError) as exc:
                    x["version_error"] = str(exc)[:200]
        if args.as_json:
            print(json.dumps(st, ensure_ascii=False, indent=2))
        else:
            for tool, x in st.items():
                state = "instalado" if x["installed"] else ("desativado" if not x["enabled"] else "não encontrado")
                print(f"{tool:10} {state:15} {x.get('version') or ''} {x['path'] or ''}".rstrip())
        return 0
    elif args.command == "status":
        from .runtime import service_status, print_report
        report = service_status()
        print_report(report, as_json=args.as_json)
        return 0 if report["ok"] else 1
    return 0


def _open_vault(args) -> bool:
    import getpass
    import sys
    from . import vault
    if getattr(args, "no_vault", False) or not vault.is_initialized():
        return True
    pw = sys.stdin.readline().rstrip("\r\n") if args.vault_stdin else getpass.getpass("Senha do cofre (credenciais do Elasticsearch/OpenSearch): ")
    try:
        vault.login(pw)
        return True
    except (ValueError, PermissionError):
        print("Senha do cofre inválida.")
        return False


def _storage(args) -> int:
    import os
    from .storage import elasticsearch as es
    from .storage.es_client import StorageError, redact
    if getattr(args, "to", None):
        os.environ["CTI_ES_FLAVOR"] = args.to
    if not _open_vault(args):
        return 2

    def show(obj):
        print(json.dumps(obj, ensure_ascii=False, indent=2, default=str))
    try:
        if args.command == "storage-status":
            st = es.status(probe=True)
            if args.as_json:
                show(st)
            else:
                cl = st.get("cluster") or {}
                print(f"Backend atual: {st['backend_label']} · destino: {st['target_label']} ({st['config']['url']})")
                if st.get("tls_warning"):
                    print(st["tls_warning"])
                print(f"Credenciais: {st['credentials']['message']}")
                if st.get("reachable"):
                    print(f"Cluster: {cl.get('name')} · versão {cl.get('version')} · saúde {str(cl.get('health')).upper()} · "
                          f"{len(st.get('indices') or [])} índice(s) · {st.get('documents', 0)} documento(s)")
                else:
                    print(f"Cluster inacessível: {(st.get('error') or {}).get('message') or st.get('url_error')}")
                print(f"Fila do outbox: {st['local']['pending']} · recusados: {st['local']['deadletter']}")
                if st.get("migration_recommended"):
                    print("Migração recomendada: python -m cti storage-migrate --from sqlite --to elasticsearch --dry-run")
            return 0
        if args.command == "storage-init":
            rep = es.init()
            if args.as_json:
                show(rep)
            else:
                print(f"{rep['cluster']['distribution']} {rep['cluster']['version']} ({rep['cluster']['health']}). "
                      f"Políticas: {', '.join(p['name'] for p in rep['policies'])}. Modelos: {len(rep['templates'])}. "
                      f"Índices criados: {len(rep['created'])}; existentes: {len(rep['existing'])}.")
                for w in rep["warnings"]:
                    print("Aviso:", w)
            return 0
        if args.command == "storage-flush":
            show(es.flush())
            return 0
        only = [x.strip() for x in (args.tables or "").split(",") if x.strip()] or None
        if args.dry_run:
            plan = es.migration_plan(args.to, only)
            if args.as_json:
                show(plan)
            else:
                print(f"ENSAIO (nada será enviado) — destino {plan['target']}:")
                for r in plan["tables"]:
                    print(f"  {r['table']:<26} {r['rows']:>8} linha(s) · pendentes {r['pending']:>8} · fora da retenção {r['outside_retention']:>6} → {r['index']}")
                print(f"Total: {plan['rows']} linha(s); pendentes: {plan['pending']}. Ficam só no SQLite: {', '.join(plan['local_only'][:8])}…")
                if not plan.get("reachable"):
                    print(f"Atenção: cluster inacessível agora ({(plan.get('error') or {}).get('message')}).")
            return 0

        def prog(res):
            if not args.as_json:
                print(f"  {res['table']:<26} {res['indexed']:>8} indexado(s) · {res['newer']} já mais novo(s) · "
                      f"{res['skipped']} fora da retenção · {res['errors']} erro(s)")
        res = es.migrate(args.to, batch=args.batch, only=only, reset=args.reset, verify_sample=args.sample, progress=prog)
        if args.as_json:
            show(res)
        else:
            print("Verificação (contagem + checksums de amostra):")
            for v in res["verification"]:
                print(f"  {'OK ' if v['ok'] else 'DIVERGENTE'} {v['table']:<26} esperado {v['expected']} · no cluster {v['documents']} · "
                      f"amostras {v['sampled']} · divergências {len(v['mismatches'])}")
            print("Migração concluída." if res["ok"] else "Migração concluída com divergências — rode de novo (é idempotente) e confira os erros.")
            print("Nenhum dado foi apagado do SQLite.")
        return 0 if res["ok"] else 7
    except StorageError as exc:
        print(f"Falha no banco de dados: {redact(exc)}")
        return 6
    except RuntimeError as exc:
        print(f"Não executado: {exc}")
        return 4


def _cleanup(args) -> int:
    from . import cleanup
    from .storage import is_cluster
    cats = list(cleanup.DEFAULT_IDS) + [c for c, on in (("grafo", args.grafo), ("takedown", args.takedown), ("fila", args.fila)) if on]
    keep = bool(args.manter_mitre)
    if is_cluster() and not args.simular and not _open_vault(args):
        return 2
    plan = cleanup.preview(cats, keep_mitre=keep)
    if args.as_json and args.simular:
        print(json.dumps(plan, ensure_ascii=False, indent=2, default=str))
        return 0
    if not args.as_json:
        print(f"Banco: {cleanup.db_path()}\n")
        for c in plan["categories"]:
            if c["selected"]:
                print(f"  {c['label'][:58]:<58} {c['count']:>8} registro(s)")
        print(f"\n  {'TOTAL':<58} {plan['total']:>8}")
        print(f"\nMantidos: {cleanup.KEPT_TEXT}.")
        if not args.grafo:
            print("Grafo de conhecimento mantido (use --incluir-grafo para apagar).")
        elif keep:
            g = next(c for c in plan["categories"] if c["id"] == "grafo")
            print(f"Referência MITRE ATT&CK mantida ({g.get('mitre_kept', 0)} registro(s)); use --sem-mitre para apagar também.")
        st = plan.get("storage")
        if st and st.get("indices"):
            print("Índices no cluster: " + ", ".join(f"{k}={v}" for k, v in st["indices"].items()))
        if plan["running_jobs"]:
            print("Atenção — em andamento: " + "; ".join(plan["running_jobs"]))
    if args.simular:
        print("\nSimulação: nada foi apagado.")
        return 0
    if plan["total"] == 0:
        print("\nNada para apagar." if not args.as_json else json.dumps({"ok": True, "total": 0}))
        return 0
    if not args.sim:
        try:
            resp = input(f"\nDigite {cleanup.CONFIRM_WORD} para confirmar: ").strip()
        except EOFError:
            resp = ""
        if resp != cleanup.CONFIRM_WORD:
            print("Cancelado. Nada foi apagado.")
            return 1
    try:
        res = cleanup.run(cats, keep_mitre=keep, make_backup=not args.sem_backup, actor="CLI", ip="local")
    except cleanup.CleanupBusy as exc:
        print(f"Não executado: {exc}")
        return 4
    if args.as_json:
        print(json.dumps(res, ensure_ascii=False, indent=2, default=str))
        return 0
    if res["backup"]:
        print(f"\nBackup salvo em: {res['backup']}")
    print(f"Pronto: {res['total']} registro(s) apagado(s).")
    st = res.get("storage")
    if st:
        if st.get("indices"):
            print("Documentos apagados no cluster: " + ", ".join(f"{k}={v}" for k, v in st["indices"].items()))
        if st.get("errors"):
            print("Cluster: " + " | ".join(st["errors"][:3]) + " — as exclusões ficaram na fila do outbox (Sincronizar agora).")
    return 0


def _user_add(args) -> int:
    import getpass
    import sys
    from . import auth
    if args.password_stdin:
        password = sys.stdin.readline().rstrip("\r\n")
    else:
        password = getpass.getpass(f"Senha para {args.usuario} (mínimo {auth.MIN_PASSWORD} caracteres): ")
        if getpass.getpass("Repita a senha: ") != password:
            print("As senhas não conferem."); return 2
    try:
        user = auth.create_user(args.usuario, password, "admin" if args.admin else "analista", actor="CLI")
    except ValueError as exc:
        print(f"Não foi possível criar o usuário: {exc}"); return 2
    print(f"Usuário {user['username']} criado com papel {user['role']}.")
    return 0


def _spiderfoot(args) -> int:
    from . import spiderfoot as sf
    try:
        if args.command == "spiderfoot-scan":
            admin_ok = False
            if args.perfil == "ativo" and args.confirmar_ativo:
                import getpass
                from . import vault
                try:
                    vault.login(getpass.getpass("Senha administrativa do cofre (confirmação do perfil ativo): "))
                    admin_ok = True
                except (ValueError, PermissionError):
                    print("Senha administrativa inválida; perfil ativo não confirmado.")
            result = sf.start_scan(args.alvo, args.perfil, name=args.nome, term=args.marca,
                                   confirm_active=args.confirmar_ativo, admin_ok=admin_ok)
        else:
            result = sf.import_scan(args.scan_id, args.marca, args.parcial)
            result.pop("lookalikes", None)
    except sf.SpiderFootForbidden as exc:
        print(f"Bloqueado: {exc}"); return 3
    except (sf.SpiderFootDisabled, sf.SpiderFootConflict) as exc:
        print(f"Não executado: {exc}"); return 4
    except LookupError as exc:
        print(f"Não encontrado: {exc}"); return 5
    except ValueError as exc:
        print(f"Entrada inválida: {exc}"); return 2
    except sf.SpiderFootError as exc:
        print(f"Falha no SpiderFoot: {exc}"); return 6
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__": raise SystemExit(main())
