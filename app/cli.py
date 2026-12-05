"""Command-line interface entrypoint for the M4 Text-to-SQL application."""

from __future__ import annotations

import argparse
import json
from typing import Sequence


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="text-sql",
        description="Policy-hardened Text-to-SQL CLI across Spider, BIRD, and PostgreSQL",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_query = sub.add_parser("query", help="Generate and execute read-only SQL for a natural-language question")
    p_query.add_argument("question", help="Natural-language question")
    p_query.add_argument("--db-url", default=None, help="Database URL (defaults to READONLY_DATABASE_URL / DATABASE_URL)")
    p_query.add_argument("--provider", default=None, choices=["deepseek", "ollama"], help="LLM provider override")
    p_query.add_argument("--pii-mode", default="mask", choices=["mask", "deny", "allow"], help="PII handling mode")

    p_schema = sub.add_parser("schema", help="Inspect database schema in read-only mode")
    p_schema.add_argument("--db-url", default=None, help="Database URL (defaults to READONLY_DATABASE_URL / DATABASE_URL)")

    p_priv = sub.add_parser("check-privileges", help="Inspect database privileges for least-privilege read-only enforcement")
    p_priv.add_argument("--db-url", default=None, help="Database URL (defaults to READONLY_DATABASE_URL / DATABASE_URL)")

    p_serve = sub.add_parser("serve", help="Start the FastAPI production HTTP service")
    p_serve.add_argument("--host", default="127.0.0.1", help="Bind host")
    p_serve.add_argument("--port", type=int, default=8000, help="Bind port")

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """Dispatch CLI subcommands for querying, schema inspection, privilege checks, and API serving."""
    parser = _build_parser()
    args = parser.parse_args(argv)

    if args.command == "query":
        from app.agent.agent import run_agent

        result = run_agent(
            question=args.question,
            database_url=args.db_url,
            provider=args.provider,
            pii_mode=args.pii_mode,
        )
        print(json.dumps(result, indent=2, default=str))
        return 0

    if args.command == "schema":
        from app.schema.schema_extractor import extract_schema
        from app.sql_engine.dialect import get_database_url

        db_url = args.db_url or get_database_url(prefer_readonly=True)
        print(json.dumps(extract_schema(db_url), indent=2, default=str))
        return 0

    if args.command == "check-privileges":
        from app.security.db_privileges import check_database_privileges
        from app.sql_engine.dialect import get_database_url

        db_url = args.db_url or get_database_url(prefer_readonly=True)
        print(json.dumps(check_database_privileges(db_url), indent=2, default=str))
        return 0

    if args.command == "serve":
        import uvicorn

        uvicorn.run("app.api.main:app", host=args.host, port=args.port)
        return 0

    parser.print_help()
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
