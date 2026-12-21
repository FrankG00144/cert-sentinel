"""Command line interface for cert-sentinel."""

from __future__ import annotations

import argparse
import sys
from concurrent.futures import ThreadPoolExecutor, as_completed

from . import __version__
from .checks import DEFAULT_FAIL_DAYS, DEFAULT_WARN_DAYS, MIN_KEY_BITS, evaluate
from .config import load_targets
from .models import Target
from .reporters import render_json, render_prometheus, render_table
from .scanner import scan


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="cert-sentinel",
        description="零依赖 TLS 证书资产巡检与到期告警工具",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    parser.add_argument("-c", "--config", help="目标清单 JSON 文件")
    parser.add_argument("-H", "--host", help="单目标模式：主机名或 IP")
    parser.add_argument("-p", "--port", type=int, default=443, help="端口，默认 443")
    parser.add_argument("--sni", help="SNI，默认等于 host")
    parser.add_argument("--expect-name", help="期望在 SAN 中出现的名称")
    parser.add_argument("--warn-days", type=int, default=DEFAULT_WARN_DAYS)
    parser.add_argument("--fail-days", type=int, default=DEFAULT_FAIL_DAYS)
    parser.add_argument("--min-key-bits", type=int, default=MIN_KEY_BITS)
    parser.add_argument("--timeout", type=float, default=5.0)
    parser.add_argument("--workers", type=int, default=8, help="并发扫描线程数")
    parser.add_argument(
        "-f", "--format", choices=["table", "json", "prometheus"], default="table"
    )
    parser.add_argument(
        "--fail-on",
        choices=["none", "warn", "fail"],
        default="none",
        help="按结果设置退出码，便于接入 CI（默认不失败）",
    )
    return parser


def _collect_targets(args: argparse.Namespace) -> list[Target]:
    if args.config:
        return load_targets(args.config)
    if args.host:
        return [Target(
            name=args.sni or args.expect_name or args.host,
            host=args.host,
            port=args.port,
            sni=args.sni,
            expect_name=args.expect_name,
        )]
    raise SystemExit("请提供 --config 或 --host（用 --help 查看用法）")


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    targets = _collect_targets(args)

    results: list = []
    with ThreadPoolExecutor(max_workers=max(1, args.workers)) as pool:
        futures = {pool.submit(scan, t, args.timeout): t for t in targets}
        for future in as_completed(futures):
            raw = future.result()
            evaluate(
                raw,
                warn_days=args.warn_days,
                fail_days=args.fail_days,
                min_key_bits=args.min_key_bits,
            )
            results.append(raw)
    results.sort(key=lambda r: (r.target.group, r.target.name))

    if args.format == "json":
        print(render_json(results))
    elif args.format == "prometheus":
        print(render_prometheus(results))
    else:
        print(render_table(results))

    severities = {r.worst_severity for r in results}
    if args.fail_on == "fail" and "FAIL" in severities:
        return 2
    if args.fail_on == "warn" and severities & {"WARN", "FAIL"}:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
