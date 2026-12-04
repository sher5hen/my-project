#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
ИАС БИ «Argus» — точка входа (CLI).

Полный цикл: логи сканеров -> парсинг -> нормализация -> экспертные правила
-> решение об инциденте -> отчёты (JSON / CSV / HTML / Markdown).

Примеры запуска (из корня проекта Lab4):

    python3 core/main.py --input dataset/scenarios/03_old_apache_git
    python3 core/main.py --input ../Lab1/dataset/raw --name lab1 --output reports/lab1
    python3 core/main.py --input dataset/scenarios/02_telnet_exposed --stdout --quiet
"""

import argparse
import json
import os
import sys
from datetime import datetime

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from expert_system import RulesError                    # noqa: E402
from pipeline import DEFAULT_RULES, PROJECT_ROOT, SYSTEM_TITLE, VERSION, \
    run_analysis                                        # noqa: E402
from report import print_summary, write_reports         # noqa: E402


def build_arg_parser():
    parser = argparse.ArgumentParser(
        prog="argus",
        description="{title} v{version}: анализ логов сканеров "
                    "(Nmap, Masscan, Nikto) и принятие решения об инциденте ИБ."
                    .format(title=SYSTEM_TITLE, version=VERSION))
    parser.add_argument(
        "--input", "-i", required=False,
        help="каталог с логами сканеров или путь к одному файлу")
    parser.add_argument(
        "--output", "-o", default=None,
        help="каталог для отчётов (по умолчанию reports/<имя скана>)")
    parser.add_argument(
        "--name", "-n", default=None,
        help="произвольное имя скана (используется в отчётах)")
    parser.add_argument(
        "--rules", "-r", default=DEFAULT_RULES,
        help="путь к базе экспертных правил YAML "
             "(по умолчанию rules/rules.yaml)")
    parser.add_argument(
        "--stdout", action="store_true",
        help="печатать полный JSON-отчёт в stdout (для REST API/скриптов)")
    parser.add_argument(
        "--quiet", "-q", action="store_true",
        help="не печатать сводку в консоль")
    parser.add_argument(
        "--no-files", action="store_true",
        help="не записывать файлы отчётов (только stdout/сводка)")
    parser.add_argument(
        "--rules-json", action="store_true",
        help="вывести базу экспертных правил в JSON и завершить работу")
    parser.add_argument(
        "--version", "-V", action="version",
        version="{title} {version}".format(title=SYSTEM_TITLE,
                                           version=VERSION))
    return parser


def main(argv=None):
    args = build_arg_parser().parse_args(argv)

    # Режим выгрузки правил (используется REST API на Go)
    if args.rules_json:
        from expert_system import ExpertSystem
        try:
            engine = ExpertSystem(args.rules)
        except (OSError, RulesError) as exc:
            print("Ошибка загрузки правил: {exc}".format(exc=exc),
                  file=sys.stderr)
            return 2
        print(json.dumps(engine.get_rules_data(), ensure_ascii=False, indent=2))
        return 0

    if not args.input:
        print("Ошибка: не указан --input", file=sys.stderr)
        return 2

    try:
        report = run_analysis(args.input, rules_path=args.rules,
                              name=args.name)
    except FileNotFoundError as exc:
        print("Ошибка: {exc}".format(exc=exc), file=sys.stderr)
        return 2
    except (OSError, RulesError) as exc:
        print("Ошибка: {exc}".format(exc=exc), file=sys.stderr)
        return 2

    written = []
    if not args.no_files:
        if args.output:
            output_dir = args.output
        else:
            stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            scan_name = report["scan"]["name"]
            output_dir = os.path.join(
                PROJECT_ROOT, "reports",
                "{name}_{stamp}".format(name=scan_name, stamp=stamp))
        try:
            written = write_reports(report, output_dir)
        except OSError as exc:
            print("Ошибка записи отчётов: {exc}".format(exc=exc),
                  file=sys.stderr)
            return 2

    if args.stdout:
        print(json.dumps(report, ensure_ascii=False, indent=2))
    if not args.quiet:
        print_summary(report, written)
    return 0


if __name__ == "__main__":
    sys.exit(main())
