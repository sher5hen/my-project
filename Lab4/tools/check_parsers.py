#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Самопроверка: идентичность результатов C++ и Python парсеров Nmap XML.

Оба парсера выдают один и тот же JSON-формат; тест прогоняет оба на всех
nmap.xml из dataset/scenarios и сравнивает результаты (без служебного
поля parser). Используется целью `make check`.

Запуск: python3 tools/check_parsers.py [путь_к_каталогу_сценариев]
"""

import glob
import json
import os
import subprocess
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))), "core"))
from parsers import parse_nmap_xml_text  # noqa: E402


def main():
    project_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    binary = os.path.join(project_root, "bin", "nmap_xml_parser")
    if not os.path.isfile(binary):
        print("Ошибка: C++ парсер не собран. Выполните: make cpp",
              file=sys.stderr)
        return 2

    scenarios_dir = sys.argv[1] if len(sys.argv) > 1 else \
        os.path.join(project_root, "dataset", "scenarios")
    files = sorted(glob.glob(os.path.join(scenarios_dir, "*", "nmap.xml")))
    if not files:
        print("Ошибка: не найдено файлов nmap.xml в {dir}".format(
            dir=scenarios_dir), file=sys.stderr)
        return 2

    failures = 0
    for path in files:
        with open(path, "r", encoding="utf-8") as fh:
            text = fh.read()
        python_result = parse_nmap_xml_text(text)
        python_result.pop("parser", None)

        proc = subprocess.run([binary, path], capture_output=True, text=True)
        if proc.returncode != 0:
            print("FAIL {path}: C++ парсер вернул код {code}: {err}".format(
                path=path, code=proc.returncode, err=proc.stderr.strip()))
            failures += 1
            continue
        cpp_result = json.loads(proc.stdout)
        cpp_result.pop("parser", None)

        if python_result == cpp_result:
            hosts = len(cpp_result.get("hosts", []))
            ports = sum(len(h.get("ports", []))
                        for h in cpp_result.get("hosts", []))
            print("OK   {name}: хостов {hosts}, портов {ports}".format(
                name=os.path.basename(os.path.dirname(path)),
                hosts=hosts, ports=ports))
        else:
            print("FAIL {path}: результаты C++ и Python различаются".format(
                path=path))
            failures += 1

    print("-" * 60)
    if failures:
        print("ИТОГ: {n} расхождений — требуется проверка".format(n=failures))
        return 1
    print("ИТОГ: все {n} файлов разобраны идентично".format(n=len(files)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
