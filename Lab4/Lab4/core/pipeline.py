# -*- coding: utf-8 -*-
"""
Оркестрация пайплайна ИАС БИ «Argus»:

    сбор данных -> парсинг -> нормализация -> корреляция
    -> экспертный анализ -> решение об инциденте -> отчёт

Модуль не имеет побочных эффектов (не пишет файлы) — формирование отчётов
на диске выполняет report.write_reports(). Это позволяет использовать
run_analysis() как библиотеку (оценка качества, REST API).
"""

import os
import time
from datetime import datetime, timezone

from expert_system import ExpertSystem
from normalizer import normalize_masscan, normalize_nikto, normalize_nmap, \
    normalize_all
from parsers import detect_scanner, parse_masscan, parse_nikto, parse_nmap_file

SYSTEM_NAME = "Argus"
SYSTEM_TITLE = "ИАС БИ «Argus»"
VERSION = "1.0.0"

# Корень проекта (Lab4): core/ лежит внутри него
PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEFAULT_RULES = os.path.join(PROJECT_ROOT, "rules", "rules.yaml")


def collect_files(input_path):
    """Список файлов для анализа: один файл или обход каталога рекурсивно."""
    if os.path.isfile(input_path):
        return [input_path]
    files = []
    for root, dirs, names in os.walk(input_path):
        dirs.sort()
        for name in sorted(names):
            files.append(os.path.join(root, name))
    return files


def _parse_one(path, project_root, prefer_cpp):
    """Разбор одного файла логов.

    Возвращает (сканер, имя_парсера, находки_до_корреляции, ошибка|None).
    """
    scanner = detect_scanner(path)
    if scanner is None:
        return None, None, [], "формат не распознан (поддерживаются: " \
                               "Nmap XML, Masscan JSON, Nikto JSON/CSV)"

    try:
        if scanner == "nmap":
            data, parser_name = parse_nmap_file(path, project_root,
                                                prefer_cpp=prefer_cpp)
            return scanner, parser_name, normalize_nmap(data), None
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            text = fh.read()
        if scanner == "masscan":
            return scanner, "python", normalize_masscan(parse_masscan(text)), None
        if scanner == "nikto":
            return scanner, "python", normalize_nikto(parse_nikto(text)), None
    except Exception as exc:  # ошибка одного файла не рушит весь анализ
        return scanner, None, [], "ошибка разбора: {exc}".format(exc=exc)
    return scanner, None, [], "неизвестный сканер"


def run_analysis(input_path, rules_path=None, name=None, prefer_cpp=True):
    """Полный цикл анализа каталога/файла логов.

    Возвращает словарь итогового отчёта (см. README, раздел «Схема отчёта»).
    """
    if rules_path is None:
        rules_path = DEFAULT_RULES

    started = time.monotonic()
    started_at = datetime.now(timezone.utc)

    if not os.path.exists(input_path):
        raise FileNotFoundError(
            "входной путь не существует: {path}".format(path=input_path))

    files_report = []
    per_file_findings = []
    for path in collect_files(input_path):
        scanner, parser_name, findings, error = _parse_one(
            path, PROJECT_ROOT, prefer_cpp)
        rel_path = (os.path.relpath(path, input_path)
                    if os.path.isdir(input_path) else os.path.basename(path))
        status = "ok" if error is None else ("skipped" if scanner is None
                                             else "error")
        files_report.append({
            "file": rel_path,
            "scanner": scanner,
            "parser": parser_name,
            "findings": len(findings),
            "status": status,
            "error": error,
        })
        if error is None:
            per_file_findings.append((rel_path, findings))

    findings, stats = normalize_all(per_file_findings)

    engine = ExpertSystem(rules_path)
    evaluation = engine.evaluate(findings)

    finished_at = datetime.now(timezone.utc)
    duration_ms = int((time.monotonic() - started) * 1000)

    scan_name = name or os.path.basename(os.path.normpath(input_path))
    report = {
        "system": {
            "name": SYSTEM_NAME,
            "title": SYSTEM_TITLE,
            "version": VERSION,
        },
        "scan": {
            "name": scan_name,
            "input": os.path.abspath(input_path),
            "started_at": started_at.isoformat(),
            "finished_at": finished_at.isoformat(),
            "duration_ms": duration_ms,
            "files": files_report,
        },
        "findings": findings,
        "stats": stats,
        "rules_triggered": evaluation["rules_triggered"],
        "incident": evaluation["incident"],
    }
    return report
