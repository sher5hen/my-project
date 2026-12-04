# -*- coding: utf-8 -*-
"""
Формирование отчётов ИАС БИ «Argus».

Генерирует:
  * report.json    — полный отчёт в машиночитаемом виде;
  * findings.csv   — нормализованный датасет находок (единая таблица);
  * report.html    — самодостаточный HTML-отчёт (работает офлайн);
  * summary.md     — краткое резюме для GitHub;

а также печатает сводку в консоль.
"""

import csv
import html
import io
import json
import os

SEVERITY_LABEL_RU = {
    "critical": "критический",
    "high": "высокий",
    "medium": "средний",
    "low": "низкий",
    "info": "информационный",
}
CATEGORY_LABEL_RU = {
    "unauthorized_access": "несанкционированный доступ",
    "insecure_service": "небезопасная служба",
    "database_exposure": "доступность СУБД извне",
    "vulnerable_component": "уязвимый компонент",
    "injection": "инъекции",
    "information_disclosure": "раскрытие информации",
    "misconfiguration": "несоответствие конфигурации",
    "weak_cryptography": "слабая криптография",
    "excessive_exposure": "чрезмерная экспозиция",
    "critical_finding": "критическая находка",
}

CSV_COLUMNS = [
    "id", "target", "sources", "type", "protocol", "port", "service",
    "product", "version", "state", "severity", "severity_weight", "cwe",
    "cve", "description",
]


# =============================================================================
# JSON и CSV
# =============================================================================


def generate_json(report):
    return json.dumps(report, ensure_ascii=False, indent=2)


def generate_csv(report):
    """Нормализованный датасет находок в CSV (UTF-8 c BOM для Excel)."""
    buffer = io.StringIO()
    writer = csv.DictWriter(buffer, fieldnames=CSV_COLUMNS,
                            extrasaction="ignore", delimiter=";")
    writer.writeheader()
    for finding in report["findings"]:
        row = dict(finding)
        row["sources"] = ",".join(row.get("sources", []))
        writer.writerow(row)
    return buffer.getvalue()


# =============================================================================
# Markdown
# =============================================================================


def generate_markdown(report):
    incident = report["incident"]
    stats = report["stats"]
    lines = []
    lines.append("# Отчёт ИАС БИ «Argus»: {name}".format(
        name=report["scan"]["name"]))
    lines.append("")
    verdict = ("**ИНЦИДЕНТ ПОДТВЕРЖДЁН**" if incident["detected"]
               else "Инцидент не подтверждён")
    lines.append("- Вердикт: {verdict}".format(verdict=verdict))
    lines.append("- Оценка риска: **{risk:.1f} / 10** (уровень «{level}», "
                 "порог {thr:.1f})".format(
                     risk=incident["risk_score"], level=incident["risk_level"],
                     thr=incident["threshold"]))
    lines.append("- Находок: {total} (critical: {c}, high: {h}, medium: {m}, "
                 "low: {l}, info: {i})".format(
                     total=stats["total"],
                     c=stats["by_severity"]["critical"],
                     h=stats["by_severity"]["high"],
                     m=stats["by_severity"]["medium"],
                     l=stats["by_severity"]["low"],
                     i=stats["by_severity"]["info"]))
    lines.append("- Целей: {targets}, открытых портов: {ports}".format(
        targets=stats["targets"], ports=stats["open_ports"]))
    lines.append("- Дата анализа: {date}".format(
        date=report["scan"]["started_at"]))
    lines.append("")
    if report["rules_triggered"]:
        lines.append("## Сработавшие правила")
        lines.append("")
        lines.append("| Правило | Категория | Риск | Находок |")
        lines.append("|---|---|---|---|")
        for rule in report["rules_triggered"]:
            lines.append("| {name} | {cat} | {risk:.1f} | {cnt} |".format(
                name=rule["name"], cat=rule["category"],
                risk=rule["risk_score"], cnt=rule["matched_count"]))
        lines.append("")
    if incident["recommendations"]:
        lines.append("## Рекомендации")
        lines.append("")
        for number, rec in enumerate(incident["recommendations"], 1):
            lines.append("{num}. {rec}".format(num=number, rec=rec))
        lines.append("")
    lines.append("## Решение")
    lines.append("")
    lines.append(incident["decision"])
    lines.append("")
    return "\n".join(lines)


# =============================================================================
# HTML-отчёт (самодостаточный, без внешних ресурсов)
# =============================================================================

_HTML_STYLE = """
:root {
  --critical: #c62828; --high: #ef6c00; --medium: #f9a825; --low: #2e7d32;
  --info: #546e7a; --ink: #1c2733; --muted: #607080; --bg: #f4f6f8;
  --card: #ffffff; --line: #dde4ea; --accent: #0f4c81;
}
* { box-sizing: border-box; }
body { margin: 0; font-family: 'Segoe UI', 'Noto Sans', Arial, sans-serif;
       background: var(--bg); color: var(--ink); font-size: 14px; }
.wrap { max-width: 1100px; margin: 0 auto; padding: 24px 16px 48px; }
h1 { font-size: 22px; margin: 0 0 4px; }
h2 { font-size: 16px; margin: 28px 0 12px; color: var(--accent);
     text-transform: uppercase; letter-spacing: .06em; }
.sub { color: var(--muted); font-size: 13px; margin-bottom: 20px; }
.card { background: var(--card); border: 1px solid var(--line);
        border-radius: 10px; padding: 16px 20px; margin-bottom: 14px; }
.verdict { display: flex; flex-wrap: wrap; gap: 18px; align-items: center; }
.badge { display: inline-block; padding: 8px 18px; border-radius: 8px;
         font-size: 15px; font-weight: 700; color: #fff; }
.badge.detected { background: var(--critical); }
.badge.clean { background: var(--low); }
.kv { font-size: 13px; color: var(--muted); }
.kv b { color: var(--ink); font-size: 15px; }
.meter { position: relative; height: 14px; border-radius: 7px; margin: 14px 0 4px;
         background: linear-gradient(90deg, #2e7d32 0%, #f9a825 45%,
                                     #ef6c00 70%, #c62828 100%); }
.meter .mark { position: absolute; top: -5px; width: 4px; height: 24px;
               background: #102a43; border-radius: 2px; }
.meter .thr { position: absolute; top: -5px; width: 0; height: 24px;
              border-left: 2px dashed #37474f; }
.meter-caption { display: flex; justify-content: space-between;
                 font-size: 12px; color: var(--muted); }
.cards { display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr));
         gap: 12px; margin-bottom: 14px; }
.stat { background: var(--card); border: 1px solid var(--line);
        border-radius: 10px; padding: 14px 16px; }
.stat .num { font-size: 26px; font-weight: 700; }
.stat .lbl { font-size: 12px; color: var(--muted); margin-top: 2px; }
.num.critical { color: var(--critical); } .num.high { color: var(--high); }
.num.medium { color: var(--medium); } .num.low { color: var(--low); }
.num.info { color: var(--info); }
.bars .row { display: grid; grid-template-columns: 110px 1fr 46px;
             gap: 10px; align-items: center; margin: 6px 0; }
.bars .track { background: #e8edf2; border-radius: 5px; height: 16px; }
.bars .fill { height: 16px; border-radius: 5px; min-width: 2px; }
.bars .cap { font-size: 13px; color: var(--muted); }
table { width: 100%; border-collapse: collapse; font-size: 13px; }
th, td { text-align: left; padding: 7px 9px; border-bottom: 1px solid var(--line);
         vertical-align: top; }
th { background: #eef3f7; font-size: 12px; text-transform: uppercase;
     letter-spacing: .04em; color: #455a64; }
tr:hover td { background: #f8fafc; }
.sev { display: inline-block; padding: 2px 9px; border-radius: 10px;
       color: #fff; font-size: 11px; font-weight: 700; text-transform: uppercase; }
.sev.critical { background: var(--critical); } .sev.high { background: var(--high); }
.sev.medium { background: var(--medium); color: #4e342e; }
.sev.low { background: var(--low); } .sev.info { background: var(--info); }
.mono { font-family: 'Cascadia Code', Consolas, monospace; font-size: 12px; }
.rule-card { border-left: 4px solid var(--accent); margin-bottom: 10px; }
.rule-card .head { display: flex; gap: 10px; align-items: baseline;
                   flex-wrap: wrap; }
.rule-card .rid { font-family: Consolas, monospace; color: var(--muted); }
.rule-card .risk { margin-left: auto; font-weight: 700; color: var(--high); }
ul.recs { margin: 6px 0 0; padding-left: 20px; }
ul.recs li { margin: 3px 0; }
.files td.ok { color: var(--low); } .files td.skip { color: var(--muted); }
.files td.err { color: var(--critical); }
footer { color: var(--muted); font-size: 12px; margin-top: 26px;
         text-align: center; }
@media print { body { background: #fff; } .card { border: none; padding: 0; } }
"""

_SEV_COLORS = {"critical": "#c62828", "high": "#ef6c00", "medium": "#f9a825",
               "low": "#2e7d32", "info": "#546e7a"}


def _esc(value):
    return html.escape(str(value), quote=True)


def _risk_meter(incident):
    risk = incident["risk_score"]
    threshold = incident["threshold"]
    mark_pos = "calc({pct}% - 2px)".format(pct=risk / 10 * 100)
    thr_pos = "{pct}%".format(pct=threshold / 10 * 100)
    return """
    <div class="meter">
      <div class="mark" style="left: {mark}"></div>
      <div class="thr" style="left: {thrpos}"></div>
    </div>
    <div class="meter-caption"><span>0</span><span>риск {risk:.1f}</span>
    <span>порог {thr:.1f}</span><span>10</span></div>
    """.format(mark=mark_pos, thrpos=thr_pos, risk=risk, thr=threshold)


def generate_html(report):
    incident = report["incident"]
    stats = report["stats"]
    scan = report["scan"]

    parts = []
    parts.append("<!DOCTYPE html>")
    parts.append('<html lang="ru">')
    parts.append("<head><meta charset=\"utf-8\">")
    parts.append("<meta name=\"viewport\" content=\"width=device-width, "
                 "initial-scale=1\">")
    parts.append("<title>{title} — отчёт «{name}»</title>".format(
        title=_esc(report["system"]["title"]), name=_esc(scan["name"])))
    parts.append("<style>{style}</style>".format(style=_HTML_STYLE))
    parts.append("</head><body><div class=\"wrap\">")

    # --- Шапка и вердикт ---
    parts.append("<h1>{title} — отчёт об анализе</h1>".format(
        title=_esc(report["system"]["title"])))
    parts.append('<div class="sub">Скан: <b>{name}</b> · каталог: {inp} · '
                 'начало: {start} · длительность: {ms} мс</div>'.format(
                     name=_esc(scan["name"]), inp=_esc(scan["input"]),
                     start=_esc(scan["started_at"].replace("+00:00", " UTC")),
                     ms=scan["duration_ms"]))

    badge_cls = "detected" if incident["detected"] else "clean"
    badge_text = ("ИНЦИДЕНТ ПОДТВЕРЖДЁН" if incident["detected"]
                  else "ИНЦИДЕНТ НЕ ПОДТВЕРЖДЁН")
    parts.append('<div class="card"><div class="verdict">')
    parts.append('<span class="badge {cls}">{text}</span>'.format(
        cls=badge_cls, text=badge_text))
    parts.append('<div class="kv">Оценка риска: <b>{risk:.1f} / 10</b> '
                 '(уровень «{level}»)</div>'.format(
                     risk=incident["risk_score"],
                     level=_esc(incident["risk_level"])))
    if incident["categories"]:
        parts.append('<div class="kv">Категории: <b>{cats}</b></div>'.format(
            cats=_esc(", ".join(incident["categories"]))))
    parts.append('<div class="kv">Сработало правил: <b>{n}</b></div>'.format(
        n=len(report["rules_triggered"])))
    parts.append("</div>")
    parts.append(_risk_meter(incident))
    parts.append("<p>{decision}</p>".format(
        decision=_esc(incident["decision"])))
    parts.append("</div>")

    # --- Карточки статистики ---
    sev = stats["by_severity"]
    cards = [
        (stats["total"], "всего находок", ""),
        (sev["critical"], "critical", "critical"),
        (sev["high"], "high", "high"),
        (sev["medium"], "medium", "medium"),
        (stats["open_ports"], "открытых портов", ""),
        (stats["targets"], "целей", ""),
    ]
    parts.append('<div class="cards">')
    for value, label, cls in cards:
        parts.append('<div class="stat"><div class="num {cls}">{val}</div>'
                     '<div class="lbl">{lbl}</div></div>'.format(
                         cls=cls, val=value, lbl=_esc(label)))
    parts.append("</div>")

    # --- Распределение серьёзности ---
    parts.append('<div class="card"><h2 style="margin-top:0">Распределение '
                 "по серьёзности</h2><div class=\"bars\">")
    max_count = max(list(sev.values()) + [1])
    for key in ("critical", "high", "medium", "low", "info"):
        count = sev.get(key, 0)
        width = int(count / max_count * 100)
        parts.append(
            '<div class="row"><div class="cap">{label}</div>'
            '<div class="track"><div class="fill" style="width:{w}%;'
            'background:{color}"></div></div>'
            "<div class=\"cap\">{count}</div></div>".format(
                label=_esc(SEVERITY_LABEL_RU[key]), w=width,
                color=_SEV_COLORS[key], count=count))
    parts.append("</div></div>")

    # --- Сработавшие правила ---
    parts.append("<h2>Сработавшие экспертные правила</h2>")
    if report["rules_triggered"]:
        for rule in report["rules_triggered"]:
            parts.append('<div class="card rule-card">')
            parts.append('<div class="head"><b>{name}</b>'
                         '<span class="rid">{rid}</span>'
                         '<span class="cap">{cat}</span>'
                         '<span class="risk">риск {risk:.1f}</span></div>'.format(
                             name=_esc(rule["name"]), rid=_esc(rule["id"]),
                             cat=_esc(CATEGORY_LABEL_RU.get(
                                 rule["category"], rule["category"])),
                             risk=rule["risk_score"]))
            parts.append("<p>{desc}</p>".format(desc=_esc(rule["description"])))
            parts.append('<div class="kv">Находок по правилу: <b>{cnt}</b> '
                         "({ids})</div>".format(
                             cnt=rule["matched_count"],
                             ids=_esc(", ".join(rule["matched"][:12])) +
                                 ("…" if len(rule["matched"]) > 12 else "")))
            if rule["recommendations"]:
                parts.append('<ul class="recs">')
                for rec in rule["recommendations"]:
                    parts.append("<li>{rec}</li>".format(rec=_esc(rec)))
                parts.append("</ul>")
            parts.append("</div>")
    else:
        parts.append('<div class="card"><p>Правила не сработали.</p></div>')

    # --- Рекомендации ---
    if incident["recommendations"]:
        parts.append("<h2>Рекомендации</h2><div class=\"card\">")
        parts.append('<ul class="recs">')
        for number, rec in enumerate(incident["recommendations"], 1):
            parts.append("<li><b>{n}.</b> {rec}</li>".format(n=number,
                                                             rec=_esc(rec)))
        parts.append("</ul></div>")

    # --- Таблица находок ---
    parts.append("<h2>Находки (нормализованный датасет)</h2>")
    parts.append('<div class="card">')
    if report["findings"]:
        parts.append("<table><thead><tr><th>ID</th><th>Цель</th>"
                     "<th>Источник</th><th>Тип</th><th>Порт / служба</th>"
                     "<th>Серьёзность</th><th>CWE</th><th>Описание</th>"
                     "</tr></thead><tbody>")
        for finding in report["findings"]:
            svc = []
            if finding.get("port") is not None:
                svc.append("{port}/{proto}".format(port=finding["port"],
                                                   proto=finding.get("protocol") or "?"))
            service_bits = [x for x in (finding.get("service"),
                                        finding.get("product"),
                                        finding.get("version")) if x]
            if service_bits:
                svc.append(" ".join(str(x) for x in service_bits))
            svc_text = "<br>".join(_esc(x) for x in svc) or "—"
            parts.append(
                "<tr><td class=\"mono\">{fid}</td><td>{target}</td>"
                "<td>{sources}</td><td>{ftype}</td><td>{svc}</td>"
                "<td><span class=\"sev {sev}\">{sev}</span></td>"
                "<td class=\"mono\">{cwe}</td><td>{desc}</td></tr>".format(
                    fid=_esc(finding["id"]), target=_esc(finding["target"]),
                    sources=_esc(", ".join(finding["sources"])),
                    ftype=_esc(finding["type"]), svc=svc_text,
                    sev=_esc(finding["severity"]),
                    cwe=_esc(finding.get("cwe") or "—"),
                    desc=_esc(finding["description"])))
        parts.append("</tbody></table>")
    else:
        parts.append("<p>Находок не обнаружено.</p>")
    parts.append("</div>")

    # --- Обработанные файлы ---
    parts.append("<h2>Обработанные файлы</h2>")
    parts.append('<div class="card files"><table><thead><tr><th>Файл</th>'
                 "<th>Сканер</th><th>Парсер</th><th>Находок</th>"
                 "<th>Статус</th></tr></thead><tbody>")
    for file_info in scan["files"]:
        status = file_info["status"]
        status_text = {"ok": "обработан", "skipped": "пропущен",
                       "error": "ошибка"}[status]
        note = ""
        if file_info.get("error"):
            note = " — {err}".format(err=_esc(file_info["error"]))
        parts.append(
            "<tr><td class=\"mono\">{file}</td><td>{scanner}</td>"
            "<td>{parser}</td><td>{count}</td>"
            "<td class=\"{cls}\">{status}{note}</td></tr>".format(
                file=_esc(file_info["file"]),
                scanner=_esc(file_info["scanner"] or "—"),
                parser=_esc(file_info["parser"] or "—"),
                count=file_info["findings"],
                cls={"ok": "ok", "skipped": "skip", "error": "err"}[status],
                status=status_text, note=note))
    parts.append("</tbody></table></div>")

    parts.append("<footer>{title} v{version} · отчёт сформирован "
                 "автоматически · {date}</footer>".format(
                     title=_esc(report["system"]["title"]),
                     version=_esc(report["system"]["version"]),
                     date=_esc(scan["finished_at"].replace("+00:00", " UTC"))))
    parts.append("</div></body></html>")
    return "\n".join(parts)


# =============================================================================
# Запись файлов отчёта
# =============================================================================


def write_reports(report, output_dir):
    """Запись всех форматов отчёта. Возвращает список созданных файлов."""
    os.makedirs(output_dir, exist_ok=True)
    written = []
    targets = [
        ("report.json", generate_json(report)),
        ("findings.csv", generate_csv(report)),
        ("report.html", generate_html(report)),
        ("summary.md", generate_markdown(report)),
    ]
    for filename, content in targets:
        path = os.path.join(output_dir, filename)
        encoding = "utf-8-sig" if filename.endswith(".csv") else "utf-8"
        with open(path, "w", encoding=encoding, newline="") as fh:
            fh.write(content)
        written.append(path)
    return written


# =============================================================================
# Консольная сводка
# =============================================================================


def print_summary(report, written_files=None):
    """Печать сводки анализа в консоль."""
    incident = report["incident"]
    stats = report["stats"]
    scan = report["scan"]
    width = 72

    print("=" * width)
    print("  {title} — отчёт об анализе".format(
        title=report["system"]["title"]))
    print("=" * width)
    print("Скан:            {name}".format(name=scan["name"]))
    print("Каталог логов:   {inp}".format(inp=scan["input"]))
    print("Файлов:          {total} (обработано: {ok}, пропущено: {skip}, "
          "ошибок: {err})".format(
              total=len(scan["files"]),
              ok=sum(1 for f in scan["files"] if f["status"] == "ok"),
              skip=sum(1 for f in scan["files"] if f["status"] == "skipped"),
              err=sum(1 for f in scan["files"] if f["status"] == "error")))
    print("Целей:           {targets}".format(targets=stats["targets"]))
    print("Находок:         {total} (critical: {c}, high: {h}, medium: {m}, "
          "low: {l}, info: {i})".format(
              total=stats["total"],
              c=stats["by_severity"]["critical"],
              h=stats["by_severity"]["high"],
              m=stats["by_severity"]["medium"],
              l=stats["by_severity"]["low"],
              i=stats["by_severity"]["info"]))

    if report["rules_triggered"]:
        print("Сработало правил: {n}".format(n=len(report["rules_triggered"])))
        for rule in report["rules_triggered"]:
            print("  [{rid}] {name} ({cat}, риск {risk:.1f}) — находок: {cnt}"
                  .format(rid=rule["id"], name=rule["name"],
                          cat=rule["category"], risk=rule["risk_score"],
                          cnt=rule["matched_count"]))

    print("-" * width)
    if incident["detected"]:
        verdict = "ИНЦИДЕНТ ПОДТВЕРЖДЁН"
    else:
        verdict = "ИНЦИДЕНТ НЕ ПОДТВЕРЖДЁН"
    print("РЕШЕНИЕ: {verdict} (риск {risk:.1f}/10, уровень «{level}», "
          "порог {thr:.1f})".format(
              verdict=verdict, risk=incident["risk_score"],
              level=incident["risk_level"], thr=incident["threshold"]))
    print(incident["decision"])
    if incident["recommendations"]:
        print("Рекомендации:")
        for number, rec in enumerate(incident["recommendations"], 1):
            print("  {n}. {rec}".format(n=number, rec=rec))
    if written_files:
        print("-" * width)
        print("Файлы отчёта:")
        for path in written_files:
            print("  {path}".format(path=path))
    print("=" * width)
