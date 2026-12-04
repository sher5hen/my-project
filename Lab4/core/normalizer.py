# -*- coding: utf-8 -*-
"""
Нормализация и корреляция находок для ИАС БИ «Argus».

Модуль приводит сырые записи сканеров к единой схеме данных (finding),
назначает начальную серьёзность и CWE, объединяет дубликаты (один и тот же
порт, найденный Nmap и Masscan, становится одной находкой) и считает
сводную статистику.

Единая схема находки:
  id               — идентификатор в отчёте (F001, F002, ...)
  target           — цель (IP или имя хоста)
  sources          — какие сканеры обнаружили (['masscan', 'nmap'])
  type             — 'port' | 'service' | 'vulnerability' | 'script'
  protocol, port   — транспортный уровень
  service, product, version — данные о службе (Nmap)
  state            — состояние порта ('open' для портов)
  severity         — 'info' | 'low' | 'medium' | 'high' | 'critical'
  severity_weight  — числовой вес серьёзности (1/3/5/8/10)
  cwe, cve         — привязка к классификации уязвимостей
  description      — человекочитаемое описание
"""

SEVERITY_ORDER = ["info", "low", "medium", "high", "critical"]
SEVERITY_WEIGHT = {"info": 1, "low": 3, "medium": 5, "high": 8, "critical": 10}

# Опасные порты: порт -> (серьёзность, назначение)
DANGEROUS_PORTS = {
    21: ("high", "FTP"),
    23: ("critical", "Telnet"),
    69: ("high", "TFTP"),
    79: ("low", "Finger"),
    111: ("medium", "RPCbind"),
    135: ("medium", "MSRPC"),
    139: ("high", "NetBIOS"),
    445: ("critical", "SMB"),
    512: ("critical", "rexec"),
    513: ("critical", "rlogin"),
    514: ("critical", "rsh"),
    1099: ("high", "Java RMI"),
    1433: ("critical", "MS SQL Server"),
    1521: ("high", "Oracle DB"),
    2049: ("high", "NFS"),
    2375: ("critical", "Docker API"),
    2376: ("high", "Docker API (TLS)"),
    3306: ("critical", "MySQL"),
    3389: ("high", "RDP"),
    5432: ("critical", "PostgreSQL"),
    5900: ("high", "VNC"),
    5984: ("critical", "CouchDB"),
    6379: ("critical", "Redis"),
    8080: ("low", "HTTP-alt"),
    9200: ("critical", "Elasticsearch"),
    11211: ("critical", "Memcached"),
    27017: ("critical", "MongoDB"),
}

# Опасные службы (по имени службы из Nmap): служба -> серьёзность
DANGEROUS_SERVICES = {
    "telnet": "critical",
    "ftp": "high",
    "smb": "critical",
    "microsoft-ds": "critical",
    "netbios-ssn": "high",
    "ms-wbt-server": "high",
    "rexec": "critical",
    "rlogin": "critical",
    "rsh": "critical",
    "mysql": "critical",
    "mssql": "critical",
    "ms-sql-s": "critical",
    "postgresql": "critical",
    "redis": "critical",
    "mongodb": "critical",
    "memcached": "critical",
    "elasticsearch": "critical",
    "vnc": "high",
    "nfs": "high",
    "tftp": "high",
    "oracle-tns": "high",
    "http": "low",
    "https": "low",
    "ssh": "medium",
    "snmp": "medium",
}

# Приоритет источников при слиянии (более информативный выше)
SOURCE_PRIORITY = {"nmap": 3, "nikto": 2, "masscan": 1}


def severity_for_port(port):
    """Начальная серьёзность открытого порта (без данных о службе)."""
    if port is None:
        return "low", None
    info = DANGEROUS_PORTS.get(int(port))
    if info:
        return info
    return "low", None


def severity_for_service(service):
    """Серьёзность по имени службы (Nmap)."""
    return DANGEROUS_SERVICES.get((service or "").lower(), None)


def classify_nikto(msg, categories):
    """Классификация сообщения Nikto: (серьёзность, CWE) по тексту.

    Порядок проверок — от наиболее специфичных к общим.
    """
    m = (msg or "").lower()
    if "sql" in m and "inject" in m:
        return "critical", "CWE-89"
    if "command execution" in m or "remote code execution" in m:
        return "critical", "CWE-78"
    if "xss" in m or "cross-site scripting" in m:
        return "high", "CWE-79"
    if ".git" in m:
        return "high", "CWE-538"
    if "backup" in m or ".bak" in m or "dump.sql" in m or "dump file" in m:
        return "high", "CWE-538"
    if "directory indexing" in m or "index of /" in m:
        return "medium", "CWE-548"
    if "x-frame-options" in m:
        return "low", "CWE-1021"
    if "x-content-type" in m:
        return "low", "CWE-693"
    if "default" in m and ("page" in m or "installation" in m):
        return "medium", "CWE-16"
    if "admin" in m and ("found" in m or "detected" in m or "login" in m):
        return "medium", "CWE-200"
    if "debug" in m or "trace" in m:
        return "medium", "CWE-489"
    if "server banner" in m or m.startswith("server:"):
        return "info", None
    if categories and any("vulnerable" in str(c).lower() for c in categories):
        return "high", None
    return "info", None


def _max_severity(first, second):
    return (first
            if SEVERITY_ORDER.index(first) >= SEVERITY_ORDER.index(second)
            else second)


# -----------------------------------------------------------------------------
# Нормализация сырых записей каждого сканера
# -----------------------------------------------------------------------------


def normalize_masscan(records):
    """Сырые записи Masscan -> находки единой схемы."""
    findings = []
    for rec in records:
        if rec.get("status") not in ("open", None):
            continue
        port = rec.get("port")
        if port is None:
            continue
        severity, note = severity_for_port(port)
        proto = rec.get("proto") or "tcp"
        description = "Открытый порт {port}/{proto}".format(port=port, proto=proto)
        if note:
            description += " ({note})".format(note=note)
        findings.append({
            "target": rec.get("ip") or rec.get("hostname") or "unknown",
            "sources": ["masscan"],
            "type": "port",
            "protocol": proto,
            "port": int(port),
            "service": None,
            "product": None,
            "version": None,
            "state": rec.get("status") or "open",
            "severity": severity,
            "cwe": None,
            "cve": None,
            "description": description,
        })
    return findings


def normalize_nmap(data):
    """Данные Nmap (формат C++/Python парсера) -> находки единой схемы."""
    findings = []
    for host in data.get("hosts", []):
        target = host.get("address") or host.get("hostname") or "unknown"
        for port in host.get("ports", []):
            if port.get("state") != "open":
                continue
            port_id = port.get("port")
            proto = port.get("protocol") or "tcp"
            service = port.get("service") or ""
            product = port.get("product") or ""
            version = port.get("version") or ""

            port_severity, _ = severity_for_port(port_id)
            svc_severity = severity_for_service(service)
            severity = port_severity
            if svc_severity:
                severity = _max_severity(severity, svc_severity)

            known_service = bool(service and service not in ("unknown", "tcpwrapped"))
            ftype = "service" if known_service else "port"

            parts = []
            if product:
                parts.append(product)
            elif known_service:
                parts.append(service)
            if version:
                parts.append(version)
            label = " ".join(parts) if parts else "служба не определена"
            if port.get("tunnel") == "ssl" and "ssl" not in label.lower():
                label += " (SSL/TLS)"
            description = "{label} на порту {port}/{proto}".format(
                label=label, port=port_id, proto=proto)

            findings.append({
                "target": target,
                "sources": ["nmap"],
                "type": ftype,
                "protocol": proto,
                "port": port_id,
                "service": service or None,
                "product": product or None,
                "version": version or None,
                "state": "open",
                "severity": severity,
                "cwe": None,
                "cve": None,
                "description": description,
            })

            # Результаты NSE-скриптов — отдельные находки
            for script in port.get("scripts", []):
                output = (script.get("output") or "").strip()
                if not output:
                    continue
                script_id = script.get("id") or "unknown"
                trimmed = output if len(output) <= 500 else output[:500] + "..."
                findings.append({
                    "target": target,
                    "sources": ["nmap"],
                    "type": "script",
                    "protocol": proto,
                    "port": port_id,
                    "service": service or None,
                    "product": None,
                    "version": None,
                    "state": "open",
                    "severity": "info",
                    "cwe": None,
                    "cve": None,
                    "description": "Nmap script {sid}: {out}".format(
                        sid=script_id, out=trimmed),
                })
    return findings


def normalize_nikto(records):
    """Сырые записи Nikto -> находки единой схемы."""
    findings = []
    for rec in records:
        msg = rec.get("msg") or ""
        severity, cwe = classify_nikto(msg, rec.get("categories") or [])
        target = rec.get("ip") or rec.get("hostname") or "unknown"
        url = rec.get("url") or ""
        description = msg
        if url and url not in msg:
            description = "{msg} [{url}]".format(msg=msg, url=url)
        findings.append({
            "target": target,
            "sources": ["nikto"],
            "type": "vulnerability",
            "protocol": "tcp",
            "port": rec.get("port"),
            "service": "http" if rec.get("port") in (80, 443, 8080, 8443) else None,
            "product": None,
            "version": None,
            "state": "found",
            "severity": severity,
            "cwe": cwe,
            "cve": None,
            "description": description,
        })
    return findings


# -----------------------------------------------------------------------------
# Корреляция (слияние дублей) и статистика
# -----------------------------------------------------------------------------


def _merge_findings(base, extra):
    """Слияние двух находок об одном и том же порте одной цели."""
    # Приоритеты ИСХОДНЫХ источников (до объединения списков)
    base_priority = SOURCE_PRIORITY.get(base["sources"][0], 0)
    extra_priority = SOURCE_PRIORITY.get(extra["sources"][0], 0)

    # Источники: объединение с сортировкой по приоритету
    merged_sources = set(base["sources"]) | set(extra["sources"])
    base["sources"] = sorted(
        merged_sources,
        key=lambda s: -SOURCE_PRIORITY.get(s, 0))

    base["severity"] = _max_severity(base["severity"], extra["severity"])

    # Более информативный источник (nmap) дополняет данные о службе
    for field in ("service", "product", "version"):
        if not base.get(field) and extra.get(field):
            base[field] = extra[field]
        elif extra.get(field) and extra_priority > base_priority:
            base[field] = extra[field]

    if extra["type"] == "service" and base["type"] == "port":
        base["type"] = "service"

    # Описание берём от более информативного источника
    if extra_priority > base_priority:
        base["description"] = extra["description"]

    if not base.get("cwe") and extra.get("cwe"):
        base["cwe"] = extra["cwe"]


def correlate(findings):
    """Объединение дублей (цель+протокол+порт) и назначение идентификаторов."""
    port_map = {}
    rest = []
    for finding in findings:
        if (finding["type"] in ("port", "service")
                and finding.get("port") is not None):
            key = (finding["target"], finding.get("protocol") or "tcp",
                   finding["port"])
            existing = port_map.get(key)
            if existing is None:
                port_map[key] = finding
            else:
                _merge_findings(existing, finding)
        else:
            rest.append(finding)

    merged = list(port_map.values()) + rest
    merged.sort(key=lambda f: (f["target"], f.get("port") or 0,
                               f["type"], f["description"]))
    for number, finding in enumerate(merged, 1):
        finding["id"] = "F{num:03d}".format(num=number)
        finding["severity_weight"] = SEVERITY_WEIGHT[finding["severity"]]
    return merged


def build_stats(findings, targets):
    """Сводная статистика по находкам."""
    by_severity = {key: 0 for key in SEVERITY_ORDER}
    by_scanner = {}
    by_target = {}
    open_ports = 0
    for finding in findings:
        by_severity[finding["severity"]] = by_severity.get(finding["severity"], 0) + 1
        by_target[finding["target"]] = by_target.get(finding["target"], 0) + 1
        # находка может быть подтверждена несколькими сканерами
        for source in finding["sources"]:
            by_scanner[source] = by_scanner.get(source, 0) + 1
        if (finding["type"] in ("port", "service")
                and finding.get("state") == "open"):
            open_ports += 1
    return {
        "total": len(findings),
        "by_severity": by_severity,
        "by_scanner": by_scanner,
        "by_target": by_target,
        "open_ports": open_ports,
        "targets": len(targets),
    }


def normalize_all(per_file_findings):
    """Нормализация полного набора: корреляция + статистика.

    per_file_findings — список (путь_файла, список_находок_до_корреляции).
    Возвращает (findings, stats).
    """
    everything = []
    for _, file_findings in per_file_findings:
        everything.extend(file_findings)
    findings = correlate(everything)
    targets = sorted({f["target"] for f in findings})
    return findings, build_stats(findings, targets)
