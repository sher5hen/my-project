# -*- coding: utf-8 -*-
"""
Парсеры выводов сканеров для ИАС БИ «Argus».

Модуль отвечает за этап «парсинг» пайплайна:
  * Masscan (JSON, формат -oJ и построчный NDJSON);
  * Nikto (JSON-массив, JSON-lines, CSV);
  * Nmap XML — через высокопроизводительный C++ парсер
    (cpp/nmap_xml_parser.cpp), при его отсутствии — резервный разбор
    на Python (xml.etree) с идентичным форматом результата.

Формат Nmap-JSON, который возвращают оба варианта парсера:
  {
    "scanner": "nmap",
    "parser": "cpp" | "python",
    "hosts": [
      {
        "address": "192.168.1.10",
        "hostname": "web01.local",
        "ports": [
          {
            "port": 22, "protocol": "tcp", "state": "open",
            "service": "ssh", "product": "OpenSSH", "version": "7.2p2",
            "extrainfo": "...", "tunnel": "",
            "scripts": [{"id": "ssl-enum-ciphers", "output": "..."}]
          }
        ]
      }
    ]
  }
"""

import csv
import io
import json
import os
import shutil
import subprocess
import xml.etree.ElementTree as ET

# -----------------------------------------------------------------------------
# Определение типа сканера по содержимому файла (имя файла не важно)
# -----------------------------------------------------------------------------


def detect_scanner(path):
    """Возвращает 'nmap' | 'masscan' | 'nikto' | None по содержимому файла."""
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            head = fh.read(65536)
    except OSError:
        return None

    if "<nmaprun" in head:
        return "nmap"
    head_lower = head.lower()
    if ('"nikto"' in head_lower or "osvdb" in head_lower
            or "nikto output" in head_lower):
        return "nikto"
    if '"ports"' in head and ('"ip"' in head or '"addr"' in head
                              or "masscan" in head_lower):
        return "masscan"
    return None


# -----------------------------------------------------------------------------
# Вспомогательное: извлечение JSON-объектов верхнего уровня из текста
# -----------------------------------------------------------------------------


def iter_json_objects(text):
    """Извлекает объекты {...} верхнего уровня методом подсчёта скобок.

    Работает и для формата masscan -oJ (массив с записями через запятую),
    и для построчного NDJSON, и для обычного JSON-массива.
    """
    objects = []
    depth = 0
    in_string = False
    escape = False
    start = -1
    for i, ch in enumerate(text):
        if in_string:
            if escape:
                escape = False
            elif ch == "\\":
                escape = True
            elif ch == '"':
                in_string = False
            continue
        if ch == '"':
            in_string = True
            if depth > 0 and start < 0:
                start = i
            continue
        if ch == "{":
            if depth == 0:
                start = i
            depth += 1
        elif ch == "}":
            if depth > 0:
                depth -= 1
                if depth == 0 and start >= 0:
                    objects.append(text[start:i + 1])
                    start = -1
    return objects


# -----------------------------------------------------------------------------
# Masscan
# -----------------------------------------------------------------------------


def parse_masscan(text):
    """Разбор вывода Masscan: список сырых записей об открытых портах."""
    records = []
    for obj in iter_json_objects(text):
        try:
            data = json.loads(obj)
        except json.JSONDecodeError:
            continue
        if not isinstance(data, dict):
            continue
        ip = data.get("ip") or data.get("addr")
        for port_info in data.get("ports") or []:
            if not isinstance(port_info, dict):
                continue
            records.append({
                "ip": ip,
                "port": port_info.get("port"),
                "proto": port_info.get("proto", "tcp"),
                "status": port_info.get("status", "open"),
                "reason": port_info.get("reason"),
                "ttl": port_info.get("ttl"),
            })
    return records


# -----------------------------------------------------------------------------
# Nikto
# -----------------------------------------------------------------------------


def _nikto_item(item, context):
    """Преобразование одной записи Nikto в сырую находку (или None).

    context — словарь с ключами ip/port/hostname, обновляется служебными
    (баннерными) строками вывода Nikto, в которых нет поля msg.
    """
    msg = item.get("msg")
    if not msg:
        # Служебная строка: запоминаем контекст сканирования
        if item.get("nikto") or item.get("host") or item.get("ip"):
            context["ip"] = (item.get("IP") or item.get("ip")
                             or context.get("ip"))
            context["hostname"] = (item.get("hostname")
                                   or context.get("hostname"))
            if item.get("port"):
                context["port"] = item.get("port")
        return None

    ip = item.get("IP") or item.get("ip") or item.get("hostname") \
        or context.get("ip")
    port = item.get("port") or context.get("port")
    try:
        port = int(port) if port is not None else None
    except (TypeError, ValueError):
        port = None

    return {
        "ip": ip,
        "hostname": item.get("hostname") or context.get("hostname"),
        "port": port,
        "method": item.get("method"),
        "url": item.get("url"),
        "msg": str(msg),
        "osvdb": str(item.get("osvdb") or "") or None,
        "categories": item.get("categories") or [],
    }


def _parse_nikto_csv(text):
    """Разбор CSV-вывода Nikto (-Format csv)."""
    reader = csv.reader(io.StringIO(text))
    rows = list(reader)
    if not rows:
        return [], {}

    header = [h.strip().strip('"').lower() for h in rows[0]]
    col = {}
    for idx, name in enumerate(header):
        col[name] = idx

    def get(row, *names):
        for name in names:
            idx = col.get(name)
            if idx is not None and idx < len(row):
                value = row[idx].strip().strip('"')
                if value:
                    return value
        return None

    context = {}
    records = []
    for row in rows[1:]:
        if not any(cell.strip() for cell in row):
            continue
        item = {
            "IP": get(row, "target ip"),
            "hostname": get(row, "hostname"),
            "port": get(row, "port"),
            "method": get(row, "method"),
            "url": get(row, "url"),
            "msg": get(row, "nikto output"),
            "osvdb": None,
            "categories": [],
        }
        if not item["msg"]:
            continue
        record = _nikto_item(item, context)
        if record:
            records.append(record)
    return records, context


def parse_nikto(text):
    """Разбор вывода Nikto: JSON-массив, JSON-lines или CSV.

    Возвращает список сырых записей о выявленных проблемах.
    """
    stripped = text.strip()
    if not stripped:
        return []

    # Вариант 1: файл целиком валидный JSON (массив или объект)
    try:
        data = json.loads(stripped)
        items = []
        if isinstance(data, list):
            items = [x for x in data if isinstance(x, dict)]
        elif isinstance(data, dict):
            vulns = data.get("vulnerabilities")
            if isinstance(vulns, list):
                items = [x for x in vulns if isinstance(x, dict)]
            else:
                items = [data]
        context = {}
        records = []
        for item in items:
            record = _nikto_item(item, context)
            if record:
                records.append(record)
        return records
    except json.JSONDecodeError:
        pass

    # Вариант 2: построчный JSON (стандартный вывод nikto -Format json)
    context = {}
    records = []
    any_parsed = False
    for line in stripped.splitlines():
        line = line.strip().rstrip(",")
        if not line or line in ("[", "]"):
            continue
        try:
            item = json.loads(line)
        except json.JSONDecodeError:
            continue
        any_parsed = True
        if isinstance(item, dict):
            record = _nikto_item(item, context)
            if record:
                records.append(record)
    if any_parsed:
        return records

    # Вариант 3: CSV
    records, _ = _parse_nikto_csv(stripped)
    return records


# -----------------------------------------------------------------------------
# Nmap XML: резервный парсер на Python
# -----------------------------------------------------------------------------


def parse_nmap_xml_text(text):
    """Резервный разбор Nmap XML на Python (тот же формат, что у C++ парсера)."""
    root = ET.fromstring(text)
    hosts = []
    for host in root.findall("host"):
        status = host.find("status")
        if status is not None and status.get("state") != "up":
            continue

        address = ""
        for addr in host.findall("address"):
            addrtype = addr.get("addrtype") or ""
            value = addr.get("addr") or ""
            if addrtype in ("ipv4", "ipv6"):
                if not address or addrtype == "ipv4":
                    address = value
            elif not address and addrtype == "mac":
                address = value

        hostname = ""
        hn = host.find("hostnames/hostname")
        if hn is not None:
            hostname = hn.get("name") or ""

        ports = []
        for pnode in host.findall("ports/port"):
            port = {
                "port": _to_int(pnode.get("portid")),
                "protocol": pnode.get("protocol") or "tcp",
                "state": "",
                "service": "",
                "product": "",
                "version": "",
                "extrainfo": "",
                "tunnel": "",
                "scripts": [],
            }
            state_node = pnode.find("state")
            if state_node is not None:
                port["state"] = state_node.get("state") or ""
            svc = pnode.find("service")
            if svc is not None:
                port["service"] = svc.get("name") or ""
                port["product"] = svc.get("product") or ""
                port["version"] = svc.get("version") or ""
                port["extrainfo"] = svc.get("extrainfo") or ""
                port["tunnel"] = svc.get("tunnel") or ""
            for script in pnode.findall("script"):
                port["scripts"].append({
                    "id": script.get("id") or "",
                    "output": script.get("output") or (script.text or ""),
                })
            ports.append(port)

        hosts.append({"address": address, "hostname": hostname, "ports": ports})

    return {"scanner": "nmap", "parser": "python", "hosts": hosts}


def _to_int(value):
    try:
        return int(value) if value is not None else 0
    except (TypeError, ValueError):
        return 0


# -----------------------------------------------------------------------------
# Nmap XML: вызов C++ парсера с автоматическим откатом на Python
# -----------------------------------------------------------------------------


def find_nmap_binary(project_root):
    """Поиск собранного C++ парсера: $ARGUS_NMAP_BIN, bin/, PATH."""
    candidates = []
    env_bin = os.environ.get("ARGUS_NMAP_BIN")
    if env_bin:
        candidates.append(env_bin)
    candidates.append(os.path.join(project_root, "bin", "nmap_xml_parser"))
    which = shutil.which("nmap_xml_parser")
    if which:
        candidates.append(which)
    for candidate in candidates:
        if candidate and os.path.isfile(candidate) and os.access(candidate, os.X_OK):
            return candidate
    return None


def parse_nmap_file(path, project_root, prefer_cpp=True):
    """Разбор Nmap XML-файла.

    Возвращает кортеж (данные, имя_парсера): данные — dict описанного выше
    формата, имя_парсера — 'cpp' или 'python'.
    """
    if prefer_cpp:
        binary = find_nmap_binary(project_root)
        if binary:
            try:
                proc = subprocess.run(
                    [binary, path],
                    capture_output=True, text=True, timeout=120,
                )
                if proc.returncode == 0:
                    return json.loads(proc.stdout), "cpp"
            except (subprocess.TimeoutExpired, OSError, json.JSONDecodeError):
                pass  # откатываемся на резервный парсер

    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        text = fh.read()
    return parse_nmap_xml_text(text), "python"
