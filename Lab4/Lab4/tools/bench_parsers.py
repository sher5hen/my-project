#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Бенчмарк парсеров Nmap XML: C++ (cpp/nmap_xml_parser) vs Python (fallback).

Генерирует синтетический Nmap XML заданного объёма и замеряет время
разбора обоими парсерами. Обосновывает применение C++-компонента.

Запуск (из корня проекта, после `make cpp`):

    python3 tools/bench_parsers.py
    python3 tools/bench_parsers.py --hosts 5000 --ports 40 --repeats 5
"""

import argparse
import json
import os
import statistics
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))), "core"))
from parsers import parse_nmap_xml_text  # noqa: E402


def generate_xml(hosts, ports_per_host):
    """Синтетический Nmap XML: hosts хостов по ports_per_host портов."""
    host_blocks = []
    for h in range(hosts):
        port_xml = []
        for p in range(ports_per_host):
            port_number = 1 + (h * ports_per_host + p) % 65535
            port_xml.append(
                '<port protocol="tcp" portid="{n}">'
                '<state state="open" reason="syn-ack" reason_ttl="63"/>'
                '<service name="http" product="nginx" version="1.24.0" '
                'method="probed" conf="10"/>'
                '</port>'.format(n=port_number))
        host_blocks.append(
            '<host starttime="1700000000" endtime="1700000030">'
            '<status state="up" reason="syn-ack" reason_ttl="63"/>'
            '<address addr="10.{a}.{b}.{c}" addrtype="ipv4"/>'
            '<hostnames><hostname name="host{h}.example.local" type="PTR"/>'
            '</hostnames><ports>{ports}</ports></host>'.format(
                a=1 + h // 65536 % 256, b=1 + h // 256 % 256,
                c=1 + h % 256, h=h, ports="".join(port_xml)))
    return ('<?xml version="1.0" encoding="UTF-8"?>\n'
            '<nmaprun scanner="nmap" args="nmap -sV -oX - 10.0.0.0/8" '
            'start="1700000000" version="7.94" xmloutputversion="1.05">\n'
            '{hosts}\n</nmaprun>\n'.format(hosts="\n".join(host_blocks)))


def time_cpp(binary, xml_path, repeats):
    timings = []
    for _ in range(repeats):
        start = time.perf_counter()
        proc = subprocess.run([binary, xml_path], capture_output=True)
        elapsed = time.perf_counter() - start
        if proc.returncode != 0:
            raise RuntimeError("C++ парсер завершился с ошибкой")
        timings.append(elapsed)
    return timings


def time_python(xml_path, repeats):
    timings = []
    for _ in range(repeats):
        with open(xml_path, "r", encoding="utf-8") as fh:
            text = fh.read()
        start = time.perf_counter()
        parse_nmap_xml_text(text)
        timings.append(time.perf_counter() - start)
    return timings


def main():
    parser = argparse.ArgumentParser(
        description="Бенчмарк C++ и Python парсеров Nmap XML")
    parser.add_argument("--hosts", type=int, default=3000,
                        help="число хостов в синтетическом XML (по умолчанию 3000)")
    parser.add_argument("--ports", type=int, default=25,
                        help="портов на хост (по умолчанию 25)")
    parser.add_argument("--repeats", type=int, default=3,
                        help="повторов замера (по умолчанию 3)")
    args = parser.parse_args()

    project_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    cpp_bin = os.path.join(project_root, "bin", "nmap_xml_parser")
    if not os.path.isfile(cpp_bin):
        print("Ошибка: C++ парсер не собран. Выполните: make cpp",
              file=sys.stderr)
        return 2

    xml = generate_xml(args.hosts, args.ports)
    total_ports = args.hosts * args.ports
    size_mb = len(xml.encode("utf-8")) / 1024 / 1024

    with tempfile.NamedTemporaryFile("w", suffix=".xml", delete=False,
                                     encoding="utf-8") as tmp:
        tmp.write(xml)
        xml_path = tmp.name

    try:
        cpp_times = time_cpp(cpp_bin, xml_path, args.repeats)
        py_times = time_python(xml_path, args.repeats)

        cpp_best = min(cpp_times)
        py_best = min(py_times)
        speedup = py_best / cpp_best if cpp_best > 0 else float("inf")

        print("=" * 68)
        print("  ИАС БИ «Argus» — бенчмарк парсеров Nmap XML")
        print("=" * 68)
        print("Объём: {hosts} хостов x {ports} портов = {ports_total} портов, "
              "{size:.1f} МБ XML".format(hosts=args.hosts, ports=args.ports,
                                         ports_total=total_ports,
                                         size=size_mb))
        print("Повторов: {n} (в таблице — лучший результат)".format(
            n=args.repeats))
        print("-" * 68)
        print("{:<28} {:>12} {:>14}".format("Парсер", "Время, с",
                                            "Портов/с"))
        print("-" * 68)
        print("{:<28} {:>12.3f} {:>14,.0f}".format(
            "C++ (nmap_xml_parser)", cpp_best, total_ports / cpp_best))
        print("{:<28} {:>12.3f} {:>14,.0f}".format(
            "Python (xml.etree)", py_best, total_ports / py_best))
        print("-" * 68)
        print("Ускорение C++ относительно Python: {x:.1f}x".format(x=speedup))
        print("Медианы: C++ {c:.3f} с, Python {p:.3f} с".format(
            c=statistics.median(cpp_times), p=statistics.median(py_times)))
        print("=" * 68)
    finally:
        os.unlink(xml_path)
    return 0


if __name__ == "__main__":
    sys.exit(main())
