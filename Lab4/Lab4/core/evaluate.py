#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Оценка качества детекции ИАС БИ «Argus» на размеченном наборе сценариев.

Для каждого сценария из dataset/scenarios/<имя> запускается полный
пайплайн анализа; решение системы сравнивается с экспертной разметкой
из dataset/labels.json. Рассчитываются Precision, Recall, F1-мера,
Accuracy и матрица ошибок (TP/FP/FN/TN).

Запуск (из корня проекта):

    python3 core/evaluate.py
    python3 core/evaluate.py --dataset dataset/scenarios --output reports
"""

import argparse
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from pipeline import DEFAULT_RULES, PROJECT_ROOT, SYSTEM_TITLE, VERSION, \
    run_analysis                                        # noqa: E402


class ConfusionMatrix:
    """Матрица ошибок и метрики бинарной классификации."""

    def __init__(self):
        self.tp = 0  # инцидент предсказан и был в разметке
        self.fp = 0  # инцидент предсказан, но разметка: нет
        self.fn = 0  # инцидент не предсказан, но разметка: да
        self.tn = 0  # инцидент не предсказан и не было

    def add(self, predicted, actual):
        if predicted and actual:
            self.tp += 1
        elif predicted and not actual:
            self.fp += 1
        elif not predicted and actual:
            self.fn += 1
        else:
            self.tn += 1

    @property
    def precision(self):
        denominator = self.tp + self.fp
        return self.tp / denominator if denominator else 0.0

    @property
    def recall(self):
        denominator = self.tp + self.fn
        return self.tp / denominator if denominator else 0.0

    @property
    def f1(self):
        p, r = self.precision, self.recall
        return 2 * p * r / (p + r) if (p + r) else 0.0

    @property
    def accuracy(self):
        total = self.tp + self.fp + self.fn + self.tn
        return (self.tp + self.tn) / total if total else 0.0

    def as_dict(self):
        return {
            "precision": round(self.precision, 4),
            "recall": round(self.recall, 4),
            "f1_score": round(self.f1, 4),
            "accuracy": round(self.accuracy, 4),
            "confusion_matrix": {"TP": self.tp, "FP": self.fp,
                                 "FN": self.fn, "TN": self.tn},
        }


def evaluate_dataset(dataset_dir, labels_path, rules_path):
    """Прогон всех сценариев. Возвращает (строки_результатов, метрики)."""
    with open(labels_path, "r", encoding="utf-8") as fh:
        labels = json.load(fh)
    scenario_labels = labels.get("scenarios", {})

    rows = []
    matrix = ConfusionMatrix()
    for scenario in sorted(os.listdir(dataset_dir)):
        path = os.path.join(dataset_dir, scenario)
        if not os.path.isdir(path):
            continue
        if scenario not in scenario_labels:
            print("Предупреждение: сценарий '{name}' отсутствует в разметке, "
                  "пропущен".format(name=scenario), file=sys.stderr)
            continue

        actual = bool(scenario_labels[scenario])
        report = run_analysis(path, rules_path=rules_path, name=scenario)
        predicted = bool(report["incident"]["detected"])
        matrix.add(predicted, actual)

        row = {
            "scenario": scenario,
            "label": actual,
            "predicted": predicted,
            "risk_score": report["incident"]["risk_score"],
            "risk_level": report["incident"]["risk_level"],
            "rules_triggered": len(report["rules_triggered"]),
            "findings_total": report["stats"]["total"],
            "correct": predicted == actual,
        }
        if predicted == actual:
            row["outcome"] = "TP" if predicted else "TN"
        else:
            row["outcome"] = "FP" if predicted else "FN"
        rows.append(row)
    return rows, matrix.as_dict()


def generate_markdown_report(rows, metrics, dataset_dir, rules_path):
    lines = []
    lines.append("# Оценка качества детекции — {title} v{version}".format(
        title=SYSTEM_TITLE, version=VERSION))
    lines.append("")
    lines.append("Набор сценариев: `{dataset}`; база правил: `{rules}`."
                 .format(dataset=dataset_dir, rules=rules_path))
    lines.append("")
    lines.append("| Сценарий | Разметка | Решение системы | Риск | "
                 "Находок | Правил | Итог |")
    lines.append("|---|---|---|---|---|---|---|")
    for row in rows:
        label = "инцидент" if row["label"] else "нет"
        predicted = "инцидент" if row["predicted"] else "нет"
        verdict = "верно" if row["correct"] else "ОШИБКА"
        lines.append("| `{name}` | {label} | {pred} | {risk:.1f} ({level}) "
                     "| {find} | {rules} | {verdict} ({out}) |".format(
                         name=row["scenario"], label=label, pred=predicted,
                         risk=row["risk_score"], level=row["risk_level"],
                         find=row["findings_total"],
                         rules=row["rules_triggered"], verdict=verdict,
                         out=row["outcome"]))
    lines.append("")
    lines.append("## Метрики")
    lines.append("")
    cm = metrics["confusion_matrix"]
    lines.append("| Метрика | Значение |")
    lines.append("|---|---|")
    lines.append("| Precision | {p:.4f} |".format(p=metrics["precision"]))
    lines.append("| Recall | {r:.4f} |".format(r=metrics["recall"]))
    lines.append("| F1-мера | {f:.4f} |".format(f=metrics["f1_score"]))
    lines.append("| Accuracy | {a:.4f} |".format(a=metrics["accuracy"]))
    lines.append("")
    lines.append("Матрица ошибок: TP={tp}, FP={fp}, FN={fn}, TN={tn}"
                 .format(tp=cm["TP"], fp=cm["FP"], fn=cm["FN"], tn=cm["TN"]))
    lines.append("")
    lines.append("TP — инцидент верно обнаружен; FP — ложное срабатывание; "
                 "FN — пропуск инцидента; TN — верно отсутствие инцидента.")
    lines.append("")
    return "\n".join(lines)


def print_console_report(rows, metrics):
    print("=" * 72)
    print("  {title} — оценка качества детекции".format(title=SYSTEM_TITLE))
    print("=" * 72)
    print("{:<28} {:<10} {:<10} {:<8} {:<8}".format(
        "Сценарий", "Разметка", "Решение", "Риск", "Итог"))
    print("-" * 72)
    for row in rows:
        label = "инцидент" if row["label"] else "нет"
        predicted = "инцидент" if row["predicted"] else "нет"
        verdict = ("OK" if row["correct"] else "ОШИБКА") + "/" + row["outcome"]
        print("{:<28} {:<10} {:<10} {:<8} {:<8}".format(
            row["scenario"], label, predicted,
            "{:.1f}".format(row["risk_score"]), verdict))
    print("-" * 72)
    print("Precision: {p:.4f}   Recall: {r:.4f}   F1: {f:.4f}   "
          "Accuracy: {a:.4f}".format(p=metrics["precision"],
                                     r=metrics["recall"],
                                     f=metrics["f1_score"],
                                     a=metrics["accuracy"]))
    cm = metrics["confusion_matrix"]
    print("Матрица ошибок: TP={tp}  FP={fp}  FN={fn}  TN={tn}".format(
        tp=cm["TP"], fp=cm["FP"], fn=cm["FN"], tn=cm["TN"]))
    print("=" * 72)


def build_arg_parser():
    parser = argparse.ArgumentParser(
        description="Оценка качества детекции ИАС БИ «Argus» на размеченных "
                    "сценариях")
    parser.add_argument("--dataset", default=os.path.join(
        PROJECT_ROOT, "dataset", "scenarios"),
        help="каталог со сценариями (по умолчанию dataset/scenarios)")
    parser.add_argument("--labels", default=os.path.join(
        PROJECT_ROOT, "dataset", "labels.json"),
        help="файл разметки (по умолчанию dataset/labels.json)")
    parser.add_argument("--rules", default=DEFAULT_RULES,
                        help="путь к базе правил YAML")
    parser.add_argument("--output", "-o", default=os.path.join(
        PROJECT_ROOT, "reports"),
        help="каталог для файлов evaluation_report.json/.md")
    return parser


def main(argv=None):
    args = build_arg_parser().parse_args(argv)

    if not os.path.isdir(args.dataset):
        print("Ошибка: каталог сценариев не найден: {path}".format(
            path=args.dataset), file=sys.stderr)
        return 2
    if not os.path.isfile(args.labels):
        print("Ошибка: файл разметки не найден: {path}".format(
            path=args.labels), file=sys.stderr)
        return 2

    rows, metrics = evaluate_dataset(args.dataset, args.labels, args.rules)
    if not rows:
        print("Ошибка: не найдено ни одного размеченного сценария",
              file=sys.stderr)
        return 2

    print_console_report(rows, metrics)

    os.makedirs(args.output, exist_ok=True)
    json_path = os.path.join(args.output, "evaluation_report.json")
    md_path = os.path.join(args.output, "evaluation_report.md")
    result = {
        "system": SYSTEM_TITLE,
        "version": VERSION,
        "dataset": os.path.abspath(args.dataset),
        "scenarios_total": len(rows),
        "scenarios": rows,
        "metrics": metrics,
    }
    with open(json_path, "w", encoding="utf-8") as fh:
        json.dump(result, fh, ensure_ascii=False, indent=2)
    with open(md_path, "w", encoding="utf-8") as fh:
        fh.write(generate_markdown_report(rows, metrics, args.dataset,
                                          args.rules))
    print("Отчёты об оценке: {json}\n                  {md}".format(
        json=json_path, md=md_path))
    return 0


if __name__ == "__main__":
    sys.exit(main())
