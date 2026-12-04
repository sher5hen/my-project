# -*- coding: utf-8 -*-
"""
Движок экспертных правил ИАС БИ «Argus».

Правила хранятся во внешнем YAML-файле (rules/rules.yaml) и загружаются
во время работы — изменение базы правил не требует правки кода.

Семантика правила:
  * условия (conditions) проверяются по полям находки и объединяются по И;
  * правило срабатывает, если не менее min_count находок удовлетворяют
    всем условиям;
  * сработавшее правило вносит risk_score (0..10) в оценку риска.

Агрегация решения:
  risk = min(10, max(риск сработавших правил)
                  + 0.25 * (число доп. категорий правил))
  инцидент подтверждён, если risk >= threshold.
"""

import re

import yaml

# Допустимые операторы условий
OPERATORS = {"eq", "ne", "in", "nin", "contains", "regex", "gte", "lte", "exists"}

# Допустимые поля находок (для валидации правил)
FINDING_FIELDS = {
    "id", "target", "sources", "type", "protocol", "port", "service",
    "product", "version", "state", "severity", "severity_weight", "cwe",
    "cve", "description",
}

# Надбавка к риску за каждую дополнительную категорию сработавших правил
RISK_BONUS_PER_CATEGORY = 0.25


class RulesError(Exception):
    """Ошибка в базе экспертных правил."""


class Rule:
    """Одно экспертное правило."""

    def __init__(self, data):
        required = ("id", "name", "category", "risk_score", "conditions")
        for key in required:
            if key not in data:
                raise RulesError("правило без обязательного поля '{key}': {data}"
                                 .format(key=key, data=data))
        self.id = str(data["id"])
        self.name = data["name"]
        self.category = data["category"]
        self.risk_score = float(data["risk_score"])
        self.description = data.get("description", "")
        self.min_count = int(data.get("min_count", 1))
        self.enabled = bool(data.get("enabled", True))
        self.recommendations = list(data.get("recommendations", []))
        self.conditions = list(data["conditions"])

        if not (0.0 <= self.risk_score <= 10.0):
            raise RulesError("правило {rid}: risk_score вне диапазона 0..10"
                             .format(rid=self.id))
        if self.min_count < 1:
            raise RulesError("правило {rid}: min_count должен быть >= 1"
                             .format(rid=self.id))
        if not self.conditions:
            raise RulesError("правило {rid}: список условий пуст"
                             .format(rid=self.id))
        for cond in self.conditions:
            if not all(key in cond for key in ("field", "operator", "value")):
                raise RulesError("правило {rid}: условие без field/operator/value"
                                 .format(rid=self.id))
            if cond["operator"] not in OPERATORS:
                raise RulesError("правило {rid}: неизвестный оператор '{op}'"
                                 .format(rid=self.id, op=cond["operator"]))
            if cond["field"] not in FINDING_FIELDS:
                raise RulesError("правило {rid}: неизвестное поле '{field}'"
                                 .format(rid=self.id, field=cond["field"]))

    def matches(self, finding):
        """Находка удовлетворяет всем условиям правила?"""
        return all(check_condition(finding, cond) for cond in self.conditions)

    def as_dict(self):
        return {
            "id": self.id,
            "name": self.name,
            "category": self.category,
            "risk_score": self.risk_score,
            "description": self.description,
            "min_count": self.min_count,
            "enabled": self.enabled,
            "conditions": self.conditions,
            "recommendations": self.recommendations,
        }


def check_condition(finding, cond):
    """Проверка одного условия по одной находке."""
    field = cond["field"]
    operator = cond["operator"]
    value = cond["value"]
    actual = finding.get(field)

    if operator == "exists":
        present = actual is not None and actual != "" and actual != []
        return present == bool(value)

    if actual is None:
        return False

    if operator == "eq":
        return actual == value
    if operator == "ne":
        return actual != value
    if operator == "in":
        return actual in value
    if operator == "nin":
        return actual not in value
    if operator == "contains":
        return str(value).lower() in str(actual).lower()
    if operator == "regex":
        try:
            return re.search(str(value), str(actual), re.IGNORECASE) is not None
        except re.error:
            return False
    if operator in ("gte", "lte"):
        try:
            number = float(actual)
        except (TypeError, ValueError):
            return False
        return number >= float(value) if operator == "gte" \
            else number <= float(value)
    return False


class ExpertSystem:
    """Экспертная система: применение правил к набору находок."""

    def __init__(self, rules_path):
        with open(rules_path, "r", encoding="utf-8") as fh:
            data = yaml.safe_load(fh)

        if not isinstance(data, dict) or "rules" not in data:
            raise RulesError("файл правил {path}: нет секции 'rules'"
                             .format(path=rules_path))
        self.threshold = float(data.get("threshold", 7.0))
        if not (0.0 <= self.threshold <= 10.0):
            raise RulesError("threshold вне диапазона 0..10")

        self.rules = []
        seen_ids = set()
        for item in data["rules"]:
            rule = Rule(item)
            if rule.id in seen_ids:
                raise RulesError("дубликат идентификатора правила {rid}"
                                 .format(rid=rule.id))
            seen_ids.add(rule.id)
            self.rules.append(rule)

    def enabled_rules(self):
        return [rule for rule in self.rules if rule.enabled]

    def get_rules_data(self):
        """База правил в виде словаря (для --rules-json и REST API)."""
        return {
            "threshold": self.threshold,
            "rules_total": len(self.rules),
            "rules_enabled": len(self.enabled_rules()),
            "rules": [rule.as_dict() for rule in self.rules],
        }

    def evaluate(self, findings):
        """Применение правил к находкам.

        Возвращает словарь с ключами rules_triggered и incident —
        в формате итогового отчёта системы.
        """
        triggered = []
        for rule in self.enabled_rules():
            matched = [f for f in findings if rule.matches(f)]
            if len(matched) >= rule.min_count:
                triggered.append((rule, matched))

        triggered.sort(key=lambda item: (-item[0].risk_score, item[0].id))

        if triggered:
            max_risk = max(rule.risk_score for rule, _ in triggered)
            categories = {rule.category for rule, _ in triggered}
            risk_score = round(
                min(10.0, max_risk
                    + RISK_BONUS_PER_CATEGORY * (len(categories) - 1)), 1)
        else:
            risk_score = 0.0
            categories = set()

        detected = risk_score >= self.threshold
        risk_level = self._risk_level(risk_score)

        recommendations = []
        seen_recs = set()
        for rule, _ in triggered:
            for rec in rule.recommendations:
                if rec not in seen_recs:
                    seen_recs.add(rec)
                    recommendations.append(rec)

        rules_triggered = [
            {
                "id": rule.id,
                "name": rule.name,
                "category": rule.category,
                "risk_score": rule.risk_score,
                "description": rule.description,
                "matched_count": len(matched),
                "matched": [f["id"] for f in matched],
                "recommendations": rule.recommendations,
            }
            for rule, matched in triggered
        ]

        incident = {
            "detected": detected,
            "risk_score": risk_score,
            "risk_level": risk_level,
            "threshold": self.threshold,
            "categories": sorted(categories),
            "triggered_rule_ids": [rule.id for rule, _ in triggered],
            "recommendations": recommendations,
            "decision": self._decision_text(detected, risk_score,
                                            risk_level, len(triggered)),
        }
        return {"rules_triggered": rules_triggered, "incident": incident}

    @staticmethod
    def _risk_level(risk_score):
        if risk_score >= 9.0:
            return "critical"
        if risk_score >= 7.0:
            return "high"
        if risk_score >= 4.0:
            return "medium"
        if risk_score > 0:
            return "low"
        return "none"

    def _decision_text(self, detected, risk_score, risk_level, rules_count):
        if detected:
            return ("Инцидент подтверждён: сработало правил: {count}; "
                    "итоговая оценка риска {risk:.1f} из 10 (уровень «{level}», "
                    "порог {thr:.1f}). Требуются меры по рекомендациям."
                    .format(count=rules_count, risk=risk_score, level=risk_level,
                            thr=self.threshold))
        if rules_count:
            return ("Инцидент не подтверждён: оценка риска {risk:.1f} из 10 "
                    "ниже порога {thr:.1f} (сработало правил: {count}). "
                    "Рекомендуется устранить замечания в плановом порядке."
                    .format(risk=risk_score, thr=self.threshold,
                            count=rules_count))
        return ("Инцидент не подтверждён: признаков, соответствующих базе "
                "экспертных правил, не обнаружено (порог {thr:.1f})."
                .format(thr=self.threshold))
