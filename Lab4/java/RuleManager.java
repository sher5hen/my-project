// =============================================================================
//  ИАС БИ «Argus» — менеджер экспертных правил (Java)
// -----------------------------------------------------------------------------
//  Утилита командной строки для работы с базой правил rules/rules.yaml:
//    list               — таблица всех правил;
//    stats              — статистика базы (категории, риски, порог);
//    validate           — проверка структуры и семантики правил;
//    get <R-XX>         — детали конкретного правила;
//    export             — база правил в JSON (для интеграции).
//
//  Зависимостей от сторонних библиотек нет: используется встроенный парсер
//  подмножества YAML, рассчитанный на формат файла rules/rules.yaml.
//
//  Сборка:  javac -d bin java/RuleManager.java
//  Запуск:  java -cp bin RuleManager <команда> [путь к rules.yaml]
//           (путь по умолчанию: rules/rules.yaml)
// =============================================================================

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;

public class RuleManager {

    /** Допустимые операторы условий (синхронизировано с core/expert_system.py). */
    private static final Set<String> OPERATORS = Set.of(
            "eq", "ne", "in", "nin", "contains", "regex", "gte", "lte", "exists");

    /** Допустимые поля находок (синхронизировано с core/normalizer.py). */
    private static final Set<String> FIELDS = Set.of(
            "id", "target", "sources", "type", "protocol", "port", "service",
            "product", "version", "state", "severity", "severity_weight",
            "cwe", "cve", "description");

    // =========================================================================
    // Модель правила
    // =========================================================================

    static final class Rule {
        String id = "";
        String name = "";
        String category = "";
        double riskScore;
        String description = "";
        int minCount = 1;
        boolean enabled = true;
        final List<Map<String, Object>> conditions = new ArrayList<>();
        final List<String> recommendations = new ArrayList<>();

        @Override
        public String toString() {
            return String.format("[%s] %s — %s, риск %.1f, условий: %d",
                    id, name, category, riskScore, conditions.size());
        }
    }

    static final class RulesFile {
        double threshold;
        final List<Rule> rules = new ArrayList<>();
    }

    // =========================================================================
    // Парсер подмножества YAML (формат rules/rules.yaml)
    // =========================================================================

    static final class YamlParseException extends Exception {
        YamlParseException(String message) { super(message); }
    }

    static String stripComment(String line) throws YamlParseException {
        boolean inQuote = false;
        char quote = 0;
        for (int i = 0; i < line.length(); i++) {
            char c = line.charAt(i);
            if (inQuote) {
                if (c == quote) inQuote = false;
            } else if (c == '"' || c == '\'') {
                inQuote = true;
                quote = c;
            } else if (c == '#') {
                return line.substring(0, i).trim();
            }
        }
        return line.trim();
    }

    static int indentOf(String line) {
        int spaces = 0;
        while (spaces < line.length() && line.charAt(spaces) == ' ') spaces++;
        return spaces;
    }

    /** Разбор значения YAML: строка в кавычках, число, логическое, список [a, b]. */
    static Object parseValue(String raw) {
        String value = raw.trim();
        if (value.startsWith("[") && value.endsWith("]")) {
            String inner = value.substring(1, value.length() - 1).trim();
            List<Object> list = new ArrayList<>();
            if (inner.isEmpty()) return list;
            for (String part : inner.split(",")) {
                Object item = parseValue(part);
                if (item != null) list.add(item);
            }
            return list;
        }
        if ((value.startsWith("\"") && value.endsWith("\"") && value.length() >= 2)
                || (value.startsWith("'") && value.endsWith("'") && value.length() >= 2)) {
            return value.substring(1, value.length() - 1);
        }
        if (value.equalsIgnoreCase("true")) return Boolean.TRUE;
        if (value.equalsIgnoreCase("false")) return Boolean.FALSE;
        try {
            if (value.matches("-?\\d+")) return Integer.valueOf(value);
            return Double.valueOf(value);
        } catch (NumberFormatException e) {
            return value;
        }
    }

    /** Парсер файла rules.yaml. Поддерживает ровно ту структуру, которая
     *  используется в данном проекте (2 пробела на уровень, список rules). */
    static RulesFile parseRulesFile(Path path) throws IOException, YamlParseException {
        List<String> lines = Files.readAllLines(path, StandardCharsets.UTF_8);
        RulesFile result = new RulesFile();
        Rule current = null;
        Map<String, Object> currentCondition = null;

        for (int number = 0; number < lines.size(); number++) {
            String raw = lines.get(number);
            String line = stripComment(raw);
            if (line.isEmpty()) continue;
            int indent = indentOf(raw);

            if (indent == 0) {
                if (line.startsWith("threshold:")) {
                    Object value = parseValue(line.substring("threshold:".length()));
                    if (value instanceof Number) {
                        result.threshold = ((Number) value).doubleValue();
                    } else {
                        throw new YamlParseException(
                                "строка " + (number + 1) + ": threshold должен быть числом");
                    }
                } else if (line.startsWith("rules:")) {
                    current = null;
                }
                continue;
            }

            if (line.startsWith("- id:") || line.startsWith("-id:")) {
                current = new Rule();
                result.rules.add(current);
                currentCondition = null;
                current.id = String.valueOf(parseValue(
                        line.substring(line.indexOf(':') + 1)));
            } else if (current == null) {
                continue;
            } else if (line.startsWith("name:")) {
                current.name = String.valueOf(parseValue(line.substring(5)));
            } else if (line.startsWith("category:")) {
                current.category = String.valueOf(parseValue(line.substring(9)));
            } else if (line.startsWith("risk_score:")) {
                Object value = parseValue(line.substring(11));
                if (value instanceof Number) {
                    current.riskScore = ((Number) value).doubleValue();
                } else {
                    throw new YamlParseException(
                            "строка " + (number + 1) + ": risk_score должен быть числом (правило "
                                    + current.id + ")");
                }
            } else if (line.startsWith("description:")) {
                current.description = String.valueOf(parseValue(line.substring(12)));
            } else if (line.startsWith("min_count:")) {
                Object value = parseValue(line.substring(10));
                if (value instanceof Number) {
                    current.minCount = ((Number) value).intValue();
                }
            } else if (line.startsWith("enabled:")) {
                current.enabled = Boolean.parseBoolean(line.substring(8).trim());
            } else if (line.startsWith("conditions:")) {
                currentCondition = null;
            } else if (line.startsWith("recommendations:")) {
                currentCondition = null;
            } else if (line.startsWith("- field:")) {
                currentCondition = new LinkedHashMap<>();
                current.conditions.add(currentCondition);
                currentCondition.put("field",
                        String.valueOf(parseValue(line.substring(8))));
            } else if (line.startsWith("operator:") && currentCondition != null) {
                currentCondition.put("operator",
                        String.valueOf(parseValue(line.substring(9))));
            } else if (line.startsWith("value:") && currentCondition != null) {
                currentCondition.put("value", parseValue(line.substring(6)));
            } else if (line.startsWith("- ") && currentCondition == null) {
                String item = line.substring(2).trim();
                Object parsed = parseValue(item);
                current.recommendations.add(parsed == null ? item : parsed.toString());
            }
        }
        return result;
    }

    // =========================================================================
    // Валидация
    // =========================================================================

    static List<String> validate(RulesFile file) {
        List<String> problems = new ArrayList<>();
        if (file.threshold < 0 || file.threshold > 10) {
            problems.add("threshold вне диапазона 0..10: " + file.threshold);
        }
        if (file.rules.isEmpty()) {
            problems.add("база правил пуста");
        }
        Map<String, Boolean> seen = new TreeMap<>();
        for (Rule rule : file.rules) {
            String prefix = "правило " + rule.id + ": ";
            if (rule.id.isEmpty() || !rule.id.matches("R-\\d+")) {
                problems.add(prefix + "некорректный идентификатор (ожидается R-XX)");
            }
            if (seen.containsKey(rule.id)) {
                problems.add(prefix + "дубликат идентификатора");
            }
            seen.put(rule.id, true);
            if (rule.name.isEmpty()) problems.add(prefix + "пустое имя");
            if (rule.category.isEmpty()) problems.add(prefix + "пустая категория");
            if (rule.riskScore < 0 || rule.riskScore > 10) {
                problems.add(prefix + "risk_score вне диапазона 0..10: " + rule.riskScore);
            }
            if (rule.minCount < 1) problems.add(prefix + "min_count < 1");
            if (rule.conditions.isEmpty()) {
                problems.add(prefix + "нет условий");
            }
            for (Map<String, Object> condition : rule.conditions) {
                String field = String.valueOf(condition.get("field"));
                String operator = String.valueOf(condition.get("operator"));
                if (!FIELDS.contains(field)) {
                    problems.add(prefix + "неизвестное поле условия: " + field);
                }
                if (!OPERATORS.contains(operator)) {
                    problems.add(prefix + "неизвестный оператор: " + operator);
                }
                if (!condition.containsKey("value")) {
                    problems.add(prefix + "условие без значения (поле " + field + ")");
                }
            }
            if (rule.recommendations.isEmpty()) {
                problems.add(prefix + "нет рекомендаций");
            }
        }
        return problems;
    }

    // =========================================================================
    // Команды
    // =========================================================================

    static void cmdList(RulesFile file) {
        System.out.println("База экспертных правил ИАС БИ «Argus»");
        System.out.println("Порог решения: " + file.threshold
                + " | Всего правил: " + file.rules.size());
        System.out.println();
        System.out.printf("%-6s %-42s %-26s %-6s %-9s %-8s%n",
                "ID", "Название", "Категория", "Риск", "Условий", "Активно");
        System.out.println("-".repeat(105));
        for (Rule rule : file.rules) {
            System.out.printf("%-6s %-42s %-26s %-6.1f %-9d %-8s%n",
                    rule.id, cut(rule.name, 42), cut(rule.category, 26),
                    rule.riskScore, rule.conditions.size(),
                    rule.enabled ? "да" : "нет");
        }
        System.out.println();
    }

    static void cmdStats(RulesFile file) {
        Map<String, List<Rule>> byCategory = new TreeMap<>();
        for (Rule rule : file.rules) {
            byCategory.computeIfAbsent(rule.category, k -> new ArrayList<>()).add(rule);
        }
        double avg = file.rules.stream().mapToDouble(r -> r.riskScore).average().orElse(0);
        double max = file.rules.stream().mapToDouble(r -> r.riskScore).max().orElse(0);
        double min = file.rules.stream().mapToDouble(r -> r.riskScore).min().orElse(0);
        long enabled = file.rules.stream().filter(r -> r.enabled).count();
        int conditions = file.rules.stream().mapToInt(r -> r.conditions.size()).sum();
        int recommendations = file.rules.stream().mapToInt(r -> r.recommendations.size()).sum();

        System.out.println("Статистика базы правил");
        System.out.println("=====================");
        System.out.println("Порог решения об инциденте: " + file.threshold);
        System.out.println("Правил всего / активно:     " + file.rules.size() + " / " + enabled);
        System.out.println("Условий (суммарно):         " + conditions);
        System.out.println("Рекомендаций (суммарно):    " + recommendations);
        System.out.printf("Риск: минимальный %.1f, средний %.2f, максимальный %.1f%n",
                min, avg, max);
        System.out.println();
        System.out.println("Распределение по категориям:");
        byCategory.forEach((category, rules) -> {
            System.out.printf("  %-26s %d правил(о)%n", category, rules.size());
        });
        System.out.println();
    }

    static void cmdGet(RulesFile file, String id) {
        Rule found = null;
        for (Rule rule : file.rules) {
            if (rule.id.equals(id)) { found = rule; break; }
        }
        if (found == null) {
            System.err.println("Правило " + id + " не найдено");
            System.exit(1);
        }
        System.out.println("Правило " + found.id + ": " + found.name);
        System.out.println("=".repeat(80));
        System.out.println("Категория:      " + found.category);
        System.out.printf("Риск:           %.1f%n", found.riskScore);
        System.out.println("Мин. находок:   " + found.minCount);
        System.out.println("Активно:        " + (found.enabled ? "да" : "нет"));
        System.out.println("Описание:       " + found.description);
        System.out.println("Условия (И):");
        for (Map<String, Object> condition : found.conditions) {
            System.out.println("  - " + condition.get("field") + " "
                    + condition.get("operator") + " " + condition.get("value"));
        }
        System.out.println("Рекомендации:");
        for (String rec : found.recommendations) {
            System.out.println("  * " + rec);
        }
        System.out.println();
    }

    static void cmdExport(RulesFile file) {
        StringBuilder json = new StringBuilder();
        json.append("{\n  \"threshold\": ").append(file.threshold).append(",\n");
        json.append("  \"rules_total\": ").append(file.rules.size()).append(",\n");
        json.append("  \"rules\": [\n");
        for (int i = 0; i < file.rules.size(); i++) {
            Rule rule = file.rules.get(i);
            json.append("    {\n");
            json.append("      \"id\": ").append(jsonEscape(rule.id)).append(",\n");
            json.append("      \"name\": ").append(jsonEscape(rule.name)).append(",\n");
            json.append("      \"category\": ").append(jsonEscape(rule.category)).append(",\n");
            json.append("      \"risk_score\": ").append(rule.riskScore).append(",\n");
            json.append("      \"description\": ").append(jsonEscape(rule.description)).append(",\n");
            json.append("      \"min_count\": ").append(rule.minCount).append(",\n");
            json.append("      \"enabled\": ").append(rule.enabled).append(",\n");
            json.append("      \"conditions\": [");
            for (int c = 0; c < rule.conditions.size(); c++) {
                Map<String, Object> condition = rule.conditions.get(c);
                if (c > 0) json.append(", ");
                json.append("{")
                        .append("\"field\": ").append(jsonEscape(String.valueOf(condition.get("field"))))
                        .append(", \"operator\": ").append(jsonEscape(String.valueOf(condition.get("operator"))))
                        .append(", \"value\": ").append(jsonValue(condition.get("value")))
                        .append("}");
            }
            json.append("],\n");
            json.append("      \"recommendations\": [");
            for (int r = 0; r < rule.recommendations.size(); r++) {
                if (r > 0) json.append(", ");
                json.append(jsonEscape(rule.recommendations.get(r)));
            }
            json.append("]\n");
            json.append("    }").append(i < file.rules.size() - 1 ? ",\n" : "\n");
        }
        json.append("  ]\n}\n");
        System.out.println(json);
    }

    static void cmdValidate(RulesFile file) {
        List<String> problems = validate(file);
        if (problems.isEmpty()) {
            System.out.println("OK: база правил валидна ("
                    + file.rules.size() + " правил, порог " + file.threshold + ")");
        } else {
            System.out.println("Найдено проблем: " + problems.size());
            for (String problem : problems) {
                System.out.println("  - " + problem);
            }
            System.exit(1);
        }
    }

    // =========================================================================
    // Вспомогательные методы
    // =========================================================================

    static String cut(String value, int limit) {
        return value.length() <= limit ? value : value.substring(0, limit - 1) + "…";
    }

    static String jsonEscape(String value) {
        StringBuilder out = new StringBuilder("\"");
        for (char c : value.toCharArray()) {
            switch (c) {
                case '"' -> out.append("\\\"");
                case '\\' -> out.append("\\\\");
                case '\n' -> out.append("\\n");
                case '\r' -> out.append("\\r");
                case '\t' -> out.append("\\t");
                default -> {
                    if (c < 0x20) {
                        out.append(String.format("\\u%04x", (int) c));
                    } else {
                        out.append(c);
                    }
                }
            }
        }
        return out.append('"').toString();
    }

    static String jsonValue(Object value) {
        if (value == null) return "null";
        if (value instanceof Number || value instanceof Boolean) return value.toString();
        if (value instanceof List) {
            StringBuilder out = new StringBuilder("[");
            List<?> list = (List<?>) value;
            for (int i = 0; i < list.size(); i++) {
                if (i > 0) out.append(", ");
                out.append(jsonValue(list.get(i)));
            }
            return out.append("]").toString();
        }
        return jsonEscape(value.toString());
    }

    // =========================================================================
    // Точка входа
    // =========================================================================

    static RulesFile loadRules(Path rulesPath) {
        try {
            return parseRulesFile(rulesPath);
        } catch (IOException e) {
            System.err.println("Ошибка чтения " + rulesPath + ": " + e.getMessage());
        } catch (YamlParseException e) {
            System.err.println("Ошибка формата: " + e.getMessage());
        }
        System.exit(2);
        return null; // недостижимо
    }

    public static void main(String[] args) {
        if (args.length < 1) {
            System.out.println("ИАС БИ «Argus» — менеджер экспертных правил");
            System.out.println();
            System.out.println("Использование: java -cp bin RuleManager <команда> [rules.yaml]");
            System.out.println();
            System.out.println("Команды:");
            System.out.println("  list          — таблица всех правил");
            System.out.println("  stats         — статистика базы правил");
            System.out.println("  validate      — проверка корректности правил");
            System.out.println("  get <R-XX>    — детали правила");
            System.out.println("  export        — база правил в JSON");
            System.out.println();
            System.out.println("Путь по умолчанию: rules/rules.yaml");
            System.exit(0);
        }

        String command = args[0];
        // Первый аргумент, не являющийся идентификатором правила — путь к YAML
        Path rulesPath = null;
        for (int i = 1; i < args.length; i++) {
            if (!args[i].startsWith("R-")) {
                rulesPath = Paths.get(args[i]);
                break;
            }
        }
        if (rulesPath == null) rulesPath = Paths.get("rules/rules.yaml");

        if (!Files.isRegularFile(rulesPath)) {
            System.err.println("Ошибка: файл правил не найден: " + rulesPath);
            System.exit(2);
        }

        RulesFile file = loadRules(rulesPath);

        switch (command) {
            case "list" -> cmdList(file);
            case "stats" -> cmdStats(file);
            case "validate" -> cmdValidate(file);
            case "get" -> {
                String ruleId = null;
                for (int i = 1; i < args.length; i++) {
                    if (args[i].startsWith("R-")) { ruleId = args[i]; break; }
                }
                if (ruleId == null) {
                    System.err.println("Укажите идентификатор правила: get R-01");
                    System.exit(1);
                }
                cmdGet(file, ruleId);
            }
            case "export" -> cmdExport(file);
            default -> {
                System.err.println("Неизвестная команда: " + command);
                System.exit(1);
            }
        }
    }
}
