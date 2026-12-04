#!/bin/bash
# =============================================================================
#  ИАС БИ «Argus» — демонстрация полного цикла работы системы
# -----------------------------------------------------------------------------
#  1. Сборка всех компонентов (C++, Go, Java)
#  2. Просмотр базы экспертных правил (Java RuleManager)
#  3. Анализ логов сканера через CLI (Python-ядро + C++ парсер)
#  4. Оценка качества детекции (Precision/Recall/F1)
#  5. Демонстрация REST API (Go): анализ каталога по HTTP
#
#  Запуск: bash run_demo.sh [каталог_логов]
#          (по умолчанию — dataset/scenarios/03_old_apache_git)
# =============================================================================
set -euo pipefail
cd "$(dirname "$0")"

PYTHON=${PYTHON:-python3}
DEMO_INPUT=${1:-dataset/scenarios/03_old_apache_git}
API_PORT=${API_PORT:-8080}

line() { printf '%s\n' "------------------------------------------------------------"; }

echo "=============================================================="
echo "  ИАС БИ «Argus» — демонстрация работы системы"
echo "=============================================================="

# --- 1. Сборка ---------------------------------------------------------------
line
echo "[1/5] Сборка компонентов (C++, Go, Java)..."
make all
echo

# --- 2. База правил (Java) ---------------------------------------------------
line
echo "[2/5] База экспертных правил (Java RuleManager):"
java -cp bin RuleManager stats rules/rules.yaml
echo

# --- 3. Анализ логов (CLI) ---------------------------------------------------
line
echo "[3/5] Анализ логов сканеров: $DEMO_INPUT"
$PYTHON core/main.py --input "$DEMO_INPUT" --name demo --output reports/demo
echo

# --- 4. Оценка качества ------------------------------------------------------
line
echo "[4/5] Оценка качества детекции на размеченных сценариях:"
$PYTHON core/evaluate.py
echo

# --- 5. REST API (Go) --------------------------------------------------------
line
echo "[5/5] REST API (Go): запуск анализа по HTTP..."
API_STARTED=0
if curl -s -o /dev/null --max-time 1 "http://localhost:$API_PORT/api/v1/health"; then
    echo "API уже запущен на порту $API_PORT — используется существующий процесс"
else
    ./bin/argus-api -addr ":$API_PORT" > /tmp/argus_api_demo.log 2>&1 &
    API_PID=$!
    API_STARTED=1
    trap 'kill $API_PID 2>/dev/null || true' EXIT
    sleep 1
fi

echo "POST /api/v1/analyze (сценарий 06_windows_smb_rdp):"
curl -s -X POST "http://localhost:$API_PORT/api/v1/analyze" \
     -H "Content-Type: application/json" \
     -d '{"input_dir": "dataset/scenarios/06_windows_smb_rdp", "name": "api_demo"}' \
     | $PYTHON -c "
import json, sys
data = json.load(sys.stdin)
meta = data['meta']
incident = data['report']['incident']
print('  Вердикт: detected={detected}, риск={risk} ({level})'.format(
    detected=meta['detected'], risk=meta['risk_score'], level=meta['risk_level']))
print('  Категории:', ', '.join(meta['categories']))
print('  Правил сработало: {n} | Находок: {f}'.format(
    n=meta['rules_fired'], f=meta['findings_total']))
"

echo
echo "GET /api/v1/analyses (список анализов):"
curl -s "http://localhost:$API_PORT/api/v1/analyses" \
     | $PYTHON -c "
import json, sys
data = json.load(sys.stdin)
for item in data['analyses']:
    print('  {id} {name}: detected={detected} risk={risk}'.format(
        id=item['id'], name=item['name'], detected=item['detected'],
        risk=item['risk_score']))
"
if [ "$API_STARTED" = "1" ]; then
    kill $API_PID 2>/dev/null || true
    trap - EXIT
fi

echo
echo "=============================================================="
echo "  Демонстрация завершена."
echo "  HTML-отчёт:     reports/demo/report.html"
echo "  Дашборд:        dashboard/index.html (открыть в браузере,"
echo "                  загрузить reports/demo/report.json)"
echo "  Метрики:        reports/evaluation_report.md"
echo "=============================================================="
