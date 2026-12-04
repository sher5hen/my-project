# =============================================================================
# ИАС БИ «Argus» — сборка всех компонентов
# -----------------------------------------------------------------------------
# Цели:
#   make            — собрать всё (C++, Go, Java)
#   make cpp        — только C++ парсер Nmap XML
#   make go         — только REST API на Go
#   make java       — только менеджер правил на Java
#   make python     — проверить зависимости Python (PyYAML)
#   make demo       — собрать и запустить демонстрацию (run_demo.sh)
#   make evaluate   — оценка качества детекции (Precision/Recall/F1)
#   make api-run    — запустить REST API на :8080
#   make bench      — бенчмарк C++ vs Python парсеров Nmap XML
#   make rules      — показать базу правил (Java RuleManager)
#   make clean      — удалить результаты сборки
# =============================================================================

CXX      ?= g++
CXXFLAGS := -O2 -std=c++17 -Wall -Wextra
GO       ?= go
JAVAC    ?= javac
JAVA     ?= java
PYTHON   ?= python3

BIN := bin

.PHONY: all cpp go java python demo evaluate api-run bench rules check clean help

all: cpp go java python

# --- C++: высокопроизводительный парсер Nmap XML ------------------------------
$(BIN)/nmap_xml_parser: cpp/nmap_xml_parser.cpp | $(BIN)
	$(CXX) $(CXXFLAGS) -o $@ $<

cpp: $(BIN)/nmap_xml_parser

# --- Go: REST API --------------------------------------------------------------
$(BIN)/argus-api: api/main.go api/go.mod | $(BIN)
	cd api && $(GO) build -o ../$@ .

go: $(BIN)/argus-api

# --- Java: менеджер правил ------------------------------------------------------
$(BIN)/RuleManager.class: java/RuleManager.java | $(BIN)
	$(JAVAC) -d $(BIN) $<

java: $(BIN)/RuleManager.class

# --- Python: проверка зависимостей ---------------------------------------------
python:
	$(PYTHON) -c "import yaml; print('PyYAML', yaml.__version__, '- ядро готово к работе')"

# --- Сценарии использования ----------------------------------------------------
demo: all
	bash run_demo.sh

evaluate:
	$(PYTHON) core/evaluate.py

api-run: go
	./$(BIN)/argus-api -addr :8080

bench: cpp
	$(PYTHON) tools/bench_parsers.py

rules: java
	$(JAVA) -cp $(BIN) RuleManager list rules/rules.yaml

# --- Самопроверка: идентичность C++ и Python парсеров Nmap ---------------------
check: cpp
	$(PYTHON) tools/check_parsers.py

clean:
	rm -rf $(BIN) __pycache__ core/__pycache__ .pytest_cache

$(BIN):
	mkdir -p $(BIN)

help:
	@echo "Цели: all (по умолчанию), cpp, go, java, python, demo, evaluate,"
	@echo "      api-run, bench, rules, check, clean"
