// =============================================================================
//  ИАС БИ «Argus» — REST API (Go)
// -----------------------------------------------------------------------------
//  Компонент интеграции: позволяет внешним системам (SOC-платформам,
//  сканерам, дашборду) запускать анализ логов и получать результаты
//  по HTTP, а также просматривать базу экспертных правил.
//
//  Эндпоинты:
//    GET  /api/v1/health           — проверка работоспособности;
//    POST /api/v1/analyze          — запуск анализа каталога логов
//                                    (тело: {"input_dir": "...", "name": "..."});
//    GET  /api/v1/analyses         — список выполненных анализов;
//    GET  /api/v1/analyses/{id}    — полный отчёт конкретного анализа;
//    GET  /api/v1/rules            — база экспертных правил в JSON.
//
//  Ядро анализа — Python-модуль core/main.py (вызывается как подпроцесс
//  с флагом --stdout); Nmap XML при наличии бинарника разбирает C++ парсер.
//
//  Сборка:  cd api && go build -o ../bin/argus-api .
//  Запуск:  ./bin/argus-api -addr :8080   (из корня проекта Lab4)
// =============================================================================

package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"time"
)

// Version — версия API (синхронизирована с core/pipeline.py).
const Version = "1.0.0"

// AnalyzeRequest — тело запроса POST /api/v1/analyze.
type AnalyzeRequest struct {
	InputDir string `json:"input_dir"`
	Name     string `json:"name"`
}

// AnalysisMeta — краткое описание анализа для списка.
type AnalysisMeta struct {
	ID            string   `json:"id"`
	Name          string   `json:"name"`
	CreatedAt     string   `json:"created_at"`
	InputDir      string   `json:"input_dir"`
	Detected      bool     `json:"detected"`
	RiskScore     float64  `json:"risk_score"`
	RiskLevel     string   `json:"risk_level"`
	Categories    []string `json:"categories"`
	FindingsTotal int      `json:"findings_total"`
	RulesFired    int      `json:"rules_fired"`
}

// analysis — полный отчёт и его метаданные.
type analysis struct {
	Meta   AnalysisMeta  `json:"meta"`
	Report map[string]any `json:"report"`
}

// apiServer — состояние сервера.
type apiServer struct {
	mu          sync.RWMutex
	analyses    map[string]*analysis
	order       []string
	pythonBin   string
	coreDir     string // каталог core/ (с main.py)
	rulesPath   string
}

// newServer создаёт сервер с путями по умолчанию относительно корня проекта.
func newServer(coreDir, rulesPath, pythonBin string) *apiServer {
	return &apiServer{
		analyses:  make(map[string]*analysis),
		pythonBin: pythonBin,
		coreDir:   coreDir,
		rulesPath: rulesPath,
	}
}

// ---------------------------------------------------------------------------
// Вспомогательные функции HTTP
// ---------------------------------------------------------------------------

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Access-Control-Allow-Origin", "*")
	w.WriteHeader(status)
	encoder := json.NewEncoder(w)
	encoder.SetEscapeHTML(false)
	_ = encoder.Encode(payload)
}

func writeError(w http.ResponseWriter, status int, format string, args ...any) {
	writeJSON(w, status, map[string]any{
		"error": fmt.Sprintf(format, args...),
	})
}

// ---------------------------------------------------------------------------
// Запуск анализа через Python-ядро
// ---------------------------------------------------------------------------

func (s *apiServer) runAnalysis(req AnalyzeRequest) (map[string]any, error) {
	if req.InputDir == "" {
		return nil, fmt.Errorf("не указано поле input_dir")
	}
	info, err := os.Stat(req.InputDir)
	if err != nil {
		return nil, fmt.Errorf("каталог логов недоступен: %v", err)
	}
	if !info.IsDir() && !info.Mode().IsRegular() {
		return nil, fmt.Errorf("input_dir должен быть файлом или каталогом")
	}

	args := []string{
		filepath.Join(s.coreDir, "main.py"),
		"--input", req.InputDir,
		"--rules", s.rulesPath,
		"--stdout",
		"--quiet",
		"--no-files",
	}
	if req.Name != "" {
		args = append(args, "--name", req.Name)
	}

	cmd := exec.Command(s.pythonBin, args...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		tail := stderr.String()
		if len(tail) > 500 {
			tail = tail[len(tail)-500:]
		}
		return nil, fmt.Errorf("ошибка ядра анализа: %v; %s", err, tail)
	}

	var report map[string]any
	if err := json.Unmarshal(stdout.Bytes(), &report); err != nil {
		return nil, fmt.Errorf("не удалось разобрать ответ ядра: %v", err)
	}
	return report, nil
}

// metaFromReport извлекает краткие сведения из полного отчёта.
func metaFromReport(id, name, inputDir string, report map[string]any) AnalysisMeta {
	meta := AnalysisMeta{
		ID:        id,
		Name:      name,
		CreatedAt: time.Now().UTC().Format(time.RFC3339),
		InputDir:  inputDir,
	}
	if incident, ok := report["incident"].(map[string]any); ok {
		if detected, ok := incident["detected"].(bool); ok {
			meta.Detected = detected
		}
		if risk, ok := incident["risk_score"].(float64); ok {
			meta.RiskScore = risk
		}
		if level, ok := incident["risk_level"].(string); ok {
			meta.RiskLevel = level
		}
		if categories, ok := incident["categories"].([]any); ok {
			for _, c := range categories {
				if s, ok := c.(string); ok {
					meta.Categories = append(meta.Categories, s)
				}
			}
		}
	}
	if stats, ok := report["stats"].(map[string]any); ok {
		if total, ok := stats["total"].(float64); ok {
			meta.FindingsTotal = int(total)
		}
	}
	if rules, ok := report["rules_triggered"].([]any); ok {
		meta.RulesFired = len(rules)
	}
	return meta
}

// ---------------------------------------------------------------------------
// Обработчики
// ---------------------------------------------------------------------------

func (s *apiServer) handleHealth(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "метод не поддерживается")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"status":  "ok",
		"system":  "ИАС БИ «Argus» REST API",
		"version": Version,
		"time":    time.Now().UTC().Format(time.RFC3339),
	})
}

func (s *apiServer) handleAnalyze(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "используйте POST")
		return
	}
	var req AnalyzeRequest
	body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		writeError(w, http.StatusBadRequest, "не удалось прочитать тело запроса")
		return
	}
	if err := json.Unmarshal(body, &req); err != nil {
		writeError(w, http.StatusBadRequest, "некорректный JSON: %v", err)
		return
	}

	report, err := s.runAnalysis(req)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "%v", err)
		return
	}

	id := fmt.Sprintf("a-%d", time.Now().UnixNano())
	name := req.Name
	if name == "" {
		if scan, ok := report["scan"].(map[string]any); ok {
			if n, ok := scan["name"].(string); ok {
				name = n
			}
		}
	}
	entry := &analysis{
		Meta:   metaFromReport(id, name, req.InputDir, report),
		Report: report,
	}

	s.mu.Lock()
	s.analyses[id] = entry
	s.order = append(s.order, id)
	s.mu.Unlock()

	log.Printf("анализ %s (%s): detected=%v risk=%.1f",
		id, name, entry.Meta.Detected, entry.Meta.RiskScore)
	writeJSON(w, http.StatusOK, entry)
}

func (s *apiServer) handleAnalyses(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "используйте GET")
		return
	}
	s.mu.RLock()
	list := make([]AnalysisMeta, 0, len(s.order))
	for _, id := range s.order {
		if entry, ok := s.analyses[id]; ok {
			list = append(list, entry.Meta)
		}
	}
	s.mu.RUnlock()
	writeJSON(w, http.StatusOK, map[string]any{
		"total":    len(list),
		"analyses": list,
	})
}

func (s *apiServer) handleAnalysisGet(w http.ResponseWriter, r *http.Request, id string) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "используйте GET")
		return
	}
	s.mu.RLock()
	entry, ok := s.analyses[id]
	s.mu.RUnlock()
	if !ok {
		writeError(w, http.StatusNotFound, "анализ %s не найден", id)
		return
	}
	writeJSON(w, http.StatusOK, entry)
}

func (s *apiServer) handleRules(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "используйте GET")
		return
	}
	cmd := exec.Command(s.pythonBin,
		filepath.Join(s.coreDir, "main.py"),
		"--rules", s.rulesPath,
		"--rules-json",
	)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		tail := stderr.String()
		if len(tail) > 500 {
			tail = tail[len(tail)-500:]
		}
		writeError(w, http.StatusInternalServerError,
			"не удалось загрузить правила: %v; %s", err, tail)
		return
	}
	var rules map[string]any
	if err := json.Unmarshal(stdout.Bytes(), &rules); err != nil {
		writeError(w, http.StatusInternalServerError,
			"не удалось разобрать правила: %v", err)
		return
	}
	writeJSON(w, http.StatusOK, rules)
}

// ---------------------------------------------------------------------------
// Маршрутизация (без внешних фреймворков, совместимо с Go 1.16+)
// ---------------------------------------------------------------------------

func (s *apiServer) route(w http.ResponseWriter, r *http.Request) {
	path := r.URL.Path
	switch {
	case path == "/api/v1/health":
		s.handleHealth(w, r)
	case path == "/api/v1/analyze":
		s.handleAnalyze(w, r)
	case path == "/api/v1/analyses":
		s.handleAnalyses(w, r)
	case len(path) > len("/api/v1/analyses/") &&
		path[:len("/api/v1/analyses/")] == "/api/v1/analyses/":
		s.handleAnalysisGet(w, r, path[len("/api/v1/analyses/"):])
	case path == "/api/v1/rules":
		s.handleRules(w, r)
	default:
		writeError(w, http.StatusNotFound, "маршрут не найден: %s", path)
	}
}

func corsMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Header().Set("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
		w.Header().Set("Access-Control-Allow-Headers", "Content-Type")
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func main() {
	addr := flag.String("addr", ":8080", "адрес прослушивания")
	pythonBin := flag.String("python", "python3", "интерпретатор Python")
	root := flag.String("root", ".", "корень проекта Lab4 (для поиска core/ и rules/)")
	flag.Parse()

	coreDir := filepath.Join(*root, "core")
	rulesPath := filepath.Join(*root, "rules", "rules.yaml")

	if info, err := os.Stat(coreDir); err != nil || !info.IsDir() {
		log.Fatalf("каталог core/ не найден: %s (используйте -root)", coreDir)
	}
	if _, err := os.Stat(rulesPath); err != nil {
		log.Fatalf("файл правил не найден: %s (используйте -root)", rulesPath)
	}

	server := newServer(coreDir, rulesPath, *pythonBin)
	mux := http.NewServeMux()
	mux.HandleFunc("/", server.route)

	log.Printf("ИАС БИ «Argus» REST API v%s", Version)
	log.Printf("Ядро анализа: %s | Правила: %s", coreDir, rulesPath)
	log.Printf("API запущен на http://localhost%s", *addr)
	log.Fatal(http.ListenAndServe(*addr, corsMiddleware(mux)))
}
