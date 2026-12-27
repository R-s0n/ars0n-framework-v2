package utils

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"github.com/google/uuid"
	"github.com/gorilla/mux"
)

const ffufCustomWordlistDir = "/app/wordlists/ffuf"

// isSafeFFUFWordlistPath ensures candidate resolves strictly inside baseDir (no .. traversal,
// no symlink escape, and never baseDir itself) before any filesystem deletion is attempted.
func isSafeFFUFWordlistPath(baseDir, candidate string) (string, bool) {
	if strings.TrimSpace(candidate) == "" || strings.ContainsRune(candidate, '\x00') {
		return "", false
	}
	absBase, err := filepath.Abs(baseDir)
	if err != nil {
		return "", false
	}
	absCand, err := filepath.Abs(candidate)
	if err != nil {
		return "", false
	}
	rel, err := filepath.Rel(absBase, absCand)
	if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
		return "", false
	}

	// If baseDir and candidate exist on disk, verify resolved realpaths as well to stop symlink escapes.
	if realBase, err := filepath.EvalSymlinks(absBase); err == nil {
		if realCand, err := filepath.EvalSymlinks(absCand); err == nil {
			realRel, rerr := filepath.Rel(realBase, realCand)
			if rerr != nil || realRel == "." || realRel == ".." || strings.HasPrefix(realRel, ".."+string(filepath.Separator)) || filepath.IsAbs(realRel) {
				return "", false
			}
			return realCand, true
		}
	}
	return absCand, true
}

// FFUFConfig is what SaveFFUFConfig decodes into and re-marshals, so a field missing from this
// struct is silently discarded on save. That is how headerFuzzValue and cookieFuzzValue, which the
// config modal has always collected, never reached the database: they round-tripped through a
// struct that had no place to put them. Anything the modal sends must have a field here.
type FFUFConfig struct {
	URL      string              `json:"url"`
	Method   string              `json:"method"`
	Headers  []map[string]string `json:"headers"`
	Cookies  string              `json:"cookies"`
	PostData string              `json:"postData"`

	// Which phases a scan runs, and what each fuzzes with.
	//
	// FuzzEndpoints is a pointer with omitempty so that a config saved before this field existed,
	// or written by the WAF Probe's Apply, comes back with the key absent rather than false. A
	// plain bool would decode those to false, the modal would adopt it as the operator's choice,
	// and the next save would permanently turn path fuzzing off for a target nobody touched.
	// A pointer to false still serialises, so an explicit "off" survives.
	FuzzEndpoints    *bool  `json:"fuzzEndpoints,omitempty"`
	FuzzHeaders      bool   `json:"fuzzHeaders"`
	FuzzCookies      bool   `json:"fuzzCookies"`
	HeaderWordlistID string `json:"headerWordlistId"`
	CookieWordlistID string `json:"cookieWordlistId"`
	HeaderFuzzValue  string `json:"headerFuzzValue"`
	CookieFuzzValue  string `json:"cookieFuzzValue"`

	HTTP2 bool `json:"http2"`
	// Same reasoning as FuzzEndpoints: absent must not read as "the operator turned it off".
	FollowRedirects   *bool  `json:"followRedirects,omitempty"`
	Timeout           int    `json:"timeout"`
	WordlistID        string `json:"wordlistId"`
	CustomWordlist    string `json:"customWordlist"`
	WordlistName      string `json:"wordlistName"`
	Extensions        string `json:"extensions"`
	Keyword           string `json:"keyword"`
	MatchStatusCodes  string `json:"matchStatusCodes"`
	MatchLines        string `json:"matchLines"`
	MatchSize         string `json:"matchSize"`
	MatchWords        string `json:"matchWords"`
	MatchRegex        string `json:"matchRegex"`
	MatcherMode       string `json:"matcherMode"`
	FilterStatusCodes string `json:"filterStatusCodes"`
	FilterLines       string `json:"filterLines"`
	FilterSize        string `json:"filterSize"`
	FilterWords       string `json:"filterWords"`
	FilterRegex       string `json:"filterRegex"`
	FilterMode        string `json:"filterMode"`
	Threads           int    `json:"threads"`
	RateLimit         int    `json:"rateLimit"`
	Delay             string `json:"delay"`
	MaxTime           int    `json:"maxTime"`
	Verbose           bool   `json:"verbose"`
	AutoCalibrate     *bool  `json:"autoCalibrate,omitempty"`
	Recursion         bool   `json:"recursion"`
	RecursionDepth    int    `json:"recursionDepth"`
	ProxyURL          string `json:"proxyURL"`
	ClientCert        string `json:"clientCert"`
	ClientKey         string `json:"clientKey"`
	StopOnAll         bool   `json:"stopOnAll"`
	StopOn403         bool   `json:"stopOn403"`
	StopOnErrors      bool   `json:"stopOnErrors"`
}

type FFUFWordlist struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	Path string `json:"path"`
	Size int    `json:"size"`
}

func SaveFFUFConfig(w http.ResponseWriter, r *http.Request) {
	vars := mux.Vars(r)
	scopeTargetID := vars["scope_target_id"]

	var config FFUFConfig
	if err := json.NewDecoder(r.Body).Decode(&config); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	configJSON, err := json.Marshal(config)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}

	query := `
		INSERT INTO ffuf_configs (scope_target_id, config)
		VALUES ($1, $2)
		ON CONFLICT (scope_target_id)
		DO UPDATE SET config = $2, updated_at = NOW()
	`

	_, err = dbPool.Exec(context.Background(), query, scopeTargetID, configJSON)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]string{"status": "success"})
}

func GetFFUFConfig(w http.ResponseWriter, r *http.Request) {
	vars := mux.Vars(r)
	scopeTargetID := vars["scope_target_id"]

	var configJSON []byte
	query := `SELECT config FROM ffuf_configs WHERE scope_target_id = $1`
	err := dbPool.QueryRow(context.Background(), query, scopeTargetID).Scan(&configJSON)

	if err != nil {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]interface{}{})
		return
	}

	var config FFUFConfig
	if err := UnmarshalConfigTolerant(configJSON, &config); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	// A nil slice marshals to JSON null, and the config modal renders this list directly. Sending
	// null instead of [] threw on the first .map() and blanked the whole modal.
	if config.Headers == nil {
		config.Headers = []map[string]string{}
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(config)
}

// readableWordlistPath gives a wordlist that was stored under a name ffuf cannot read a plain one, and
// returns the path to use. New uploads never need it.
func readableWordlistPath(id, stored string) (string, error) {
	if !strings.ContainsAny(filepath.Base(stored), ",:") {
		return stored, nil
	}
	current, ok := isSafeFFUFWordlistPath(ffufCustomWordlistDir, stored)
	if !ok {
		return "", fmt.Errorf("the wordlist is stored outside the wordlist folder. Upload it again")
	}
	renamed := filepath.Join(filepath.Dir(current), id+".txt")
	if err := os.Rename(current, renamed); err != nil {
		return "", fmt.Errorf("ffuf cannot read a wordlist with a comma or colon in its name. Rename the file and upload it again")
	}
	if _, err := dbPool.Exec(context.Background(),
		`UPDATE ffuf_wordlists SET path = $1 WHERE id = $2`, renamed, id); err != nil {
		// Put back, or the row would point at a file that is no longer there.
		_ = os.Rename(renamed, current)
		return "", err
	}
	return renamed, nil
}

func UploadFFUFWordlist(w http.ResponseWriter, r *http.Request) {
	err := r.ParseMultipartForm(50 << 20)
	if err != nil {
		http.Error(w, "Failed to parse multipart form", http.StatusBadRequest)
		return
	}

	file, handler, err := r.FormFile("wordlist")
	if err != nil {
		http.Error(w, "Failed to get file from form", http.StatusBadRequest)
		return
	}
	defer file.Close()

	wordlistID := uuid.New().String()
	wordlistDir := ffufCustomWordlistDir

	if err := os.MkdirAll(wordlistDir, 0755); err != nil {
		http.Error(w, "Failed to create wordlist directory", http.StatusInternalServerError)
		return
	}

	filename := filepath.Base(handler.Filename)
	// Stored under its id alone. ffuf splits the -w value on commas and colons, so a name that contains
	// one points it at a file that does not exist. The name column keeps the original.
	filepath := filepath.Join(wordlistDir, wordlistID+".txt")

	dst, err := os.Create(filepath)
	if err != nil {
		http.Error(w, "Failed to create file", http.StatusInternalServerError)
		return
	}
	defer dst.Close()

	if _, err := io.Copy(dst, file); err != nil {
		http.Error(w, "Failed to save file", http.StatusInternalServerError)
		return
	}

	fileInfo, err := dst.Stat()
	if err != nil {
		http.Error(w, "Failed to get file info", http.StatusInternalServerError)
		return
	}

	lineCount := 0
	content, err := os.ReadFile(filepath)
	if err == nil {
		for _, b := range content {
			if b == '\n' {
				lineCount++
			}
		}
	}

	query := `
		INSERT INTO ffuf_wordlists (id, name, path, size, file_size)
		VALUES ($1, $2, $3, $4, $5)
	`

	_, err = dbPool.Exec(context.Background(), query, wordlistID, filename, filepath, lineCount, fileInfo.Size())
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}

	wordlist := FFUFWordlist{
		ID:   wordlistID,
		Name: filename,
		Path: filepath,
		Size: lineCount,
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(wordlist)
}

func GetFFUFWordlists(w http.ResponseWriter, r *http.Request) {
	var wordlists = []FFUFWordlist{}

	possiblePaths := []string{
		"/app/wordlists/ffuf-wordlist-5000.txt",
		"./wordlists/ffuf-wordlist-5000.txt",
		"../wordlists/ffuf-wordlist-5000.txt",
	}

	var builtInWordlist string
	for _, path := range possiblePaths {
		if _, err := os.Stat(path); err == nil {
			builtInWordlist = path
			break
		}
	}

	if builtInWordlist != "" {
		content, err := os.ReadFile(builtInWordlist)
		lineCount := 0
		if err == nil {
			for _, b := range content {
				if b == '\n' {
					lineCount++
				}
			}
		}
		wordlists = append(wordlists, FFUFWordlist{
			ID:   "builtin-default",
			Name: "Default",
			Path: builtInWordlist,
			Size: lineCount,
		})
	}

	possibleSmallPath := []string{
		"/app/wordlists/ffuf-wordlist-default-small.txt",
		"./wordlists/ffuf-wordlist-default-small.txt",
		"../wordlists/ffuf-wordlist-default-small.txt",
	}

	var smallWordlist string
	for _, path := range possibleSmallPath {
		if _, err := os.Stat(path); err == nil {
			smallWordlist = path
			break
		}
	}

	if smallWordlist != "" {
		content, err := os.ReadFile(smallWordlist)
		lineCount := 0
		if err == nil {
			for _, b := range content {
				if b == '\n' {
					lineCount++
				}
			}
		}
		wordlists = append(wordlists, FFUFWordlist{
			ID:   "builtin-small",
			Name: "Small",
			Path: smallWordlist,
			Size: lineCount,
		})
	}

	possibleLongPath := []string{
		"/app/wordlists/ffuf-wordlist-default-long.txt",
		"./wordlists/ffuf-wordlist-default-long.txt",
		"../wordlists/ffuf-wordlist-default-long.txt",
	}

	var longWordlist string
	for _, path := range possibleLongPath {
		if _, err := os.Stat(path); err == nil {
			longWordlist = path
			break
		}
	}

	if longWordlist != "" {
		content, err := os.ReadFile(longWordlist)
		lineCount := 0
		if err == nil {
			for _, b := range content {
				if b == '\n' {
					lineCount++
				}
			}
		}
		wordlists = append(wordlists, FFUFWordlist{
			ID:   "builtin-large",
			Name: "Large",
			Path: longWordlist,
			Size: lineCount,
		})
	}

	query := `
		SELECT id, name, path, size
		FROM ffuf_wordlists
		ORDER BY created_at DESC
	`

	rows, err := dbPool.Query(context.Background(), query)
	if err == nil {
		defer rows.Close()
		for rows.Next() {
			var wl FFUFWordlist
			if err := rows.Scan(&wl.ID, &wl.Name, &wl.Path, &wl.Size); err != nil {
				continue
			}
			wordlists = append(wordlists, wl)
		}
	}

	if wordlists == nil {
		wordlists = []FFUFWordlist{}
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(wordlists)
}

func DeleteFFUFWordlist(w http.ResponseWriter, r *http.Request) {
	vars := mux.Vars(r)
	wordlistID := vars["wordlist_id"]

	if strings.HasPrefix(wordlistID, "builtin-") {
		http.Error(w, "Cannot delete built-in wordlists", http.StatusBadRequest)
		return
	}

	var storedPath string
	query := `SELECT path FROM ffuf_wordlists WHERE id = $1`
	err := dbPool.QueryRow(context.Background(), query, wordlistID).Scan(&storedPath)
	if err != nil {
		http.Error(w, "Wordlist not found", http.StatusNotFound)
		return
	}

	safePath, ok := isSafeFFUFWordlistPath(ffufCustomWordlistDir, storedPath)
	if !ok {
		log.Printf("[FFUF] [SECURITY] Refused to delete wordlist path outside %s: %q", ffufCustomWordlistDir, storedPath)
		http.Error(w, "Refusing to delete wordlist path outside allowed directory", http.StatusBadRequest)
		return
	}

	if err := os.Remove(safePath); err != nil && !os.IsNotExist(err) {
		log.Printf("[FFUF] [WARN] Failed to remove wordlist file %s: %v", safePath, err)
	}

	deleteQuery := `DELETE FROM ffuf_wordlists WHERE id = $1`
	_, err = dbPool.Exec(context.Background(), deleteQuery, wordlistID)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]string{"status": "success"})
}
