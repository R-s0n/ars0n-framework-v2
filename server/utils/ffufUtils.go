package utils

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/google/uuid"
	"github.com/gorilla/mux"
)

var (
	ffufCustomWordlistDir = "/app/wordlists/ffuf"
	// Where the mounted wordlists folder is, seen from the API: in the container, or in a checkout.
	ffufWordlistFolders = []string{"/app/wordlists", "./wordlists", "../wordlists"}
)

const (
	wordlistUploadMax = 64 << 20
	// Above this a file in the folder is listed without its word count, so the list opens fast.
	wordlistCountMax = 256 << 20
	// The id of a list that is a file in the mounted folder is this and the file name.
	folderWordlistPrefix = "file:"
)

// builtinWordlists are the lists that ship with the framework, by the file they are in.
var builtinWordlists = []FFUFWordlist{
	{ID: "builtin-default", Name: "Default", Path: "ffuf-wordlist-5000.txt"},
	{ID: "builtin-small", Name: "Small", Path: "ffuf-wordlist-default-small.txt"},
	{ID: "builtin-large", Name: "Large", Path: "ffuf-wordlist-default-long.txt"},
	{ID: "builtin-headers", Name: "Header names", Path: "ffuf-headers.txt"},
	{ID: "builtin-cookies", Name: "Cookie names", Path: "ffuf-cookies.txt"},
}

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
	// builtin, uploaded, or folder for a file in the mounted wordlists folder.
	Source string `json:"source"`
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

// inspectWordlist counts the lines of a list and says why a file cannot be one. A last line without a
// line break counts too.
func inspectWordlist(r io.Reader) (lines int, problem string, err error) {
	buf := make([]byte, 64<<10)
	last := byte('\n')
	hasWords := false
	for {
		n, readErr := r.Read(buf)
		chunk := buf[:n]
		if bytes.IndexByte(chunk, 0) >= 0 {
			return 0, "This file is not plain text. Use a text file with one word on each line.", nil
		}
		lines += bytes.Count(chunk, []byte{'\n'})
		if n > 0 {
			last = chunk[n-1]
			hasWords = hasWords || len(bytes.TrimSpace(chunk)) > 0
		}
		if readErr == io.EOF {
			break
		}
		if readErr != nil {
			return 0, "", readErr
		}
	}
	if !hasWords {
		return 0, "This file is empty. Use a text file with one word on each line.", nil
	}
	if last != '\n' {
		lines++
	}
	return lines, "", nil
}

func UploadFFUFWordlist(w http.ResponseWriter, r *http.Request) {
	// A little over the limit, so the form around the file does not count against it.
	r.Body = http.MaxBytesReader(w, r.Body, wordlistUploadMax+1<<20)
	if err := r.ParseMultipartForm(wordlistUploadMax); err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			writeJSONError(w, http.StatusRequestEntityTooLarge, "wordlist_too_large",
				"This file is larger than 64 MB. Copy it into the wordlists folder instead.")
			return
		}
		writeJSONError(w, http.StatusBadRequest, "invalid_body", "Failed to parse multipart form")
		return
	}

	file, handler, err := r.FormFile("wordlist")
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "wordlist_required", "Failed to get file from form")
		return
	}
	defer file.Close()

	lineCount, problem, err := inspectWordlist(file)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "wordlist_unreadable", "Failed to read the file")
		return
	}
	if problem != "" {
		writeJSONError(w, http.StatusBadRequest, "wordlist_refused", problem)
		return
	}
	if _, err := file.Seek(0, io.SeekStart); err != nil {
		writeJSONError(w, http.StatusInternalServerError, "internal_error", "Failed to read the file")
		return
	}

	if err := os.MkdirAll(ffufCustomWordlistDir, 0755); err != nil {
		writeJSONError(w, http.StatusInternalServerError, "internal_error", "Failed to create wordlist directory")
		return
	}

	wordlistID := uuid.New().String()
	filename := filepath.Base(handler.Filename)
	// Stored under its id alone. ffuf splits the -w value on commas and colons, so a name that contains
	// one points it at a file that does not exist. The name column keeps the original.
	path := filepath.Join(ffufCustomWordlistDir, wordlistID+".txt")

	dst, err := os.Create(path)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "internal_error", "Failed to create file")
		return
	}
	written, err := io.Copy(dst, file)
	if closeErr := dst.Close(); err == nil {
		err = closeErr
	}
	if err == nil {
		_, err = dbPool.Exec(context.Background(), `
			INSERT INTO ffuf_wordlists (id, name, path, size, file_size)
			VALUES ($1, $2, $3, $4, $5)`, wordlistID, filename, path, lineCount, written)
	}
	if err != nil {
		os.Remove(path)
		log.Printf("[FFUF] [ERROR] Failed to save wordlist %s: %v", filename, err)
		writeJSONError(w, http.StatusInternalServerError, "internal_error", "Failed to save file")
		return
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(FFUFWordlist{ID: wordlistID, Name: filename, Path: path, Size: lineCount, Source: "uploaded"})
}

// folderWordlist reads one file of the mounted folder. ok is false when it cannot be used as a list.
func folderWordlist(dir string, entry FFUFWordlist) (FFUFWordlist, bool) {
	entry.Path = dir + "/" + entry.Path
	info, err := os.Stat(entry.Path)
	if err != nil || !info.Mode().IsRegular() || info.Size() == 0 {
		return entry, false
	}
	if info.Size() > wordlistCountMax {
		return entry, true
	}
	type counted struct {
		lines int
		ok    bool
	}
	key := fmt.Sprintf("%s|%d|%d", entry.Path, info.Size(), info.ModTime().UnixNano())
	if known, found := wordlistCounts.Load(key); found {
		entry.Size = known.(counted).lines
		return entry, known.(counted).ok
	}
	file, err := os.Open(entry.Path)
	if err != nil {
		return entry, false
	}
	defer file.Close()
	lines, problem, err := inspectWordlist(file)
	if err != nil {
		return entry, false
	}
	entry.Size = lines
	wordlistCounts.Store(key, counted{lines, problem == ""})
	return entry, problem == ""
}

// wordlistCounts remembers the word count of a file until the file changes.
var wordlistCounts sync.Map

// folderWordlistName checks the file name in a folder list id. ffuf splits its -w value at commas and
// colons, and a slash would leave the folder.
func folderWordlistName(id string) (string, bool) {
	name, found := strings.CutPrefix(id, folderWordlistPrefix)
	return name, found && strings.EqualFold(filepath.Ext(name), ".txt") && !strings.HasPrefix(name, ".") &&
		!strings.ContainsAny(name, ",:/\\\x00\r\n")
}

func GetFFUFWordlists(w http.ResponseWriter, r *http.Request) {
	wordlists := []FFUFWordlist{}
	dir := ""
	for _, candidate := range ffufWordlistFolders {
		if info, err := os.Stat(candidate); err == nil && info.IsDir() {
			dir = candidate
			break
		}
	}

	// The canary is one word the scans use themselves, so it is not offered.
	shipped := map[string]bool{"ffuf-canary.txt": true}
	for _, builtin := range builtinWordlists {
		shipped[builtin.Path] = true
		if wl, ok := folderWordlist(dir, builtin); dir != "" && ok {
			wl.Source = "builtin"
			wordlists = append(wordlists, wl)
		}
	}

	rows, err := dbPool.Query(context.Background(), `
		SELECT id, name, path, size
		FROM ffuf_wordlists
		ORDER BY created_at DESC`)
	if err == nil {
		defer rows.Close()
		for rows.Next() {
			wl := FFUFWordlist{Source: "uploaded"}
			if err := rows.Scan(&wl.ID, &wl.Name, &wl.Path, &wl.Size); err != nil {
				continue
			}
			wordlists = append(wordlists, wl)
		}
	}

	if dir != "" {
		entries, _ := os.ReadDir(dir)
		for _, entry := range entries {
			name, ok := folderWordlistName(folderWordlistPrefix + entry.Name())
			if !ok || shipped[name] {
				continue
			}
			if wl, ok := folderWordlist(dir, FFUFWordlist{ID: folderWordlistPrefix + name, Name: name, Path: name, Source: "folder"}); ok {
				wordlists = append(wordlists, wl)
			}
		}
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(wordlists)
}

func DeleteFFUFWordlist(w http.ResponseWriter, r *http.Request) {
	vars := mux.Vars(r)
	wordlistID := vars["wordlist_id"]

	if strings.HasPrefix(wordlistID, "builtin-") {
		writeJSONError(w, http.StatusBadRequest, "wordlist_builtin", "Cannot delete built-in wordlists")
		return
	}
	if strings.HasPrefix(wordlistID, folderWordlistPrefix) {
		writeJSONError(w, http.StatusBadRequest, "wordlist_in_folder",
			"This list is a file in the wordlists folder. Delete the file there.")
		return
	}

	var storedPath string
	query := `SELECT path FROM ffuf_wordlists WHERE id = $1`
	err := dbPool.QueryRow(context.Background(), query, wordlistID).Scan(&storedPath)
	if err != nil {
		writeJSONError(w, http.StatusNotFound, "wordlist_not_found", "Wordlist not found")
		return
	}

	safePath, ok := isSafeFFUFWordlistPath(ffufCustomWordlistDir, storedPath)
	if !ok {
		log.Printf("[FFUF] [SECURITY] Refused to delete wordlist path outside %s: %q", ffufCustomWordlistDir, storedPath)
		writeJSONError(w, http.StatusBadRequest, "wordlist_path_refused", "Refusing to delete wordlist path outside allowed directory")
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
