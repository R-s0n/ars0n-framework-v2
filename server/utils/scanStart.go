package utils

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"

	"github.com/gorilla/mux"
)

const (
	scanStartResponseCap   = 4096
	scanStartPlacementPeek = 1 << 20
)

type scanStartResponseRecorder struct {
	http.ResponseWriter
	status int
	buf    bytes.Buffer
}

func (rec *scanStartResponseRecorder) WriteHeader(code int) {
	rec.status = code
	rec.ResponseWriter.WriteHeader(code)
}

func (rec *scanStartResponseRecorder) Write(p []byte) (int, error) {
	if rec.status == 0 {
		rec.status = http.StatusOK
	}
	if rem := scanStartResponseCap - rec.buf.Len(); rem > 0 {
		if len(p) <= rem {
			rec.buf.Write(p)
		} else {
			rec.buf.Write(p[:rem])
		}
	}
	return rec.ResponseWriter.Write(p)
}

// Flush forwards http.Flusher if the underlying ResponseWriter supports it.
func (rec *scanStartResponseRecorder) Flush() {
	if f, ok := rec.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func startViaForUser(user *AuthUser) string {
	if user == nil {
		return ""
	}
	if user.AuthMethod == "session" {
		return "browser"
	}
	if user.AuthMethod == "token" {
		switch user.TokenClientType {
		case "mcp", "api", "extension":
			return user.TokenClientType
		}
		return "api"
	}
	return "browser"
}

func placementAllowedForKind(kind ScanKind, candidate string) string {
	candidate = strings.TrimSpace(candidate)
	if candidate == "" {
		return ""
	}
	for _, p := range kind.Placements {
		if p == candidate {
			return candidate
		}
	}
	return ""
}

func extractStartPlacement(r *http.Request) string {
	if r == nil || r.Body == nil {
		return ""
	}
	body := r.Body
	raw, err := io.ReadAll(io.LimitReader(body, scanStartPlacementPeek))
	// Put back what was read in front of what was not, so the handler gets the whole body even when it
	// is larger than the peek (a CeWL wordlist or uploaded Nuclei templates).
	r.Body = struct {
		io.Reader
		io.Closer
	}{io.MultiReader(bytes.NewReader(raw), body), body}
	if err != nil || len(bytes.TrimSpace(raw)) == 0 {
		return ""
	}
	var obj struct {
		Placement string `json:"placement"`
	}
	if json.Unmarshal(raw, &obj) != nil {
		return ""
	}
	return strings.TrimSpace(obj.Placement)
}

func extractRunIDFromStartBody(body []byte, idField string) string {
	var out map[string]interface{}
	if json.Unmarshal(body, &out) != nil {
		return ""
	}
	if idField != "" {
		if v, ok := out[idField].(string); ok && strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	for _, key := range []string{"scan_id", "scanID", "run_id", "session_id", "id"} {
		if v, ok := out[key].(string); ok && strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

// recordScanStartFn is injectable for unit tests that verify ScanStartMiddleware without a database.
var recordScanStartFn = RecordScanStart

// ScanStartMiddleware records started_via, started_by_user_id and optional validated placement in
// scan_run_meta whenever a registered scan start route answers 2xx.
func ScanStartMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		route := mux.CurrentRoute(r)
		if route == nil {
			next.ServeHTTP(w, r)
			return
		}
		tmpl, err := route.GetPathTemplate()
		if err != nil {
			next.ServeHTTP(w, r)
			return
		}
		kind, sr, ok := ScanKindByStartRoute(tmpl, r.Method)
		if !ok {
			next.ServeHTTP(w, r)
			return
		}

		placement := placementAllowedForKind(kind, extractStartPlacement(r))
		rec := &scanStartResponseRecorder{ResponseWriter: w}
		next.ServeHTTP(rec, r)

		status := rec.status
		if status == 0 {
			status = http.StatusOK
		}
		if status < 200 || status > 299 {
			return
		}
		runID := extractRunIDFromStartBody(rec.buf.Bytes(), sr.IDField)
		if runID == "" {
			return
		}
		user := AuthUserFromContext(r.Context())
		info := StartInfo{
			Via:       startViaForUser(user),
			Placement: placement,
		}
		if user != nil {
			info.UserID = user.ID
		}
		if kind.MemoryOnly {
			if kind.Key == "detected_flow_run" {
				detectedFlowRuns.setStartMeta(runID, info)
			}
			return
		}
		recordScanStartFn(context.Background(), kind.Key, runID, info)
	})
}

// placementForAutoScanStep maps an Auto scan step name to its Wildcard section slug (4.2.11).
func placementForAutoScanStep(step string) string {
	switch step {
	case "amass":
		return "wildcard/active-enumeration"
	case "sublist3r", "assetfinder", "gau", "ctl", "subfinder":
		return "wildcard/subdomain-scraping"
	case "httpx":
		return "wildcard/consolidate-round-1"
	case "shuffledns", "shuffledns_cewl":
		return "wildcard/brute-force"
	case "httpx_round2":
		return "wildcard/consolidate-round-2"
	case "gospider", "subdomainizer":
		return "wildcard/javascript-discovery"
	case "httpx_round3":
		return "wildcard/consolidate-round-3"
	case "nuclei-screenshot":
		return "wildcard/overview"
	case "metadata":
		return "wildcard/decision-point"
	case "nuclei":
		return "wildcard/nuclei"
	default:
		return ""
	}
}
