package utils

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const (
	hackeroneAPIBaseURL     = "https://api.hackerone.com/v1/hackers/programs"
	hackeroneHTTPTimeout    = 30 * time.Second
	hackeroneMaxRespBytes   = 20 << 20 // 20 MB
	hackeroneMaxReqBytes    = 1 << 20  // 1 MB
	hackeroneMaxPageSize    = 100
	hackeroneDefaultPerPage = 100
)

var (
	hackeroneHandlePattern = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_-]{0,99}$`)
	hackeroneHTTPClient    = &http.Client{Timeout: hackeroneHTTPTimeout}
)

func buildHackerOneProgramURL(handle string) (string, error) {
	handle = strings.TrimSpace(handle)
	if !hackeroneHandlePattern.MatchString(handle) {
		return "", fmt.Errorf("invalid HackerOne program handle")
	}
	u, err := url.Parse(hackeroneAPIBaseURL + "/" + url.PathEscape(handle))
	if err != nil {
		return "", err
	}
	q := url.Values{}
	q.Set("include", "structured_scopes")
	u.RawQuery = q.Encode()
	return u.String(), nil
}

func buildHackerOneProgramsListURL(rawPageSize, rawPageNumber string) (string, error) {
	size := hackeroneDefaultPerPage
	if strings.TrimSpace(rawPageSize) != "" {
		parsed, err := strconv.Atoi(strings.TrimSpace(rawPageSize))
		if err != nil || parsed < 1 || parsed > hackeroneMaxPageSize {
			return "", fmt.Errorf("page[size] must be an integer between 1 and %d", hackeroneMaxPageSize)
		}
		size = parsed
	}

	q := url.Values{}
	q.Set("page[size]", strconv.Itoa(size))

	if strings.TrimSpace(rawPageNumber) != "" {
		parsed, err := strconv.Atoi(strings.TrimSpace(rawPageNumber))
		if err != nil || parsed < 1 || parsed > 10000 {
			return "", fmt.Errorf("page[number] must be a positive integer")
		}
		q.Set("page[number]", strconv.Itoa(parsed))
	}

	u, err := url.Parse(hackeroneAPIBaseURL)
	if err != nil {
		return "", err
	}
	u.RawQuery = q.Encode()
	return u.String(), nil
}

// hackeroneReplyStatus passes HackerOne's status on, except a 401 or 403: from this API those speak
// about the framework's own session, not about the HackerOne key.
func hackeroneReplyStatus(upstream int) int {
	if upstream == http.StatusUnauthorized || upstream == http.StatusForbidden {
		return http.StatusBadGateway
	}
	return upstream
}

func TestHackerOneAPIKey(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, hackeroneMaxReqBytes)
	var requestData struct {
		APIKey string `json:"api_key"`
	}

	if err := json.NewDecoder(r.Body).Decode(&requestData); err != nil {
		http.Error(w, "Invalid request body", http.StatusBadRequest)
		return
	}

	parts := strings.Split(requestData.APIKey, ":")
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		http.Error(w, "Invalid API key format", http.StatusBadRequest)
		return
	}

	username := parts[0]
	token := parts[1]

	req, err := http.NewRequestWithContext(r.Context(), http.MethodGet, hackeroneAPIBaseURL+"?page%5Bsize%5D=1", nil)
	if err != nil {
		http.Error(w, "Failed to create request", http.StatusInternalServerError)
		return
	}

	req.SetBasicAuth(username, token)
	req.Header.Set("Accept", "application/json")

	resp, err := hackeroneHTTPClient.Do(req)
	if err != nil {
		http.Error(w, "Failed to connect to HackerOne API", http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(hackeroneReplyStatus(resp.StatusCode))

	if resp.StatusCode == http.StatusOK {
		json.NewEncoder(w).Encode(map[string]interface{}{
			"success": true,
			"message": "API key is valid",
		})
	} else {
		json.NewEncoder(w).Encode(map[string]interface{}{
			"success": false,
			"message": "Invalid API credentials",
		})
	}
}

func GetHackerOneProgram(w http.ResponseWriter, r *http.Request) {
	apiKey := r.Header.Get("X-HackerOne-API-Key")
	if apiKey == "" {
		http.Error(w, "API key required", http.StatusBadRequest)
		return
	}

	parts := strings.Split(apiKey, ":")
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		http.Error(w, "Invalid API key format", http.StatusBadRequest)
		return
	}

	username := parts[0]
	token := parts[1]

	programHandle := r.URL.Query().Get("handle")
	if programHandle == "" {
		http.Error(w, "Program handle required", http.StatusBadRequest)
		return
	}

	targetURL, err := buildHackerOneProgramURL(programHandle)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	req, err := http.NewRequestWithContext(r.Context(), http.MethodGet, targetURL, nil)
	if err != nil {
		http.Error(w, "Failed to create request", http.StatusInternalServerError)
		return
	}

	req.SetBasicAuth(username, token)
	req.Header.Set("Accept", "application/json")

	resp, err := hackeroneHTTPClient.Do(req)
	if err != nil {
		http.Error(w, "Failed to connect to HackerOne API", http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()

	body, err := ReadAllLimited(resp.Body, hackeroneMaxRespBytes)
	if err != nil {
		http.Error(w, "Failed to read response", http.StatusBadGateway)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(hackeroneReplyStatus(resp.StatusCode))
	w.Write(body)
}

func ListHackerOnePrograms(w http.ResponseWriter, r *http.Request) {
	apiKey := r.Header.Get("X-HackerOne-API-Key")
	if apiKey == "" {
		http.Error(w, "API key required", http.StatusBadRequest)
		return
	}

	parts := strings.Split(apiKey, ":")
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		http.Error(w, "Invalid API key format", http.StatusBadRequest)
		return
	}

	username := parts[0]
	token := parts[1]

	targetURL, err := buildHackerOneProgramsListURL(
		r.URL.Query().Get("page[size]"),
		r.URL.Query().Get("page[number]"),
	)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	req, err := http.NewRequestWithContext(r.Context(), http.MethodGet, targetURL, nil)
	if err != nil {
		http.Error(w, "Failed to create request", http.StatusInternalServerError)
		return
	}

	req.SetBasicAuth(username, token)
	req.Header.Set("Accept", "application/json")

	resp, err := hackeroneHTTPClient.Do(req)
	if err != nil {
		http.Error(w, "Failed to connect to HackerOne API", http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()

	body, err := ReadAllLimited(resp.Body, hackeroneMaxRespBytes)
	if err != nil {
		http.Error(w, "Failed to read response", http.StatusBadGateway)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(hackeroneReplyStatus(resp.StatusCode))
	w.Write(body)
}
