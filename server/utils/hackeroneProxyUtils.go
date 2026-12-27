package utils

import (
	"encoding/json"
	"fmt"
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

// refuseHackerOne answers in the shape every caller of these routes reads. upstream is HackerOne's own
// status, or 0 when the request never got that far.
func refuseHackerOne(w http.ResponseWriter, status, upstream int, message string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(map[string]interface{}{
		"success":          false,
		"message":          message,
		"hackerone_status": upstream,
	})
}

func hackeroneStatusMessage(status int) string {
	switch {
	case status == http.StatusUnauthorized:
		return "HackerOne did not accept this API key. Check the username and the token."
	case status == http.StatusForbidden:
		return "HackerOne does not let this API key read this. Check what the key may do."
	case status == http.StatusNotFound:
		return "HackerOne does not know this program."
	case status == http.StatusTooManyRequests:
		return "HackerOne got too many requests. Wait a minute, then try again."
	case status >= 500:
		return fmt.Sprintf("HackerOne has a problem right now (HTTP %d). Try again later.", status)
	default:
		return fmt.Sprintf("HackerOne answered with HTTP %d. Try again later.", status)
	}
}

// askHackerOne sends one request with the caller's key and returns the JSON answer. When there is none,
// it has written the reason to w and ok is false. A list always has a data field.
func askHackerOne(w http.ResponseWriter, r *http.Request, apiKey, targetURL string, list bool) (body []byte, ok bool) {
	username, token, _ := strings.Cut(strings.TrimSpace(apiKey), ":")
	if username == "" || token == "" || strings.Contains(token, ":") {
		refuseHackerOne(w, http.StatusBadRequest, 0, "Enter the API key as username:token.")
		return nil, false
	}

	req, err := http.NewRequestWithContext(r.Context(), http.MethodGet, targetURL, nil)
	if err != nil {
		refuseHackerOne(w, http.StatusInternalServerError, 0, "Could not prepare the request to HackerOne.")
		return nil, false
	}
	req.SetBasicAuth(username, token)
	req.Header.Set("Accept", "application/json")

	resp, err := hackeroneHTTPClient.Do(req)
	if err != nil {
		refuseHackerOne(w, http.StatusBadGateway, 0, "Could not reach HackerOne. Check the internet connection of this server.")
		return nil, false
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		if wait := resp.Header.Get("Retry-After"); wait != "" {
			w.Header().Set("Retry-After", wait)
		}
		refuseHackerOne(w, hackeroneReplyStatus(resp.StatusCode), resp.StatusCode, hackeroneStatusMessage(resp.StatusCode))
		return nil, false
	}

	if body, err = ReadAllLimited(resp.Body, hackeroneMaxRespBytes); err != nil {
		refuseHackerOne(w, http.StatusBadGateway, resp.StatusCode, "The answer from HackerOne broke off. Try again.")
		return nil, false
	}
	var answer map[string]json.RawMessage
	if json.Unmarshal(body, &answer) != nil || (list && answer["data"] == nil) {
		refuseHackerOne(w, http.StatusBadGateway, resp.StatusCode, "The answer did not come from the HackerOne API. A proxy or a login page may be in between.")
		return nil, false
	}
	return body, true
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

	if _, ok := askHackerOne(w, r, requestData.APIKey, hackeroneAPIBaseURL+"?page%5Bsize%5D=1", true); !ok {
		return
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]interface{}{
		"success": true,
		"message": "API key is valid",
	})
}

func GetHackerOneProgram(w http.ResponseWriter, r *http.Request) {
	targetURL, err := buildHackerOneProgramURL(r.URL.Query().Get("handle"))
	if err != nil {
		refuseHackerOne(w, http.StatusBadRequest, 0, "A HackerOne handle has only letters, numbers, - and _.")
		return
	}
	if body, ok := askHackerOne(w, r, r.Header.Get("X-HackerOne-API-Key"), targetURL, false); ok {
		w.Header().Set("Content-Type", "application/json")
		w.Write(body)
	}
}

func ListHackerOnePrograms(w http.ResponseWriter, r *http.Request) {
	targetURL, err := buildHackerOneProgramsListURL(
		r.URL.Query().Get("page[size]"),
		r.URL.Query().Get("page[number]"),
	)
	if err != nil {
		refuseHackerOne(w, http.StatusBadRequest, 0, err.Error())
		return
	}
	if body, ok := askHackerOne(w, r, r.Header.Get("X-HackerOne-API-Key"), targetURL, true); ok {
		w.Header().Set("Content-Type", "application/json")
		w.Write(body)
	}
}
