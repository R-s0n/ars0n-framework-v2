package utils

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// What the root domain tools with a key have in common: asking their service, telling its refusals apart,
// and saying how much of the answer was read. The services are SecurityTrails, Shodan, Censys and GitHub.

// keyedDefaultPages is how many pages of a search are read unless a target says otherwise. It is low,
// because every page costs credits.
const keyedDefaultPages = 5

// keyedService is one service and the words its scans use.
type keyedService struct {
	Name string
	Key  string // what the service calls its key
	Noun string // what a search returns
	// Denied is shown when the key is right but may not search. %d is the HTTP status.
	Denied string
	// NothingFound says what to try when the service does not know the company.
	NothingFound string
}

type keyedRefusal int

const (
	refusedOther keyedRefusal = iota
	refusedKey
	refusedPlan
	refusedLimit
)

// keyedAPIError is a refusal in words for the scan row.
type keyedAPIError struct {
	Refusal keyedRefusal
	Status  int
	Text    string
}

func (e *keyedAPIError) Error() string { return e.Text }

func keyedRefusalOf(err error) keyedRefusal {
	var refused *keyedAPIError
	if errors.As(err, &refused) {
		return refused.Refusal
	}
	return refusedOther
}

// The services do not agree on their status codes. Shodan answers 401 to a wrong key and to a plan that may
// not search, and GitHub answers 403 to a rate limit, so the message is read as well.
var (
	keyedLimitWords = regexp.MustCompile(`(?i)rate.?limit|too many requests|\bcredits?\b|\bquota\b|limit (?:was |has been )?(?:reached|exceeded)`)
	keyedPlanWords  = regexp.MustCompile(`(?i)membership|upgrade|subscription|permission|not accessible|\b(?:plan|tier)\b`)
	keyedKeyWords   = regexp.MustCompile(`(?i)(?:invalid|bad|wrong|expired|revoked).{0,20}(?:key|token|credentials)|(?:key|token|credentials) (?:is|are) (?:invalid|expired|revoked|not active)`)
)

func classifyKeyedAnswer(status int, message string) keyedRefusal {
	switch {
	case status == http.StatusTooManyRequests:
		return refusedLimit
	case status < 400 || status >= 500:
		return refusedOther
	case keyedLimitWords.MatchString(message):
		return refusedLimit
	case status == http.StatusBadRequest || status == http.StatusUnprocessableEntity:
		// About the search itself. Its message can speak of an invalid token and mean a word of the query.
		return refusedOther
	case keyedKeyWords.MatchString(message):
		return refusedKey
	case keyedPlanWords.MatchString(message), status == http.StatusPaymentRequired, status == http.StatusForbidden:
		return refusedPlan
	case status == http.StatusUnauthorized:
		return refusedKey
	}
	return refusedOther
}

// refuse puts the answer of a service that did not run the search into words.
func (s keyedService) refuse(status int, body []byte, secret string) *keyedAPIError {
	message := keyedAnswerMessage(body, secret)
	refused := &keyedAPIError{Refusal: classifyKeyedAnswer(status, message), Status: status}
	switch refused.Refusal {
	case refusedKey:
		refused.Text = fmt.Sprintf("%s rejected the %s (%d). It is wrong, expired or revoked. Save a new one in Settings, API keys, and run the scan again.", s.Name, s.Key, status)
	case refusedPlan:
		refused.Text = fmt.Sprintf(s.Denied, status)
	case refusedLimit:
		refused.Text = fmt.Sprintf("%[1]s refused more requests (%[2]d). Its rate limit is reached or your allowance is used up. Try again later, or check the allowance in your %[1]s account.", s.Name, status)
	default:
		if status >= 500 {
			refused.Text = fmt.Sprintf("%s has a problem of its own (%d). Try again later.", s.Name, status)
		} else {
			refused.Text = fmt.Sprintf("%s did not accept the search (%d). Check the company name and the settings of this tool.", s.Name, status)
		}
	}
	if message != "" {
		refused.Text += fmt.Sprintf(" %s says: %q.", s.Name, message)
	}
	return refused
}

// keyedAnswerMessage finds the reason in an error body. It returns "" for a web page or anything else that
// is not one of the documented forms.
func keyedAnswerMessage(body []byte, secret string) string {
	var answer struct {
		Message string          `json:"message"`
		Error   json.RawMessage `json:"error"`
		Title   string          `json:"title"`
		Detail  string          `json:"detail"`
		Errors  []struct {
			Message string `json:"message"`
		} `json:"errors"`
	}
	// An unexpected type in one field leaves the others filled in.
	_ = json.Unmarshal(body, &answer)

	parts := []string{answer.Message}
	var text string
	var nested struct {
		Message string `json:"message"`
		Reason  string `json:"reason"`
	}
	if json.Unmarshal(answer.Error, &text) == nil {
		parts = append(parts, text)
	} else if json.Unmarshal(answer.Error, &nested) == nil {
		parts = append(parts, nested.Message, nested.Reason)
	}
	if answer.Detail != "" {
		parts = append(parts, answer.Detail)
	} else {
		parts = append(parts, answer.Title)
	}
	for _, item := range answer.Errors {
		parts = append(parts, item.Message)
	}

	var said []string
	for _, part := range parts {
		if part = strings.TrimSuffix(strings.Join(strings.Fields(part), " "), "."); part != "" {
			said = append(said, part)
		}
	}
	message := strings.Join(said, ". ")
	if secret != "" {
		message = strings.ReplaceAll(message, secret, "***")
	}
	if runes := []rune(message); len(runes) > 300 {
		message = string(runes[:300]) + "..."
	}
	return message
}

// unanswered puts a request that got no answer into words. The error of the HTTP client names the whole
// address, which holds the key for Shodan, so only its cause is used.
func (s keyedService) unanswered(err error, limit time.Duration) *keyedAPIError {
	var urlErr *url.Error
	if errors.As(err, &urlErr) {
		if urlErr.Timeout() {
			return &keyedAPIError{Text: fmt.Sprintf("%s did not answer within %d seconds. Try again, or raise the request time limit in the settings of this tool.", s.Name, int(limit.Seconds()))}
		}
		err = urlErr.Err
	}
	return &keyedAPIError{Text: fmt.Sprintf("%s could not be reached. Check the internet connection and run the scan again. The cause: %v", s.Name, err)}
}

// ask sends a request and decodes a 200 answer into result. After a rate limit, a server error or no answer
// it asks again, as often as retries says.
func (s keyedService) ask(ctx context.Context, client *http.Client, secret string, retries int, pause time.Duration,
	newRequest func() (*http.Request, error), result any) error {
	for attempt := 0; ; attempt++ {
		refused := s.askOnce(ctx, client, secret, newRequest, result)
		if refused == nil {
			return nil
		}
		again := refused.Status == 0 || refused.Status == http.StatusTooManyRequests || refused.Status >= 500
		if ctx.Err() != nil || !again || attempt >= retries {
			return refused
		}
		if sleepCtx(ctx, pause) != nil {
			return refused
		}
	}
}

func (s keyedService) askOnce(ctx context.Context, client *http.Client, secret string,
	newRequest func() (*http.Request, error), result any) *keyedAPIError {
	req, err := newRequest()
	if err != nil {
		return s.unanswered(err, client.Timeout)
	}
	resp, err := client.Do(req.WithContext(ctx))
	if err != nil {
		return s.unanswered(err, client.Timeout)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return s.unanswered(err, client.Timeout)
	}
	if resp.StatusCode != http.StatusOK {
		return s.refuse(resp.StatusCode, body, secret)
	}
	if err := json.Unmarshal(body, result); err != nil {
		return &keyedAPIError{Status: resp.StatusCode, Text: fmt.Sprintf("%s sent an answer that is not a list of results. Try again later.", s.Name)}
	}
	return nil
}

// keyedReading counts how much of a service's answer a scan has read.
type keyedReading struct {
	Read, Total       int // results
	Pages, TotalPages int
	Searches, Missed  int // only for a scan of several searches
}

func (r keyedReading) meta() map[string]any {
	return map[string]any{"read": r.Read, "total": r.Total, "pages_read": r.Pages, "pages_total": r.TotalPages}
}

// unread reports whether there are results left that a scan could have read. A service may hand over fewer
// results than it announced, so a scan that was given its last page has read everything there is.
func (r keyedReading) unread() bool {
	return r.Read < r.Total && (r.TotalPages == 0 || r.Pages < r.TotalPages)
}

// partial says what a scan did not read, or "" if it read everything. stopped is what ended it early. The
// cards look for the first sentence, so it always has one of these two forms.
func (r keyedReading) partial(s keyedService, stopped error) string {
	var parts []string
	if r.unread() {
		parts = append(parts, fmt.Sprintf("Read %s of %s %s (%d of %d pages).", groupDigits(r.Read), groupDigits(r.Total), s.Noun, r.Pages, r.TotalPages))
	}
	if r.Missed > 0 {
		parts = append(parts, fmt.Sprintf("%d of %d searches are missing.", r.Missed, r.Searches))
	}
	if stopped != nil {
		parts = append(parts, stopped.Error())
	} else if r.unread() {
		parts = append(parts, "To see more, raise the number of pages in the settings of this tool. Every page counts against your allowance.")
	}
	return strings.Join(parts, " ")
}

// keyedScanOutcome decides how a finished search is stored. A refusal and an unknown company are never a
// success: Consolidate reads the newest successful run, so an empty one would remove the domains of the run
// before it.
func keyedScanOutcome(s keyedService, company string, domains any, found int, reading keyedReading, stopped error, emptyIsError bool) (status, result, message string) {
	return keyedScanOutcomeWithExtra(s, company, domains, found, reading, stopped, emptyIsError, nil)
}

func keyedScanOutcomeWithExtra(s keyedService, company string, domains any, found int, reading keyedReading, stopped error, emptyIsError bool, extra map[string]any) (status, result, message string) {
	if found == 0 && stopped != nil {
		return "error", "", stopped.Error()
	}
	if found == 0 && emptyIsError {
		if reading.Total == 0 {
			return "error", "", fmt.Sprintf("%s found nothing for %q. %s", s.Name, company, s.NothingFound)
		}
		return "error", "", fmt.Sprintf("%s has %s %s for %q, but no domain in them was kept. Check the settings of this tool.", s.Name, groupDigits(reading.Total), s.Noun, company)
	}
	payload := map[string]any{"domains": domains, "meta": reading.meta()}
	for k, v := range extra {
		payload[k] = v
	}
	stored, err := json.Marshal(payload)
	if err != nil {
		return "error", "", fmt.Sprintf("The results could not be stored: %v", err)
	}
	return "success", string(stored), reading.partial(s, stopped)
}

// pagesFor is how many pages of the given size hold a number of results.
func pagesFor(results, pageSize int) int {
	if pageSize < 1 {
		return 0
	}
	return (results + pageSize - 1) / pageSize
}

// groupDigits writes 12431 as 12,431.
func groupDigits(n int) string {
	digits := strconv.Itoa(n)
	for i := len(digits) - 3; i > 0; i -= 3 {
		digits = digits[:i] + "," + digits[i:]
	}
	return digits
}

// flexibleStrings reads a field that can be one text, a list of them or anything else, which counts as
// nothing. An unexpected form of one field must not lose the whole answer.
type flexibleStrings []string

func (f *flexibleStrings) UnmarshalJSON(data []byte) error {
	var one string
	var many []string
	*f = nil
	if json.Unmarshal(data, &one) == nil {
		if strings.TrimSpace(one) != "" {
			*f = flexibleStrings{one}
		}
	} else if json.Unmarshal(data, &many) == nil {
		*f = many
	}
	return nil
}
