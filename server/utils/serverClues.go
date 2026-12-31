package utils

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net/url"
	"strings"
	"time"
)

// A clue is a reason to test a server, in words a person can check and with the points it adds to the score.
// Clues decide who comes first in a list. They never take a server out of it.

type serverClue struct {
	ID     string `json:"id"`
	Label  string `json:"label"`
	Text   string `json:"text"`
	Points int    `json:"points"`
	// Rare clues are the ones that make a server stand out.
	Rare bool `json:"rare"`
	// Counted is set when a rule of the ROI score already gave these points.
	Counted bool `json:"counted"`
}

// hasSignInForm is the rule of the ROI score for a page with a login.
func hasSignInForm(body string) bool {
	return body != "" && (roiPasswordInputRe.MatchString(body) || roiHasLoginForm(body))
}

// serverClues finds the clues of one server. in.StatusCode, Title, HTTPResponse and HTTPResponseHeaders are
// those of the page a test would see.
func serverClues(in ROITargetInput) []serverClue {
	id, host := in.Identity, hostFromURL(in.URL)
	clues := []serverClue{}
	add := func(c serverClue) { clues = append(clues, c) }

	if id != nil && id.ByName != nil {
		add(serverClue{ID: "hidden", Label: "Hidden server", Points: 25, Rare: true,
			Text: fmt.Sprintf("Answers with an error to its address, but shows a page when asked for %s, the name in its certificate.", id.ByName.Name)})
	}
	form := hasSignInForm(in.HTTPResponse)
	if form || id != nil && id.SignIn {
		add(serverClue{ID: "login", Label: "Sign-in page", Points: 25, Counted: form,
			Text: "Someone can log in here, so accounts and sessions are in play."})
	}
	if id != nil && id.Gateway != "" {
		add(serverClue{ID: "gateway", Label: id.Gateway + " gateway", Points: 15, Rare: true,
			Text: "The page gives away its product. Gateways like this one have a history of serious bugs."})
	}
	if in.HasMismatchedSSL {
		text := "The certificate is made for another name than the one you asked for."
		if id != nil && len(id.CertNames) > 0 {
			text = fmt.Sprintf("You asked for %s and got a certificate for %s.", host, id.CertNames[0])
		}
		add(serverClue{ID: "mismatch", Label: "Mismatched certificate", Points: 15, Counted: true, Text: text})
	}
	if away := id.elsewhere(); away != nil && in.HasMismatchedSSL {
		add(serverClue{ID: "away", Label: "Name leads elsewhere", Points: 10,
			Text: fmt.Sprintf("%s leads to another server, %s. This could be an old or spare copy.", away.Name, away.LeadTo[0])})
	}
	crashes := 0
	for _, ep := range roiParseFfufEndpoints(in.FfufResults) {
		if ep.Status >= 500 && ep.Status < 600 {
			crashes++
		}
	}
	if crashes > 0 {
		label := fmt.Sprintf("%d paths crash", crashes)
		if crashes == 1 {
			label = "1 path crashes"
		}
		add(serverClue{ID: "crash", Label: label, Points: 15,
			Text: "It answers with a server error (500) there, found while looking for hidden pages."})
	}
	if id != nil && id.SignsInThere {
		add(serverClue{ID: "hop", Label: "Sign-in jumps to a second host", Points: 10,
			Text: fmt.Sprintf("The browser ends up on %s. Check what gets passed along on the way.", id.NextHost)})
	}
	if in.OnOwnNetwork {
		add(serverClue{ID: "own_network", Label: "On their own network", Points: 10,
			Text: "Found in the company's own address ranges, not behind a cloud provider or CDN."})
	}
	return clues
}

// seenByName is the page of a hidden server: the one it shows when it is asked for its name.
func (in ROITargetInput) seenByName() ROITargetInput {
	if in.Identity == nil || in.Identity.ByName == nil {
		return in
	}
	page := in.Identity.ByName
	in.StatusCode, in.Title, in.HTTPResponse, in.HTTPResponseHeaders = page.Status, page.Title, page.Body, ""
	if raw, err := json.Marshal(page.Headers); err == nil && len(page.Headers) > 0 {
		in.HTTPResponseHeaders = string(raw)
	}
	return in
}

// foundServerInfo is what a list shows about a server that can become a URL target.
type foundServerInfo struct {
	URL      string            `json:"url"`
	IP       string            `json:"ip"`
	Name     string            `json:"name"`
	OwnName  bool              `json:"own_name"`
	Names    []foundServerName `json:"names"`
	Status   int               `json:"status"`
	Title    string            `json:"title"`
	ByName   *foundNamedPage   `json:"by_name"`
	SignInAt string            `json:"sign_in_host"`
	TestURL  string            `json:"test_url"`
	AskFor   string            `json:"ask_for"`
	Image    string            `json:"image"`
	Clues    []serverClue      `json:"clues"`
	Points   int               `json:"points"`
	Other    int               `json:"other_points"`
}

type foundServerName struct {
	Name      string   `json:"name"`
	Source    string   `json:"source"`
	LeadsHere bool     `json:"leads_here"`
	LeadsTo   []string `json:"leads_to"`
}

type foundNamedPage struct {
	Name   string `json:"name"`
	Status int    `json:"status"`
	Title  string `json:"title"`
}

func describeFoundServer(address string, id *serverIdentity) *foundServerInfo {
	info := &foundServerInfo{URL: address, Names: []foundServerName{}, Clues: []serverClue{}}
	info.TestURL, info.AskFor = id.testAddress(address)
	host := hostFromURL(address)
	if isIPLiteralHost(host) {
		info.IP = host
	} else {
		info.Name, info.OwnName = host, true
	}
	if id == nil {
		return info
	}
	if info.IP == "" {
		info.IP = id.IP
	}
	for _, n := range id.Names {
		to := n.LeadTo
		if to == nil {
			to = []string{}
		}
		info.Names = append(info.Names, foundServerName{n.Name, n.Source, n.LeadsHere, to})
	}
	if name := id.ownName(); name != "" && info.Name == "" {
		info.Name, info.OwnName = name, true
	}
	if id.ByName != nil {
		info.ByName = &foundNamedPage{id.ByName.Name, id.ByName.Status, id.ByName.Title}
		if info.Name == "" {
			info.Name = id.ByName.Name
		}
	}
	for _, n := range id.Names {
		if info.Name == "" && n.Source == "certificate" {
			info.Name = n.Name
		}
	}
	if id.SignsInThere {
		info.SignInAt = id.NextHost
	}
	return info
}

// loadFoundServers reads what is known about the found servers of a parent, by the key their addresses are
// matched with. A row nobody scored since clues exist is scored first.
func loadFoundServers(ctx context.Context, parentID string) (map[string]*foundServerInfo, error) {
	var unscored bool
	if err := dbPool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM target_urls WHERE scope_target_id = $1 AND clues IS NULL)`,
		parentID).Scan(&unscored); err != nil {
		return nil, err
	}
	if unscored {
		RecalculateROIScoresForScopeTarget(ctx, parentID)
	}
	rows, err := dbPool.Query(ctx, `
		SELECT tu.id::text, tu.url, COALESCE(tu.status_code, 0), COALESCE(tu.title, ''), COALESCE(tu.roi_score, 0),
		       tu.identity #- '{by_name,body}' #- '{by_name,headers}', tu.clues,
		       EXISTS (SELECT 1 FROM target_url_screenshots s WHERE s.target_url_id = tu.id) OR COALESCE(tu.screenshot, '') <> ''
		  FROM target_urls tu WHERE tu.scope_target_id = $1`, parentID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]*foundServerInfo{}
	for rows.Next() {
		var rowID, address, title string
		var status, points int
		var identity, clues []byte
		var hasImage bool
		if err := rows.Scan(&rowID, &address, &status, &title, &points, &identity, &clues, &hasImage); err != nil {
			return nil, err
		}
		info := describeFoundServer(address, parseServerIdentity(identity))
		info.Status, info.Title, info.Points = status, title, points
		if len(clues) > 0 {
			if err := json.Unmarshal(clues, &info.Clues); err != nil {
				log.Printf("[WARN] The clues of %s cannot be read: %v", address, err)
			}
		}
		info.Other = points
		for _, c := range info.Clues {
			info.Other -= c.Points
		}
		if hasImage {
			info.Image = "/api/target-urls/" + rowID + "/screenshot"
		}
		out[normalizeURLMatchKey(address)] = info
	}
	return out, rows.Err()
}

// addClues puts the clues on rows of target_urls that go to a screen, with the page a hidden server shows
// when it is asked for its name, and the Metadata run it did not answer. The ROI report scores the rows again
// and needs the first two.
func addClues(ctx context.Context, rows []map[string]interface{}) {
	byID := make(map[string]map[string]interface{}, len(rows))
	ids := make([]string, 0, len(rows))
	for _, row := range rows {
		if id, ok := row["id"].(string); ok {
			byID[id] = row
			ids = append(ids, id)
		}
	}
	if len(ids) == 0 {
		return
	}
	found, err := dbPool.Query(ctx, `
		SELECT id::text, clues, identity->'by_name', metadata_missed_at FROM target_urls
		 WHERE id = ANY($1::uuid[]) AND (clues IS NOT NULL OR identity IS NOT NULL OR metadata_missed_at IS NOT NULL)`, ids)
	if err != nil {
		log.Printf("[ERROR] Failed to read the clues: %v", err)
		return
	}
	defer found.Close()
	for found.Next() {
		var id string
		var clues, byName []byte
		var missedAt *time.Time
		if err := found.Scan(&id, &clues, &byName, &missedAt); err != nil {
			log.Printf("[ERROR] Failed to read the clues: %v", err)
			return
		}
		row := byID[id]
		if len(clues) > 0 {
			row["clues"] = json.RawMessage(clues)
		}
		if missedAt != nil {
			row["metadata_missed_at"] = missedAt.UTC().Format(time.RFC3339)
		}
		var page *namedPage
		if json.Unmarshal(byName, &page) == nil && page != nil {
			headers, _ := json.Marshal(page.Headers)
			row["by_name_page"] = map[string]interface{}{"name": page.Name, "status_code": page.Status,
				"title": page.Title, "http_response": page.Body, "http_response_headers": string(headers)}
		}
	}
}

// namedAddress is the address of a hidden server under the name it has to be asked for.
func namedAddress(address, name string) string {
	u, err := url.Parse(address)
	if err != nil {
		return ""
	}
	if port := u.Port(); port != "" {
		name += ":" + port
	}
	u.Host = strings.ToLower(name)
	return u.String()
}
