package utils

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"maps"
	"math"
	"slices"
	"strings"
)

// The attack tools take the header, User-Agent and rate of a target through their own settings, as if a
// person had typed them there. What a person did type for the tool wins. A new attack tool needs a line
// in vectorHTTPTools, or TestEveryAttackToolCarriesTheTargetsHeader fails.

type vectorHTTP struct {
	// headers is the setting that holds extra headers, and write how one is written there. Without
	// write it is "Name: value".
	headers string
	write   func(name, value string, already []string) string
	// joined is set when the tool takes all headers as one text.
	joined string
	// agent is the setting for the User-Agent. Without one it is sent as a header.
	agent string
	// ownAgent are switches that pick another User-Agent.
	ownAgent []string
	// reserved are characters the tool gives a meaning of its own inside a value.
	reserved string
	// curl is set when the command fetches with curl, and raw when the tool sends a saved request.
	curl bool
	raw  bool
	// sender is set when the framework sends the requests itself.
	sender bool
	// partly says which requests of a tool go out without the headers all the same.
	partly string
	// limit writes the rate of the target when the settings have none, and reports whether the tool can go
	// that low. Nil when it has no option.
	limit func(settings map[string]any, rps float64) bool
}

var vectorHTTPTools = map[string]vectorHTTP{
	"nomore403": {headers: "extraHeaders", agent: "userAgent", ownAgent: []string{"randomAgent"},
		partly: "nomore403 sends a few of its malformed requests without your header.",
		limit:  waitSetting("hostDelay", 1000, "", true)},
	"forbidden": {headers: "extraHeaders", agent: "userAgent"},

	"wcvs": {headers: "setheaders", ownAgent: []string{"useragentchrome"},
		limit: rateSetting("reqrate", 1, false)},
	"cacheboom": {},

	"commix": {headers: "header", agent: "userAgent", ownAgent: []string{"randomAgent", "mobile"}, reserved: "*",
		partly: "Commix sends its first request, which checks the connection, without your header.",
		limit:  waitSetting("delay", 1, "threads", true)},
	"sstimap": {headers: "header", agent: "userAgent", ownAgent: []string{"randomUserAgent"}, reserved: "*",
		limit: waitSetting("delay", 1, "", false)},
	"tinja": {headers: "header", ownAgent: []string{"useragentchrome"}, reserved: ",",
		limit: rateSetting("ratelimit", 1, false)},

	"graphql-cop":  {headers: "headers", write: jsonHeader},
	"clairvoyance": {headers: "headers"},
	"graphw00f":    {headers: "headers", agent: "userAgent"},

	"snallygaster": {agent: "userAgent"},
	"mantra":       {agent: "userAgent"},
	"trufflehog":   {curl: true},
	"git-dumper": {headers: "headers", agent: "userAgent",
		write: func(name, value string, _ []string) string { return name + "=" + value }},
	"gittools": {curl: true},

	"lfimap": {headers: "header", agent: "userAgent",
		limit: waitSetting("delay", 1000, "", true)},
	"lfihunt": {},

	"upload-bypass": {raw: true, limit: waitSetting("rateLimit", 1000, "", true)},
	"jwt-tool":      {headers: "headers", limit: rateSetting("rate", 60, true)},
	"pphack":        {headers: "headers", agent: "userAgent", limit: rateSetting("rateLimit", 1, true)},

	"nuclei-dast": {headers: "header", raw: true, limit: nucleiRateSetting},
	"recollapse":  {sender: true},
	"ssrfmap":     {raw: true, agent: "userAgent"},

	"smugglex": {headers: "headers",
		partly: "smugglex sends a few first requests without your header and User-Agent, to recognise the server.",
		limit:  waitSetting("delay", 1000, "concurrency", true)},
	"http2smugl": {},

	"sqlmap": {headers: "header", agent: "userAgent", ownAgent: []string{"randomAgent", "mobile"}, reserved: "*",
		limit: waitSetting("delay", 1, "threads", false)},
	"ghauri": {headers: "header", agent: "userAgent", ownAgent: []string{"randomAgent", "mobile"}, reserved: "*",
		limit: waitSetting("delay", 1, "threads", true)},
	"sqlidetector": {headers: "header", joined: "\n"},

	"dalfox": {headers: "headers", limit: rateSetting("rateLimit", 1, true)},
	"domdig": {headers: "extraHeaders", agent: "userAgent", write: domdigHeader},
	"xssfuzz": {headers: "headers", joined: ",", reserved: ",",
		write: func(name, value string, _ []string) string { return name + ":" + value }},
}

func jsonHeader(name, value string, _ []string) string {
	text, _ := json.Marshal(map[string]string{name: value})
	return string(text)
}

// domdig reads its headers either as JSON or as name=value, and all of them the same way.
func domdigHeader(name, value string, already []string) string {
	if slices.ContainsFunc(already, func(item string) bool { return strings.HasPrefix(strings.TrimSpace(item), "{") }) {
		return jsonHeader(name, value, nil)
	}
	return name + "=" + value
}

// rateSetting fills in a setting that counts requests. per is how many seconds it counts them over.
func rateSetting(key string, per float64, whole bool) func(map[string]any, float64) bool {
	return func(settings map[string]any, rps float64) bool {
		if settingNumber(settings[key]) > 0 {
			return true
		}
		most := rps * per
		if whole {
			most = math.Max(1, math.Floor(most))
		}
		settings[key] = most
		return most <= rps*per
	}
}

// nucleiRateSetting leaves the rate to the step for tools in containers, which has a flag for less than one
// per second and also knows the slider in Settings.
func nucleiRateSetting(map[string]any, float64) bool { return true }

// waitSetting fills in a wait between requests. unit is what one second is in the setting, and workers the
// setting for how many of them wait at the same time.
func waitSetting(key string, unit float64, workers string, whole bool) func(map[string]any, float64) bool {
	return func(settings map[string]any, rps float64) bool {
		if settingNumber(settings[key]) > 0 {
			return true
		}
		least := unit * math.Max(1, settingNumber(settings[workers])) / rps
		if whole {
			least = math.Ceil(least)
		} else {
			least = math.Ceil(least*1000) / 1000
		}
		settings[key] = least
		return true
	}
}

func settingNumber(value any) float64 {
	args := toolArgs{"-n", stringifySetting(value)}
	return args.number(0, "-n")
}

// applyVectorTargetHTTP is the shared step of all attack tools. notes says what a tool could not send.
func applyVectorTargetHTTP(tool VectorTool, v VectorInput, settings map[string]any) (VectorInput, map[string]any, []string, error) {
	target, err := LoadTargetHTTP(v.ScopeTargetID)
	how := vectorHTTPTools[tool.Key]
	if err != nil || target.isEmpty() || how.sender {
		return v, settings, nil, err
	}
	if settings = maps.Clone(settings); settings == nil {
		settings = map[string]any{}
	}
	var notes []string
	if target.MaxRPS > 0 && how.limit != nil && !how.limit(settings, target.MaxRPS) {
		notes = append(notes, tool.Name+" cannot go under one request per second, so it is faster than the limit of this target.")
	}
	if how.partly != "" && (target.HeaderName != "" || how.agent == "" && target.UserAgent != "") {
		notes = append(notes, how.partly)
	}
	injected := headerNameFor(v)
	send := func(name, value string) {
		already := how.lines(settings)
		if strings.EqualFold(name, injected) || namesHeader(already, name) {
			return
		}
		switch {
		case how.reserved != "" && strings.ContainsAny(value, how.reserved):
			notes = append(notes, fmt.Sprintf("Your %s was not sent, because %s gives the %q in it a meaning of its own.",
				name, tool.Name, how.reserved))
		case how.headers != "":
			line := name + ": " + value
			if how.write != nil {
				line = how.write(name, value, already)
			}
			if already = append(already, line); how.joined != "" {
				settings[how.headers] = strings.Join(already, how.joined)
			} else {
				settings[how.headers] = already
			}
			v.TargetHeaders = append(v.TargetHeaders, name+": "+value)
		case how.curl:
			v.TargetHeaders = append(v.TargetHeaders, name+": "+value)
		case !how.raw:
			notes = append(notes, fmt.Sprintf("Your %s was not sent, because %s has no option for one.", name, tool.Name))
		}
	}

	if target.HeaderName != "" {
		send(target.HeaderName, target.HeaderValue)
	}
	picksOwn := slices.ContainsFunc(how.ownAgent, func(key string) bool { return truthySetting(settings[key]) })
	switch {
	case target.UserAgent == "" || picksOwn || strings.EqualFold(injected, "User-Agent"):
	case how.agent == "":
		send("User-Agent", target.UserAgent)
	case how.reserved != "" && strings.ContainsAny(target.UserAgent, how.reserved):
		send("User-Agent", target.UserAgent)
	case stringifySetting(settings[how.agent]) == "" && !namesHeader(how.lines(settings), "User-Agent"):
		settings[how.agent] = target.UserAgent
	}
	if how.raw && tool.Key != "upload-bypass" && strings.TrimSpace(v.RawRequestOverride) == "" {
		v.RawRequestOverride = rebuiltRawRequest(v)
	}
	if how.raw {
		v.RawRequestOverride = target.addToRawRequest(v.RawRequestOverride)
		if target.UserAgent != "" && target.Tag == "" && v.RawRequestOverride != "" && !strings.EqualFold(injected, "User-Agent") {
			v.RawRequestOverride = setRawRequestHeader(v.RawRequestOverride, "User-Agent", target.UserAgent)
		}
	}
	return v, settings, notes, nil
}

// lines are the headers in the tool's settings.
func (how vectorHTTP) lines(settings map[string]any) []string {
	if how.headers == "" || settings[how.headers] == nil {
		return nil
	}
	return slices.DeleteFunc(slices.Clone(settingValues(settings[how.headers])),
		func(item string) bool { return strings.TrimSpace(item) == "" })
}

func namesHeader(lines []string, name string) bool {
	return slices.ContainsFunc(lines, func(line string) bool {
		return slices.Contains(headerNamesIn(line), strings.ToLower(name))
	})
}

// recordTargetHTTPNotes puts what this tool cannot send in the notes of the run, once.
func recordTargetHTTPNotes(ctx context.Context, scanID, scopeTargetID string, tool VectorTool, settings map[string]any) {
	_, _, notes, _ := applyVectorTargetHTTP(tool, VectorInput{ScopeTargetID: scopeTargetID}, settings)
	if len(notes) == 0 {
		return
	}
	if _, err := dbPool.Exec(ctx, `UPDATE vector_scans SET rate_advice = $2 WHERE id = $1`,
		scanID, strings.Join(notes, " ")); err != nil {
		log.Printf("[VECTOR] recording the run notes: %v", err)
	}
}

// curlWithTargetHeaders makes every curl in a script send the shared headers, also one the script calls.
// The one of GitTools follows redirects to any host, so it may not follow them at all.
func curlWithTargetHeaders(v VectorInput, shell string) string {
	if len(v.TargetHeaders) == 0 && shell != "bash" {
		return ""
	}
	var flags strings.Builder
	if shell == "bash" {
		flags.WriteString(" --max-redirs 0")
	}
	for _, line := range v.TargetHeaders {
		flags.WriteString(" -H " + shellQuote(line))
	}
	script := "curl() { command curl" + flags.String() + ` "$@"; }; `
	if shell == "bash" {
		script += "export -f curl; "
	}
	return script
}
