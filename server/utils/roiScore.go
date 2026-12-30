package utils

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"log"
	"math"
	"regexp"
	"strings"
)

// ROITargetInput holds every target_urls column used to compute an operator-grade ROI score.
// Scoring rules mirror client/src/components/ROIReport.js calculateROIScore so headless/MCP runs
// and UI views agree on the exact same score.
type ROITargetInput struct {
	URL                 string
	StatusCode          int
	Title               string
	WebServer           string
	Technologies        []string
	HTTPResponse        string
	HTTPResponseHeaders string
	KatanaResults       string
	FfufResults         string
	HasDeprecatedTLS    bool
	HasExpiredSSL       bool
	HasMismatchedSSL    bool
	HasRevokedSSL       bool
	HasSelfSignedSSL    bool
	HasUntrustedRootSSL bool
	HasWildcardTLS      bool
	DNSCNAMERecords     []string
	Identity            *serverIdentity
	OnOwnNetwork        bool // found by the port scan of the company's own address ranges
}

type roiPattern struct {
	re    *regexp.Regexp
	label string
}

var (
	roiInterestingPathPatterns = []roiPattern{
		{regexp.MustCompile(`(?i)/admin`), "admin panel"},
		{regexp.MustCompile(`(?i)/api/`), "API endpoint"},
		{regexp.MustCompile(`(?i)/login`), "login page"},
		{regexp.MustCompile(`(?i)/backup`), "backup path"},
		{regexp.MustCompile(`(?i)/config`), "config path"},
		{regexp.MustCompile(`(?i)/upload`), "upload endpoint"},
		{regexp.MustCompile(`(?i)/debug`), "debug endpoint"},
		{regexp.MustCompile(`(?i)/swagger`), "Swagger/API docs"},
		{regexp.MustCompile(`(?i)/graphql`), "GraphQL endpoint"},
		{regexp.MustCompile(`(?i)/phpinfo`), "phpinfo page"},
		{regexp.MustCompile(`(?i)/\.env`), ".env exposure"},
		{regexp.MustCompile(`(?i)/wp-admin`), "WordPress admin"},
		{regexp.MustCompile(`(?i)/phpmyadmin`), "phpMyAdmin"},
		{regexp.MustCompile(`(?i)/actuator`), "Spring Actuator"},
		{regexp.MustCompile(`(?i)/console`), "console endpoint"},
		{regexp.MustCompile(`(?i)/\.git`), ".git exposure"},
		{regexp.MustCompile(`(?i)/\.svn`), ".svn exposure"},
		{regexp.MustCompile(`(?i)/wp-json`), "WordPress REST API"},
		{regexp.MustCompile(`(?i)/wp-content`), "WordPress content"},
		{regexp.MustCompile(`(?i)/cgi-bin`), "CGI-BIN"},
		{regexp.MustCompile(`(?i)/server-status`), "server-status"},
		{regexp.MustCompile(`(?i)/server-info`), "server-info"},
		{regexp.MustCompile(`(?i)/dashboard`), "dashboard"},
		{regexp.MustCompile(`(?i)/portal`), "portal"},
		{regexp.MustCompile(`(?i)/register`), "registration page"},
		{regexp.MustCompile(`(?i)/signup`), "signup page"},
		{regexp.MustCompile(`(?i)/reset`), "password reset"},
		{regexp.MustCompile(`(?i)/token`), "token endpoint"},
		{regexp.MustCompile(`(?i)/oauth`), "OAuth endpoint"},
		{regexp.MustCompile(`(?i)/callback`), "callback endpoint"},
		{regexp.MustCompile(`(?i)/webhook`), "webhook endpoint"},
	}

	roiSubdomainTakeoverServices = []string{
		"github.io", "githubusercontent", "bitbucket.io", "s3.amazonaws.com",
		"storage.googleapis", "blob.core.windows", "azurewebsites.net",
		"cloudfront.net", "herokuapp.com", "fly.dev", "netlify.app",
		"vercel.app", "pages.dev", "surge.sh", "shopify.com", "wpengine.com",
		"cargo.site", "unbouncepages.com", "fastly.net", "ghost.io",
		"myshopify.com", "zendesk.com", "readme.io", "bitbucket.org",
		"wordpress.com", "tumblr.com", "feedpress.me", "ghost.org",
		"helpjuice.com", "helpscoutdocs.com", "statuspage.io", "teamwork.com",
		"thinkific.com", "tictail.com", "uservoice.com",
	}

	roiNonStandardPortRe  = regexp.MustCompile(`:(808[0-9]|8443|8888|9090|9000|3000|4000|5000|8000|8001|8008|9100|9200|9300|4848|7547|2082|2083|2086|2087|2095|2096|40000|60000)\b`)
	roiRFC1918Re          = regexp.MustCompile(`\b(10\.\d{1,3}\.\d{1,3}\.\d{1,3}|172\.(1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3})\b`)
	roiVersionInServerRe  = regexp.MustCompile(`\d+\.\d+`)
	roiPasswordInputRe    = regexp.MustCompile(`(?i)<input[^>]*type\s*=\s*["']password["'][^>]*>`)
	roiLoginFormAttrRe    = regexp.MustCompile(`(?i)<form[^>]*(?:login|signin|sign-in|auth|log-in)[^>]*>`)
	roiFormOpenTagRe      = regexp.MustCompile(`(?i)<form[^>]*>`)
	roiPasswordTypeAttrRe = regexp.MustCompile(`(?i)type\s*=\s*["']password["']`)
	roiFormTagRe          = regexp.MustCompile(`(?i)<form[\s>]`)
	roiFileInputRe        = regexp.MustCompile(`(?i)<input[^>]*type\s*=\s*["']file["'][^>]*>`)
	roiHiddenInputRe      = regexp.MustCompile(`(?i)<input[^>]*type\s*=\s*["']hidden["'][^>]*>`)
	roiTextInputRe        = regexp.MustCompile(`(?i)<(input[^>]*type\s*=\s*["']text["'][^>]*|textarea[\s>])`)
	roiAnchorTagRe        = regexp.MustCompile(`(?i)<a\s`)
	roiJWTNameRe          = regexp.MustCompile(`(?i)jwt|token`)
	roiPHPExtRe           = regexp.MustCompile(`(?i)\.php`)

	roiStackTracePatterns = []*regexp.Regexp{
		regexp.MustCompile(`(?i)Traceback \(most recent call last\)`),
		regexp.MustCompile(`(?i)at (com|org|net|io)\.[a-zA-Z]`),
		regexp.MustCompile(`(?i)Exception in thread`),
		regexp.MustCompile(`(?i)Fatal error:.*in /.*on line \d+`),
		regexp.MustCompile(`(?i)Parse error:.*in /.*on line \d+`),
		regexp.MustCompile(`(?i)Warning:.*in /.*on line \d+`),
		regexp.MustCompile(`(?i)System\.(\w+)Exception`),
	}
	roiDebugPatterns = []*regexp.Regexp{
		regexp.MustCompile(`(?i)DJANGO_SETTINGS_MODULE`),
		regexp.MustCompile(`(?i)Whoops!.*php`),
		regexp.MustCompile(`(?i)FLASK_DEBUG|FLASK_ENV.*development`),
		regexp.MustCompile(`(?i)Ruby on Rails.*debug`),
		regexp.MustCompile(`(?i)X-Debug-Token`),
	}
	roiEnvPatterns = []*regexp.Regexp{
		regexp.MustCompile(`(?i)AWS_ACCESS_KEY_ID|AWS_SECRET_ACCESS_KEY`),
		regexp.MustCompile(`(?i)SECRET_KEY\s*[=:]`),
		regexp.MustCompile(`(?i)API_KEY\s*[=:]`),
		regexp.MustCompile(`(?i)DATABASE_URL\s*[=:]`),
		regexp.MustCompile(`(?i)MONGO_URI|MONGODB_URI`),
		regexp.MustCompile(`(?i)REDIS_URL|REDIS_HOST`),
		regexp.MustCompile(`(?i)PRIVATE_KEY|RSA PRIVATE KEY`),
	}
	roiDefaultPageTitles = []string{
		"welcome to nginx", "apache2 default page", "apache2 ubuntu default page",
		"iis windows server", "test page for the nginx", "test page for the apache",
		"it works!", "default web site page", "welcome to openresty",
		"default page", "placeholder page", "coming soon", "under construction",
	}
	roiOAuthPatterns = []string{
		"/oauth", "/openid", "/saml", "/authorize", "/callback", "/sso", "oauth2", "openid-connect",
	}
	roiCMSTechnologies = []string{"wordpress", "drupal", "joomla", "magento", "shopify", "woocommerce", "typo3", "umbraco", "sitecore", "kentico"}
	roiAPITechnologies = []string{"graphql", "swagger", "openapi", "rest", "grpc", "soap", "odata", "json-api", "fastapi", "django-rest"}
	roiPHPIndicators   = []string{"php", "laravel", "symfony", "codeigniter", "yii", "cakephp", "slim", "lumen"}
	roiJavaIndicators  = []string{"java", "spring", "tomcat", "struts", "jsf", "wildfly", "jboss", "glassfish", "jetty", "weblogic", "websphere"}
	roiNodeIndicators  = []string{"node.js", "express", "next.js", "nuxt", "koa", "fastify", "nest.js", "meteor", "sails"}

	roiSSOWallIndicators = []*regexp.Regexp{
		regexp.MustCompile(`(?i)okta\.com|oktacdn\.com|okta-signin-widget`),
		regexp.MustCompile(`(?i)auth0\.com|auth0-lock`),
		regexp.MustCompile(`(?i)login\.microsoftonline\.com|login\.microsoft\.com|microsoftonline`),
		regexp.MustCompile(`(?i)accounts\.google\.com/o/oauth|accounts\.google\.com/signin`),
		regexp.MustCompile(`(?i)onelogin\.com`),
		regexp.MustCompile(`(?i)pingidentity\.com|pingone\.com|pingfederate`),
		regexp.MustCompile(`(?i)duosecurity\.com|duo\.com/frame`),
		regexp.MustCompile(`(?i)forgerock\.com|forgerock\.io`),
		regexp.MustCompile(`(?i)keycloak`),
		regexp.MustCompile(`(?i)cognito.*amazon|amazoncognito`),
		regexp.MustCompile(`(?i)sailpoint\.com`),
		regexp.MustCompile(`(?i)cyberark\.com|idaptive\.com`),
		regexp.MustCompile(`(?i)centrify\.com`),
		regexp.MustCompile(`(?i)sso\..*\.com/|/adfs/ls|/adfs/oauth`),
	}
	roiSSOTitlePatterns = []*regexp.Regexp{
		regexp.MustCompile(`(?i)sign in.*okta|okta.*sign in`),
		regexp.MustCompile(`(?i)sign in.*microsoft|microsoft.*sign in`),
		regexp.MustCompile(`(?i)auth0`),
		regexp.MustCompile(`(?i)single sign.on|sso login`),
		regexp.MustCompile(`(?i)onelogin`),
		regexp.MustCompile(`(?i)ping identity|pingone`),
	}
)

func roiParseHeaders(raw string) map[string]interface{} {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil
	}
	var m map[string]interface{}
	if err := json.Unmarshal([]byte(raw), &m); err != nil {
		return nil
	}
	return m
}

func roiGetHeaderValue(headers map[string]interface{}, name string) string {
	for k, v := range headers {
		if strings.EqualFold(k, name) {
			if arr, ok := v.([]interface{}); ok {
				parts := make([]string, 0, len(arr))
				for _, item := range arr {
					parts = append(parts, fmt.Sprintf("%v", item))
				}
				return strings.Join(parts, ", ")
			}
			return fmt.Sprintf("%v", v)
		}
	}
	return ""
}

func roiGetAllHeaderValues(headers map[string]interface{}, name string) []string {
	var out []string
	for k, v := range headers {
		if strings.EqualFold(k, name) {
			if arr, ok := v.([]interface{}); ok {
				for _, item := range arr {
					out = append(out, fmt.Sprintf("%v", item))
				}
			} else if v != nil {
				out = append(out, fmt.Sprintf("%v", v))
			}
		}
	}
	return out
}

func roiParseKatanaURLs(raw string) []string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil
	}
	var arr []string
	if err := json.Unmarshal([]byte(raw), &arr); err == nil {
		var out []string
		for _, u := range arr {
			if strings.TrimSpace(u) != "" {
				out = append(out, u)
			}
		}
		return out
	}
	var out []string
	for _, line := range strings.Split(raw, "\n") {
		if t := strings.TrimSpace(line); t != "" {
			out = append(out, t)
		}
	}
	return out
}

type roiFfufEndpoint struct {
	URL    string `json:"url"`
	Path   string `json:"path"`
	Status int    `json:"status"`
}

func roiParseFfufEndpoints(raw string) []roiFfufEndpoint {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil
	}
	var wrapper struct {
		Endpoints []json.RawMessage `json:"endpoints"`
	}
	if err := json.Unmarshal([]byte(raw), &wrapper); err != nil {
		return nil
	}
	out := make([]roiFfufEndpoint, 0, len(wrapper.Endpoints))
	for _, item := range wrapper.Endpoints {
		var ep roiFfufEndpoint
		if err := json.Unmarshal(item, &ep); err == nil && (ep.URL != "" || ep.Path != "" || ep.Status != 0) {
			out = append(out, ep)
			continue
		}
		var s string
		if err := json.Unmarshal(item, &s); err == nil && s != "" {
			out = append(out, roiFfufEndpoint{URL: s})
		}
	}
	return out
}

func roiCountInterestingPaths(urls []string) int {
	seen := map[string]bool{}
	for _, u := range urls {
		for _, p := range roiInterestingPathPatterns {
			if !seen[p.label] && p.re.MatchString(u) {
				seen[p.label] = true
			}
		}
	}
	return len(seen)
}

func roiTechMatchesAny(techs, indicators []string) bool {
	for _, t := range techs {
		tl := strings.ToLower(t)
		for _, ind := range indicators {
			if strings.Contains(tl, ind) {
				return true
			}
		}
	}
	return false
}

func roiMatchesAnyRegex(s string, res []*regexp.Regexp) bool {
	for _, re := range res {
		if re.MatchString(s) {
			return true
		}
	}
	return false
}

func roiHasLoginForm(body string) bool {
	if roiLoginFormAttrRe.MatchString(body) {
		return true
	}
	for _, loc := range roiFormOpenTagRe.FindAllStringIndex(body, -1) {
		end := loc[1] + 2000
		if end > len(body) {
			end = len(body)
		}
		if roiPasswordTypeAttrRe.MatchString(body[loc[1]:end]) {
			return true
		}
	}
	return false
}

// CalculateROIScore computes the deterministic ROI score for a target URL using the exact rubric
// from client/src/components/ROIReport.js so MCP/API queries rank targets accurately without
// requiring the operator to open the browser ROI modal first.
func CalculateROIScore(in ROITargetInput) int {
	score, _ := scoreWithClues(in)
	return score
}

// scoreWithClues is the ROI score with the clues that are part of it.
func scoreWithClues(in ROITargetInput) (int, []serverClue) {
	in = in.seenByName()
	clues := serverClues(in)
	score, standsOut := 0.0, false
	for _, c := range clues {
		standsOut = standsOut || c.Rare
		if !c.Counted {
			score += float64(c.Points)
		}
	}

	switch {
	case in.StatusCode >= 200 && in.StatusCode < 300:
		score += 15
	case in.StatusCode == 301 || in.StatusCode == 302 || in.StatusCode == 307 || in.StatusCode == 308:
		score += 5
	case in.StatusCode == 401 || in.StatusCode == 403:
		score += 10
	case in.StatusCode >= 500 && in.StatusCode < 600:
		score += 5
	}

	headers := roiParseHeaders(in.HTTPResponseHeaders)
	body := in.HTTPResponse
	bodyLower := strings.ToLower(body)

	if body != "" {
		if roiPasswordInputRe.MatchString(body) || roiHasLoginForm(body) {
			score += 25
		}
		for _, p := range roiOAuthPatterns {
			if strings.Contains(bodyLower, p) {
				score += 10
				break
			}
		}
		if len(roiFormTagRe.FindAllStringIndex(body, -1)) > 0 {
			score += 10
		}
		if len(roiFileInputRe.FindAllStringIndex(body, -1)) > 0 {
			score += 20
		}
		if len(roiHiddenInputRe.FindAllStringIndex(body, -1)) >= 2 {
			score += 8
		}
		if len(roiTextInputRe.FindAllStringIndex(body, -1)) > 0 {
			score += 5
		}
		if roiMatchesAnyRegex(body, roiStackTracePatterns) {
			score += 15
		}
		if roiMatchesAnyRegex(body, roiDebugPatterns) {
			score += 15
		}
		if roiMatchesAnyRegex(body, roiEnvPatterns) {
			score += 20
		}
		if strings.Count(body, "<!--") >= 3 {
			score += 5
		}
		if roiRFC1918Re.MatchString(body) {
			score += 10
		}
	}

	if len(headers) > 0 {
		setCookies := roiGetAllHeaderValues(headers, "set-cookie")
		if len(setCookies) > 0 {
			score += 15
			missingHttpOnly, missingSecure, missingSameSite := false, false, false
			for _, c := range setCookies {
				cl := strings.ToLower(c)
				if !strings.Contains(cl, "httponly") {
					missingHttpOnly = true
				}
				if !strings.Contains(cl, "secure") {
					missingSecure = true
				}
				if !strings.Contains(cl, "samesite") {
					missingSameSite = true
				}
			}
			if missingHttpOnly {
				score += 10
			}
			if missingSecure {
				score += 5
			}
			if missingSameSite {
				score += 8
			}
		}

		jwtInCookie := false
		for _, c := range setCookies {
			namePart := strings.SplitN(c, "=", 2)[0]
			if roiJWTNameRe.MatchString(namePart) {
				jwtInCookie = true
				break
			}
		}
		authHeader := strings.ToLower(roiGetHeaderValue(headers, "authorization"))
		wwwAuth := strings.ToLower(roiGetHeaderValue(headers, "www-authenticate"))
		if jwtInCookie || strings.Contains(authHeader, "bearer") || strings.Contains(wwwAuth, "bearer") {
			score += 15
		}

		acao := strings.TrimSpace(roiGetHeaderValue(headers, "access-control-allow-origin"))
		if acao != "" {
			if acao == "*" {
				score += 20
			} else if acao != "null" {
				if strings.EqualFold(strings.TrimSpace(roiGetHeaderValue(headers, "access-control-allow-credentials")), "true") {
					score += 15
				}
			}
		}

		csp := roiGetHeaderValue(headers, "content-security-policy")
		if csp == "" {
			score += 10
		} else {
			cspLower := strings.ToLower(csp)
			if strings.Contains(cspLower, "'unsafe-inline'") || strings.Contains(cspLower, "'unsafe-eval'") {
				score += 15
			}
		}

		xfo := roiGetHeaderValue(headers, "x-frame-options")
		cspFrameAncestors := csp != "" && strings.Contains(strings.ToLower(csp), "frame-ancestors")
		if xfo == "" && !cspFrameAncestors {
			score += 10
		}

		if roiGetHeaderValue(headers, "x-powered-by") != "" {
			score += 5
		}
		if srv := roiGetHeaderValue(headers, "server"); srv != "" && roiVersionInServerRe.MatchString(srv) {
			score += 5
		}
		if b, err := json.Marshal(headers); err == nil && roiRFC1918Re.Match(b) {
			score += 10
		}
	}

	if strings.Contains(in.URL, "?") {
		score += 5
	}

	if len(in.Technologies) > 0 {
		techPts := len(in.Technologies) * 2
		if techPts > 20 {
			techPts = 20
		}
		score += float64(techPts)

		if roiTechMatchesAny(in.Technologies, roiCMSTechnologies) {
			score += 15
		}
		if roiTechMatchesAny(in.Technologies, roiAPITechnologies) {
			score += 15
		}
		if roiTechMatchesAny(in.Technologies, roiPHPIndicators) || roiPHPExtRe.MatchString(in.URL) {
			score += 8
		}
		if roiTechMatchesAny(in.Technologies, roiJavaIndicators) {
			score += 10
		}
		if roiTechMatchesAny(in.Technologies, roiNodeIndicators) {
			score += 5
		}
	}

	titleLower := strings.ToLower(in.Title)
	for _, dt := range roiDefaultPageTitles {
		if strings.Contains(titleLower, dt) {
			score += 10
			break
		}
	}

	katanaURLs := roiParseKatanaURLs(in.KatanaResults)
	if len(katanaURLs) > 0 {
		basePts := len(katanaURLs)
		if basePts > 25 {
			basePts = 25
		}
		score += float64(basePts)

		if interesting := roiCountInterestingPaths(katanaURLs); interesting > 0 {
			pathPts := interesting * 10
			if pathPts > 50 {
				pathPts = 50
			}
			score += float64(pathPts)
		}

		paramCount := 0
		for _, u := range katanaURLs {
			if strings.Contains(u, "?") {
				paramCount++
			}
		}
		if paramCount > 0 {
			if paramCount > 15 {
				paramCount = 15
			}
			score += float64(paramCount)
		}
	}

	ffufEndpoints := roiParseFfufEndpoints(in.FfufResults)
	if len(ffufEndpoints) > 0 {
		ffufPts := len(ffufEndpoints) * 2
		if ffufPts > 30 {
			ffufPts = 30
		}
		score += float64(ffufPts)

		paths := make([]string, 0, len(ffufEndpoints))
		forbidden := 0
		for _, ep := range ffufEndpoints {
			if ep.URL != "" {
				paths = append(paths, ep.URL)
			} else if ep.Path != "" {
				paths = append(paths, ep.Path)
			}
			if ep.Status == 403 {
				forbidden++
			}
		}
		if interesting := roiCountInterestingPaths(paths); interesting > 0 {
			pathPts := interesting * 10
			if pathPts > 50 {
				pathPts = 50
			}
			score += float64(pathPts)
		}
		if forbidden > 0 {
			fPts := forbidden * 3
			if fPts > 15 {
				fPts = 15
			}
			score += float64(fPts)
		}
	}

	if roiNonStandardPortRe.MatchString(in.URL) {
		score += 10
	}

	for _, flag := range []bool{
		in.HasDeprecatedTLS, in.HasExpiredSSL, in.HasMismatchedSSL,
		in.HasRevokedSSL, in.HasSelfSignedSSL, in.HasUntrustedRootSSL, in.HasWildcardTLS,
	} {
		if flag {
			score += 15
		}
	}

	for _, cname := range in.DNSCNAMERecords {
		cl := strings.ToLower(cname)
		matched := false
		for _, svc := range roiSubdomainTakeoverServices {
			if strings.Contains(cl, svc) {
				matched = true
				break
			}
		}
		if matched {
			score += 40
			break
		}
	}

	// SSO / IdP wall penalty
	ssoDetected := (body != "" && roiMatchesAnyRegex(body, roiSSOWallIndicators)) ||
		roiMatchesAnyRegex(titleLower, roiSSOTitlePatterns) ||
		roiMatchesAnyRegex(strings.ToLower(in.URL), roiSSOWallIndicators)
	if !ssoDetected && len(headers) > 0 {
		if loc := roiGetHeaderValue(headers, "location"); loc != "" && roiMatchesAnyRegex(loc, roiSSOWallIndicators) {
			ssoDetected = true
		}
	}
	// A hidden server or a gateway is worth a look because of its sign-in, not in spite of it.
	if ssoDetected && !standsOut {
		hasCrawlData := len(katanaURLs) > 5
		hasFuzzData := len(ffufEndpoints) > 3
		hasRealAppContent := body != "" && (len(roiFormTagRe.FindAllStringIndex(body, -1)) > 2 ||
			roiFileInputRe.MatchString(body) ||
			len(roiAnchorTagRe.FindAllStringIndex(body, -1)) > 20)
		if !hasCrawlData && !hasFuzzData && !hasRealAppContent {
			penalty := math.Min(score, 40)
			score -= penalty
		}
	}

	if score < 0 {
		return 0, clues
	}
	return int(math.Round(score)), clues
}

// CalculateAndPersistROIScore loads one target_urls row, computes its server-side ROI score, and
// persists it back to target_urls.roi_score.
func CalculateAndPersistROIScore(ctx context.Context, targetURLID string) (int, error) {
	if dbPool == nil || targetURLID == "" {
		return 0, nil
	}
	var (
		in                                     ROITargetInput
		statusCode                             sql.NullInt32
		title, webServer                       sql.NullString
		httpResp, httpHdrs, katanaRes, ffufRes sql.NullString
		identity                               []byte
	)
	err := dbPool.QueryRow(ctx, `
		SELECT url, status_code, title, web_server, COALESCE(technologies, '{}'),
		       http_response, http_response_headers, katana_results, ffuf_results,
		       COALESCE(has_deprecated_tls, false), COALESCE(has_expired_ssl, false),
		       COALESCE(has_mismatched_ssl, false), COALESCE(has_revoked_ssl, false),
		       COALESCE(has_self_signed_ssl, false), COALESCE(has_untrusted_root_ssl, false),
		       COALESCE(has_wildcard_tls, false), COALESCE(dns_cname_records, '{}'), identity,
		       EXISTS (SELECT 1 FROM live_web_servers l JOIN ip_port_scans s ON s.scan_id = l.scan_id
		                WHERE s.scope_target_id = target_urls.scope_target_id AND l.url = target_urls.url)
		  FROM target_urls WHERE id = $1`, targetURLID).Scan(
		&in.URL, &statusCode, &title, &webServer, &in.Technologies,
		&httpResp, &httpHdrs, &katanaRes, &ffufRes,
		&in.HasDeprecatedTLS, &in.HasExpiredSSL,
		&in.HasMismatchedSSL, &in.HasRevokedSSL,
		&in.HasSelfSignedSSL, &in.HasUntrustedRootSSL,
		&in.HasWildcardTLS, &in.DNSCNAMERecords, &identity, &in.OnOwnNetwork,
	)
	if err != nil {
		return 0, err
	}
	if statusCode.Valid {
		in.StatusCode = int(statusCode.Int32)
	}
	in.Title = title.String
	in.WebServer = webServer.String
	in.HTTPResponse = httpResp.String
	in.HTTPResponseHeaders = httpHdrs.String
	in.KatanaResults = katanaRes.String
	in.FfufResults = ffufRes.String
	in.Identity = parseServerIdentity(identity)

	score, clues := scoreWithClues(in)
	raw, err := json.Marshal(clues)
	if err != nil {
		return 0, err
	}
	_, err = dbPool.Exec(ctx, `UPDATE target_urls SET roi_score = $1, clues = $3::jsonb, updated_at = NOW() WHERE id = $2`,
		score, targetURLID, string(raw))
	return score, err
}

// RecalculateROIScoresForScopeTarget recomputes and persists roi_score for every target_urls row
// belonging to scopeTargetID (called automatically at the end of MetaData / Company MetaData scans).
func RecalculateROIScoresForScopeTarget(ctx context.Context, scopeTargetID string) int {
	if dbPool == nil || scopeTargetID == "" {
		return 0
	}
	rows, err := dbPool.Query(ctx, `SELECT id::text FROM target_urls WHERE scope_target_id = $1`, scopeTargetID)
	if err != nil {
		log.Printf("[WARN] ROI recalculate query failed for target %s: %v", scopeTargetID, err)
		return 0
	}
	var ids []string
	for rows.Next() {
		var id string
		if rows.Scan(&id) == nil && id != "" {
			ids = append(ids, id)
		}
	}
	rows.Close()

	updated := 0
	for _, id := range ids {
		if _, err := CalculateAndPersistROIScore(ctx, id); err == nil {
			updated++
		}
	}
	log.Printf("[INFO] Recalculated server-side ROI scores for %d/%d target URLs on scope target %s", updated, len(ids), scopeTargetID)
	return updated
}
