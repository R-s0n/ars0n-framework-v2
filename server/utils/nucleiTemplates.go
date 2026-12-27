package utils

import (
	"context"
	"fmt"
	"os/exec"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Which templates a Nuclei scan runs. The filters of Nuclei narrow each other, so the chosen categories,
// the picked templates and the uploaded ones cannot share one command: one uploaded template with a
// category beside it left "no templates provided for scan". Each choice is its own run of Nuclei.

const nucleiTemplateRoot = "/root/nuclei-templates/"

// NucleiTemplate is one template that comes with the Nuclei container.
type NucleiTemplate struct {
	ID      string
	Path    string // below nucleiTemplateRoot
	Browser bool   // it needs -headless
	Blocked bool   // it needs an option that no scan here uses, so it can never run
}

// parseNucleiTemplates reads "path:key: value" lines, one for each top-level key of a template.
func parseNucleiTemplates(output string) []NucleiTemplate {
	byPath := map[string]*NucleiTemplate{}
	for _, line := range strings.Split(output, "\n") {
		file, key, ok := strings.Cut(strings.TrimSpace(line), ":")
		if !ok || !strings.HasPrefix(file, nucleiTemplateRoot) {
			continue
		}
		file = strings.TrimLeft(strings.TrimPrefix(file, nucleiTemplateRoot), "/")
		template := byPath[file]
		if template == nil {
			template = &NucleiTemplate{Path: file, Blocked: strings.HasPrefix(file, "dast/")}
			byPath[file] = template
		}
		key, value, _ := strings.Cut(key, ":")
		switch key {
		case "id":
			template.ID = strings.Trim(strings.TrimSpace(value), `"'`)
		case "headless":
			template.Browser = true
		default:
			template.Blocked = true
		}
	}
	templates := make([]NucleiTemplate, 0, len(byPath))
	for _, template := range byPath {
		if template.ID != "" {
			templates = append(templates, *template)
		}
	}
	slices.SortFunc(templates, func(a, b NucleiTemplate) int { return strings.Compare(a.Path, b.Path) })
	return templates
}

var nucleiTemplateCache struct {
	mu        sync.Mutex
	templates []NucleiTemplate
	readAt    time.Time
	counts    map[string]int
}

// NucleiTemplates lists the templates of the Nuclei container. The id comes from the template itself:
// hundreds have another file name, and Nuclei finds nothing under that name.
func NucleiTemplates(ctx context.Context) ([]NucleiTemplate, error) {
	nucleiTemplateCache.mu.Lock()
	defer nucleiTemplateCache.mu.Unlock()
	if len(nucleiTemplateCache.templates) > 0 && time.Since(nucleiTemplateCache.readAt) < 30*time.Minute {
		return nucleiTemplateCache.templates, nil
	}
	readCtx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	output, err := exec.CommandContext(readCtx, "docker", "exec", nucleiContainer, "grep", "-rE",
		"^(id|headless|self-contained|code|file|workflows):", "--include=*.yaml", "--include=*.yml", nucleiTemplateRoot).Output()
	if err != nil {
		return nil, fmt.Errorf("could not read the templates of Nuclei: %w", err)
	}
	nucleiTemplateCache.templates = parseNucleiTemplates(string(output))
	nucleiTemplateCache.readAt = time.Now()
	nucleiTemplateCache.counts = map[string]int{}
	return nucleiTemplateCache.templates, nil
}

// pickNucleiTemplates finds the templates behind the picked ids. Settings saved earlier can hold the
// file name where it differs from the id. missing names the ids that cannot run.
func pickNucleiTemplates(all []NucleiTemplate, ids []string) (picked []NucleiTemplate, missing []string) {
	for _, id := range ids {
		id = strings.TrimSpace(id)
		if id == "" {
			continue
		}
		wanted, found := strings.ToLower(id), false
		for _, template := range all {
			name := strings.ToLower(strings.TrimSuffix(strings.TrimSuffix(path.Base(template.Path), ".yaml"), ".yml"))
			templateID := strings.ToLower(template.ID)
			match, _ := path.Match(wanted, templateID)
			if template.Blocked || (!match && templateID != wanted && name != wanted) {
				continue
			}
			found = true
			if !slices.Contains(picked, template) {
				picked = append(picked, template)
			}
		}
		if !found {
			missing = append(missing, id)
		}
	}
	return picked, missing
}

var nucleiCategoryTags = map[string]string{
	"cves":             "cve",
	"vulnerabilities":  "vuln",
	"exposures":        "exposure",
	"technologies":     "tech",
	"misconfiguration": "misconfig",
	"takeovers":        "takeover",
	"network":          "network",
	"dns":              "dns",
	"headless":         "headless",
}

// nucleiChoice is what a person chose to run. ownDir is the folder with the uploaded templates.
type nucleiChoice struct {
	categories, severities  []string
	excludeIDs, excludeTags []string
	picked                  []NucleiTemplate
	ownDir                  string
	own                     int
	ownBrowser              bool
	config                  map[string]interface{}
}

// nucleiPass is one run of Nuclei in a scan. expected is 0 when only Nuclei knows the number.
type nucleiPass struct {
	what     string
	args     []string
	browser  bool
	expected int
}

// passes puts the small runs first, so the time limit can only cut the categories. The severities, the
// exclusions and the other filters narrow the categories. What was picked or uploaded always runs, also
// when it is on the list of templates that Nuclei leaves out by itself, which is what -it is for.
func (c nucleiChoice) passes() []nucleiPass {
	var passes []nucleiPass
	browser := getBoolConfig(c.config, "headless", false)
	if len(c.picked) > 0 {
		var paths []string
		needsBrowser := browser
		for _, template := range c.picked {
			paths = append(paths, nucleiTemplateRoot+template.Path)
			needsBrowser = needsBrowser || template.Browser
		}
		list := strings.Join(paths, ",")
		passes = append(passes, nucleiPass{what: "picked templates", args: []string{"-t", list, "-it", list},
			browser: needsBrowser, expected: len(c.picked)})
	}
	if c.own > 0 {
		passes = append(passes, nucleiPass{what: "uploaded templates", args: []string{"-t", c.ownDir, "-it", c.ownDir},
			browser: browser || c.ownBrowser, expected: c.own})
	}
	if args := c.categoryArgs(); args != nil {
		passes = append(passes, nucleiPass{what: "templates from the categories", args: args, browser: c.categoriesNeedBrowser()})
	}
	return passes
}

// categoriesNeedBrowser is also true without the browser option: the browser templates are the only thing
// that this category or protocol stands for.
func (c nucleiChoice) categoriesNeedBrowser() bool {
	return getBoolConfig(c.config, "headless", false) || slices.Contains(c.categories, "headless") ||
		slices.Contains(getStringSliceConfig(c.config, "protocol_types"), "headless")
}

// categoryArgs is nil when no category is chosen.
func (c nucleiChoice) categoryArgs() []string {
	var args []string
	for _, category := range c.categories {
		if tag := nucleiCategoryTags[category]; tag != "" {
			args = append(args, "-tags", tag)
		}
	}
	if len(args) == 0 {
		return nil
	}
	each := func(flag string, values []string) {
		for _, value := range values {
			if value != "" {
				args = append(args, flag, value)
			}
		}
	}
	each("-eid", c.excludeIDs)
	for _, template := range c.picked {
		args = append(args, "-eid", template.ID)
	}
	each("-etags", c.excludeTags)
	each("-severity", c.severities)
	each("-pt", getStringSliceConfig(c.config, "protocol_types"))
	if condition := getStringConfig(c.config, "template_condition", ""); condition != "" {
		args = append(args, "-tc", condition)
	}
	each("-a", getStringSliceConfig(c.config, "author_filter"))
	return args
}

// withNucleiDefaults fills in what the settings window shows for settings that name nothing: the default
// categories, and the default severities. others counts the picked and the uploaded templates.
func withNucleiDefaults(c nucleiChoice, others int) nucleiChoice {
	if len(c.categories) == 0 && others == 0 {
		c.categories = DefaultNucleiTemplates
	}
	if len(c.severities) == 0 {
		c.severities = DefaultNucleiSeverities
	}
	return c
}

// CountNucleiCategoryTemplates is how many templates the categories of these settings stand for. It asks
// Nuclei with the arguments of a scan, and leaves out what a scan cannot run.
func CountNucleiCategoryTemplates(ctx context.Context, categories, severities, excludeIDs, excludeTags []string,
	config map[string]interface{}) (int, error) {
	if len(categories) == 0 {
		return 0, nil
	}
	choice := withNucleiDefaults(nucleiChoice{categories: categories, severities: severities, excludeIDs: excludeIDs,
		excludeTags: excludeTags, config: config}, 0)
	args := choice.categoryArgs()
	if args == nil {
		return 0, nil
	}
	templates, err := NucleiTemplates(ctx)
	if err != nil {
		return 0, err
	}
	browser := choice.categoriesNeedBrowser()
	key := strings.Join(args, "\x00") + strconv.FormatBool(browser)
	nucleiTemplateCache.mu.Lock()
	count, known := nucleiTemplateCache.counts[key]
	nucleiTemplateCache.mu.Unlock()
	if known {
		return count, nil
	}

	listCtx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	output, err := exec.CommandContext(listCtx, "docker",
		append([]string{"exec", nucleiContainer, "nuclei", "-tl", "-silent"}, args...)...).Output()
	if err != nil {
		return 0, fmt.Errorf("could not count the templates: %w", err)
	}
	runs := make(map[string]bool, len(templates))
	for _, template := range templates {
		runs[template.Path] = !template.Blocked && (browser || !template.Browser)
	}
	for _, line := range strings.Split(string(output), "\n") {
		if runs[strings.TrimSpace(line)] {
			count++
		}
	}
	nucleiTemplateCache.mu.Lock()
	defer nucleiTemplateCache.mu.Unlock()
	if len(nucleiTemplateCache.counts) < 500 {
		nucleiTemplateCache.counts[key] = count
	}
	return count, nil
}

var (
	nucleiBrowserTemplate = regexp.MustCompile(`(?m)^headless:`)
	nucleiLoadedLine      = regexp.MustCompile(`Templates loaded for current scan: (\d+)`)
	nucleiExcludedLine    = regexp.MustCompile(`Excluded \d+ [^\n]*`)
)

// nucleiLoadedTemplates is the number of templates that Nuclei says it ran, or 0.
func nucleiLoadedTemplates(stderr string) int {
	found := nucleiLoadedLine.FindStringSubmatch(stripANSI(stderr))
	if found == nil {
		return 0
	}
	loaded, _ := strconv.Atoi(found[1])
	return loaded
}

// shortfall says that some of the picked or uploaded templates did not run, or is "".
func (p nucleiPass) shortfall(stderr string) string {
	loaded := nucleiLoadedTemplates(stderr)
	if p.expected == 0 || loaded >= p.expected {
		return ""
	}
	note := fmt.Sprintf("Only %d of the %d %s ran.", loaded, p.expected, p.what)
	if why := nucleiExcludedLine.FindAllString(stripANSI(stderr), -1); len(why) > 0 {
		note += " Nuclei says: " + strings.Join(why, " ")
	}
	return note
}
