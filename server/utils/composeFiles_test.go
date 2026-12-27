package utils

import (
	"os"
	"regexp"
	"strings"
	"testing"
)

// servicesWithoutInit are the services that need no init process, with the reason.
var servicesWithoutInit = map[string]string{
	"nginx":   "nginx cleans up every process that is left to it",
	"client":  "nginx cleans up every process that is left to it",
	"db":      "Postgres cleans up every process that is left to it",
	"db-init": "it runs one script and ends",
	"docker-broker": "it changes to another user after the start, and an init process may not send that " +
		"user the stop signal; it waits for every process it starts",
}

// composeServices returns the text of every service in a compose file, by name.
func composeServices(t *testing.T, name string) (services map[string]string, whole string) {
	t.Helper()
	raw, err := os.ReadFile("../../" + name)
	if err != nil {
		t.Fatal(err)
	}
	whole = strings.ReplaceAll(string(raw), "\r\n", "\n")
	_, block, found := strings.Cut(whole, "\nservices:\n")
	if !found {
		t.Fatalf("%s has no services", name)
	}
	if at := regexp.MustCompile(`(?m)^[a-z]`).FindStringIndex(block); at != nil {
		block = block[:at[0]]
	}
	services = map[string]string{}
	starts := regexp.MustCompile(`(?m)^  ([a-z0-9_-]+):\s*$`).FindAllStringSubmatchIndex(block, -1)
	for i, start := range starts {
		end := len(block)
		if i+1 < len(starts) {
			end = starts[i+1][0]
		}
		services[block[start[2]:start[3]]] = block[start[0]:end]
	}
	return services, whole
}

// A new service needs both, or it fills up over many runs: its process limit with processes that ended,
// and the disk with its output.
func TestEveryServiceHasAnInitProcessAndALogLimit(t *testing.T) {
	hasInit := regexp.MustCompile(`(?m)^    init: true\s*$`)
	ownInit := regexp.MustCompile(`(?m)^    init:`)
	logging := regexp.MustCompile(`(?m)^    logging:`)
	sharedLimit := regexp.MustCompile(`(?m)^    logging: \*log-limit\s*$`)
	const limit = "driver: json-file\n%soptions:\n%s  max-size: \"10m\"\n%s  max-file: \"3\"\n"
	written := func(indent string) string { return strings.ReplaceAll(limit, "%s", indent) }

	base, whole := composeServices(t, "docker-compose.yml")
	if len(base) < 50 {
		t.Fatalf("read only %d services from docker-compose.yml", len(base))
	}
	if !strings.Contains(whole, "\nx-logging: &log-limit\n  "+written("  ")) {
		t.Error("docker-compose.yml has no shared log limit named log-limit")
	}
	for name, text := range base {
		if !sharedLimit.MatchString(text) {
			t.Errorf("%s has no log limit. Add \"logging: *log-limit\" to it.", name)
		}
		_, needsNone := servicesWithoutInit[name]
		if needsNone == hasInit.MatchString(text) {
			t.Errorf("%s: add \"init: true\" to it, or list it in servicesWithoutInit with the reason, not both", name)
		}
	}

	// The other files are laid over docker-compose.yml, so a service of that file keeps what it has there.
	for _, file := range []string{"docker-compose.prod.yml", "docker-compose.ghcr.yml", "docker-compose.profiles.yml"} {
		services, _ := composeServices(t, file)
		if len(services) == 0 {
			t.Errorf("read no services from %s", file)
		}
		for name, text := range services {
			if _, known := base[name]; known {
				if ownInit.MatchString(text) || logging.MatchString(text) {
					t.Errorf("%s in %s changes the init process or the log limit it has in docker-compose.yml", name, file)
				}
				continue
			}
			if !hasInit.MatchString(text) || !strings.Contains(text, "\n    logging:\n      "+written("      ")) {
				t.Errorf("%s is only in %s, so it needs its own \"init: true\" and log limit there", name, file)
			}
		}
	}
}

// The settings tell a person to put a file in the wordlists folder. A tool without that folder never
// finds the file.
func TestEveryToolWithAFileOptionHasTheWordlistsFolder(t *testing.T) {
	services, _ := composeServices(t, "docker-compose.yml")
	checked := 0
	for _, tool := range VectorTools() {
		for key, option := range tool.Options {
			if option.Kind != "path" || !strings.Contains(option.Help+option.Placeholder, "/app/wordlists") {
				continue
			}
			checked++
			found := false
			for _, text := range services {
				found = found || strings.Contains(text, "container_name: "+tool.Container+"\n") &&
					strings.Contains(text, "\n      - ./wordlists:/app/wordlists:ro\n")
			}
			if !found {
				t.Errorf("%s has the file option %s. Add \"./wordlists:/app/wordlists:ro\" to the volumes of its service.", tool.Key, key)
			}
		}
	}
	if checked < 10 {
		t.Fatalf("read only %d file options", checked)
	}
}
