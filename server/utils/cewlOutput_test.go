package utils

import (
	"errors"
	"reflect"
	"slices"
	"strings"
	"testing"
)

func TestCeWLCrawlsTheAddressHttpxFound(t *testing.T) {
	args := cewlArgs("https://www.example.com:443", "tester")
	if !slices.Contains(args, "https://www.example.com:443") {
		t.Errorf("the address was changed: %v", args)
	}
	if args[len(args)-2] != "--ua" || args[len(args)-1] != "tester" {
		t.Errorf("the user agent is missing: %v", args)
	}
}

func TestCeWLOutputTellsWordsFromMessages(t *testing.T) {
	const banner = "CeWL 6.3.1 (GetOptLong Deps) Robin Wood (robin@digi.ninja) (https://digi.ninja/)\n"
	words, message := cewlWords(banner + "Welcome, 12\nportal, 3\n")
	if !reflect.DeepEqual(words, []string{"welcome", "portal"}) || message != "" {
		t.Errorf("got %v, %q", words, message)
	}
	// Both lines are what CeWL printed for a host that does not exist and for a closed port. It ended
	// with exit code 0 each time.
	for _, line := range []string{
		"Couldn't hit the site https://gone.example.com, moving on",
		"Unable to connect to the site (https://app.example.com:9/)",
	} {
		words, message := cewlWords(banner + "\n" + line + "\nRun in verbose mode (-v) for more information\n\n")
		if len(words) != 0 || message != line {
			t.Errorf("got %v, %q, want the line %q", words, message, line)
		}
	}
}

func TestCeWLWithoutWordsSaysWhy(t *testing.T) {
	var unreachable cewlCrawls
	unreachable.addWords("https://a.test", 0, "Couldn't hit the site https://a.test, moving on")
	unreachable.addFailure("https://b.test", errors.New("exit status 1"), "")
	status, message := unreachable.emptyOutcome()
	if status != "error" || !strings.Contains(message, "https://a.test: failed. Couldn't hit the site") || !strings.Contains(message, "https://b.test: failed. exit status 1") {
		t.Errorf("no site could be read: %q, %q", status, message)
	}

	var empty cewlCrawls
	empty.addWords("https://a.test", 0, "")
	empty.addFailure("https://b.test", exitError(t, "124"), "")
	status, message = empty.emptyOutcome()
	if status != "completed" || !strings.Contains(message, "https://a.test: no words found") || !strings.Contains(message, "https://b.test: stopped at the 10 minute limit") {
		t.Errorf("one site was read and had no words: %q, %q", status, message)
	}
}

func TestGauLinesAreReadInBothForms(t *testing.T) {
	for line, want := range map[string]string{
		`{"url":"https://a.example.com/x"}`: "https://a.example.com/x",
		"https://b.example.com/y?z=1":       "https://b.example.com/y?z=1",
		" http://c.example.com ":            "http://c.example.com",
		"not a url":                         "",
	} {
		if got := gauResultURL(line); got != want {
			t.Errorf("%q: got %q, want %q", line, got, want)
		}
	}
}
