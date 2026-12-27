package utils

import (
	"errors"
	"reflect"
	"testing"
)

func TestNucleiFailureReasonNamesTheCause(t *testing.T) {
	exit := errors.New("exit status 1")
	stderr := "\x1b[34mINF\x1b[0m Current nuclei version\n[\x1b[35mFTL\x1b[0m] Could not run nuclei: no templates provided for scan\n"
	if got := nucleiFailureReason(exit, stderr); got != "Could not run nuclei: no templates provided for scan" {
		t.Errorf("got %q", got)
	}
	if got := nucleiFailureReason(exit, ""); got != "exit status 1" {
		t.Errorf("with no output the exit status is all there is, got %q", got)
	}
}

func TestScreenshotFilesMatchTheTemplatesNames(t *testing.T) {
	// The first name was read out of the container after a real run.
	for url, want := range map[string]string{
		"http://app.lab.fwlab.test:80":     "http:__app.lab.fwlab.test:80.png",
		"https://my_app.example.com:8443/": "https:__my_app.example.com:8443.png",
	} {
		if got := screenshotFileName(url); got != want {
			t.Errorf("%s: got %q, want %q", url, got, want)
		}
	}
}

func TestSSLFindingsMatchBothStoredForms(t *testing.T) {
	for in, want := range map[string][]string{
		"example.com:443":         {"https://example.com", "https://example.com:443"},
		"example.com":             {"https://example.com", "https://example.com:443"},
		"example.com:8443":        {"https://example.com:8443"},
		"https://example.com:443": {"https://example.com", "https://example.com:443"},
		"[2001:db8::1]:443":       {"https://[2001:db8::1]", "https://[2001:db8::1]:443"},
	} {
		if got := sslFindingURLs(in); !reflect.DeepEqual(got, want) {
			t.Errorf("%s: got %v, want %v", in, got, want)
		}
	}
}
