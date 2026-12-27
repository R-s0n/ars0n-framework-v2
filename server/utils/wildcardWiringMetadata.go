package utils

import "slices"

// metadataRunOptions is what one metadata scan does: which steps run, and how Katana crawls.
type metadataRunOptions struct {
	Screenshots, Katana, Ffuf, Tech, SSL          bool
	KatanaDepth, KatanaTimeout, KatanaConcurrency int
}

// metadataRunOptionsFrom reads the settings the Metadata window saved for the target. The steps a run
// names itself win. With nothing saved and nothing named, these are the defaults the window shows.
func metadataRunOptionsFrom(saved map[string]any, requested map[string]bool) metadataRunOptions {
	step := func(name, key string, fallback bool) bool {
		if on, ok := requested[name]; ok {
			return on
		}
		return companyBoolSetting(saved, key, fallback)
	}
	return metadataRunOptions{
		Screenshots:       step("screenshots", "runScreenshots", true),
		Katana:            step("katana", "runKatana", false),
		Ffuf:              step("ffuf", "runFfuf", false),
		Tech:              step("technology", "runTech", true),
		SSL:               step("ssl", "runSSL", true),
		KatanaDepth:       companyIntSetting(saved, "katanaDepth", 2),
		KatanaTimeout:     companyIntSetting(saved, "katanaTimeout", 30),
		KatanaConcurrency: companyIntSetting(saved, "katanaConcurrency", 15),
	}
}

// withoutSkippedURLs drops the web servers a person took out in the Metadata window.
func withoutSkippedURLs(urls []string, saved map[string]any) []string {
	skip, _ := listSetting(saved["skipUrls"])
	return slices.DeleteFunc(urls, func(address string) bool { return slices.Contains(skip, address) })
}

func init() {
	markWildcardRunnerWired("metadata")
}
