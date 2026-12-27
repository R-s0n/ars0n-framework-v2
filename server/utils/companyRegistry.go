package utils

// The Company workflow registry itself: which tools exist, in what order, and what each one is.
//
// The vocabularies live in companyOptionsNetwork.go, companyOptionsRootDomains.go,
// companyOptionsRootDomainsApi.go, companyOptionsCloudAssets.go and companyOptionsKatana.go. This
// file only binds them to a tool, so that the registration order - which is the order the Company
// workflow's cards appear on screen - can be read in one place.
//
// nuclei is registered here TOO, and it shares the Wildcard vocabulary by reference rather than by
// copy. See companyNucleiShare.go for why, and for where its settings are stored.

func init() {
	registerCompanyTools(
		CompanyTool{
			Key: "amass_intel", Name: "Amass Intel", Step: 1, Phase: "ASN (On-Prem) Network Ranges",
			Image: amassImage, Binary: "amass intel", Version: "v4.2.0",
			Invocation: "ExecuteAmassIntelScan",
			Groups:     amassIntelCompanyGroups, Options: amassIntelCompanyOptions, OwnedFlags: amassIntelCompanyOwned,
			Limitation: "Amass searches public registries for network ranges by company name. Not every company registers ranges under its own name, so an empty result is common.",
		},
		CompanyTool{
			Key: "metabigor_company", Name: "Metabigor", Step: 2, Phase: "ASN (On-Prem) Network Ranges",
			Container: "ars0n-framework-v2-metabigor-1", Binary: "metabigor net --org",
			Invocation: "ExecuteMetabigorCompanyScan",
			Groups:     metabigorCompanyGroups, Options: metabigorCompanyOptions, OwnedFlags: metabigorCompanyOwned,
			Limitation: "Metabigor finds every network owner whose name contains the company name. Check that the ranges belong to the company before you scan them.",
		},
		CompanyTool{
			Key: "ip_port_scan", Name: "Discover Live Web Servers (On-Prem)", Step: 3,
			Phase:      "Discover Live Web Servers (On-Prem)",
			Invocation: "ExecuteIPPortScan",
			Groups:     ipPortScanCompanyGroups, Options: ipPortScanCompanyOptions, OwnedFlags: ipPortScanCompanyOwned,
			Limitation: "This step checks TCP ports on the IPv4 addresses of the consolidated network ranges. It contacts the addresses in them, so remove ranges that are out of scope first.",
		},
		CompanyTool{
			Key: "ctl_company", Name: "CRT (Certificate Transparency)", Step: 4,
			Phase:      "Root Domain Discovery (No API Key)",
			Invocation: "ExecuteAndParseCTLCompanyScan",
			Groups:     ctlCompanyGroups, Options: ctlCompanyOptions, OwnedFlags: ctlCompanyOwned,
			Limitation: "This step searches the public certificate logs of crt.sh for the company name. It needs no API key and does not contact the company.",
		},
		CompanyTool{
			Key: "securitytrails_company", Name: "SecurityTrails", Step: 5,
			Phase:      "Root Domain Discovery (API Key)",
			Version:    "API v1",
			Invocation: "ExecuteSecurityTrailsCompanyScan",
			Groups:     securityTrailsCompanyGroups, Options: securityTrailsCompanyOptions, OwnedFlags: securityTrailsCompanyOwned,
			Limitation: "This step needs a SecurityTrails API key from Settings. It reads up to 5 pages, and every page counts against your monthly allowance.",
		},
		CompanyTool{
			Key: "github_recon", Name: "GitHub Recon Tools", Step: 6,
			Phase:     "Root Domain Discovery (API Key)",
			Container: "ars0n-framework-v2-github-recon-1", Binary: "python3 /app/github-search/github-endpoints.py",
			Version:    "2.0.1",
			Invocation: "ExecuteGitHubReconScan",
			Groups:     githubReconCompanyGroups, Options: githubReconCompanyOptions, OwnedFlags: githubReconCompanyOwned,
			Limitation: "This step needs a GitHub token from Settings. It reads the first 100 matching files on GitHub.",
		},
		CompanyTool{
			Key: "shodan_company", Name: "Shodan", Step: 7,
			Phase:      "Root Domain Discovery (API Key)",
			Version:    "API v1",
			Invocation: "ExecuteShodanCompanyScan",
			Groups:     shodanCompanyGroups, Options: shodanCompanyOptions, OwnedFlags: shodanCompanyOwned,
			Limitation: "This step needs a Shodan API key of a membership or a paid plan from Settings. It reads up to 5 pages for each of its four searches, and every page uses one query credit.",
		},
		CompanyTool{
			Key: "censys_company", Name: "Censys", Step: 8,
			Phase:      "Root Domain Discovery (API Key)",
			Version:    "Search API v2",
			Invocation: "ExecuteCensysCompanyScan",
			Groups:     censysCompanyGroups, Options: censysCompanyOptions, OwnedFlags: censysCompanyOwned,
			Limitation: "This step needs a Censys access token and organization ID from Settings. Censys only lets paid plans search. It reads up to 5 pages, and every page uses one credit.",
		},
		CompanyTool{
			Key: "amass_enum_company", Name: "Amass Enum", Step: 9,
			Phase: "Cloud Asset Enumeration (DNS)",
			Image: amassImage, Binary: "amass enum", Version: "v4.2.0",
			Invocation: "ExecuteAmassEnumCompanyScan",
			Groups:     amassEnumCompanyGroups, Options: amassEnumCompanyOptions, OwnedFlags: amassEnumCompanyOwned,
			Limitation: "The selected domains are scanned one after the other. Each one gets up to 25 minutes unless you change the time limit.",
		},
		CompanyTool{
			Key: "dnsx_company", Name: "DNSx", Step: 10,
			Phase:     "Cloud Asset Enumeration (DNS)",
			Container: "ars0n-framework-v2-dnsx-1", Binary: "dnsx",
			Version:    "v1.3.1",
			Invocation: "ExecuteDNSxCompanyScan",
			Groups:     dnsxCompanyGroups, Options: dnsxCompanyOptions, OwnedFlags: dnsxCompanyOwned,
		},
		CompanyTool{
			Key: "cloud_enum", Name: "Cloud Enum", Step: 11,
			Phase:     "Cloud Asset Enumeration (Brute-Force & Crawl)",
			Container: "ars0n-framework-v2-cloud_enum-1", Binary: "python cloud_enum.py",
			Invocation: "ExecuteAndParseCloudEnumScan",
			Groups:     cloudEnumCompanyGroups, Options: cloudEnumCompanyOptions, OwnedFlags: cloudEnumCompanyOwned,
			Limitation: "Keywords, platforms, services, regions and your own word lists are set in the other sections of this window.",
		},
		CompanyTool{
			Key: "katana_company", Name: "Katana", Step: 12,
			Phase:     "Cloud Asset Enumeration (Brute-Force & Crawl)",
			Container: "ars0n-framework-v2-katana-1", Binary: "katana", Version: "v1.8.0",
			Invocation: "ExecuteKatanaCompanyScan",
			Groups:     katanaCompanyGroups, Options: katanaCompanyOptions, OwnedFlags: katanaCompanyOwned,
			Limitation: "Three domains are crawled at the same time, and each one gets up to 10 minutes.",
		},
		CompanyTool{
			Key: "nuclei", Name: "Nuclei", Step: 13, Phase: "Vulnerability scanning",
			Container: "ars0n-framework-v2-nuclei-1", Binary: "nuclei",
			Version:    "v3.11.1",
			Invocation: "executeNucleiScan",
			// THE SAME MAPS, BY REFERENCE. Not copies. See companyNucleiShare.go.
			Groups: nucleiWildcardGroups, Options: nucleiWildcardOptions, OwnedFlags: nucleiWildcardOwned,
			DelegatesTo: "wildcard_tool_settings (tool 'nuclei')",
			Limitation:  "Speed, time limits, network and browser settings. Templates, severities and targets are chosen in the scan settings.",
		},
	)
}

// CompanyTargetSelectionStores names, for each tool, the EXISTING config store that owns its target
// selection, and states what would collide if the two vocabularies were merged.
//
// Served alongside the registry so that both surfaces can say, on the tool's own card, where the
// "which targets" question is answered. That matters because the answer is a different screen: an
// operator who cannot find the domain picker on the settings tab has to be told it is the tab next
// door rather than left to conclude the feature is missing.
//
// THE INVARIANT THIS DOCUMENTS: every key listed under owns_keys corresponds to a flag that is
// declared framework-owned in the vocabulary, so the same setting can never be written in two
// places. TestCompanyTargetSelectionFlagsAreOwned asserts it.
func CompanyTargetSelectionStores() map[string]map[string]any {
	return map[string]map[string]any{
		"amass_intel": {
			"table":       "amass_intel_configs",
			"owns_keys":   []string{"selected_network_ranges"},
			"owned_flags": []string{"-org", "-d", "-df", "-addr", "-asn", "-cidr"},
			"note":        "The search uses the company name of this target.",
		},
		"amass_enum_company": {
			"table":       "amass_enum_configs",
			"owns_keys":   []string{"selected_domains", "include_wildcard_results", "wildcard_domains"},
			"owned_flags": []string{"-d", "-df"},
			"note":        "The scan covers the domains you select in this window.",
		},
		"dnsx_company": {
			"table":       "dnsx_configs",
			"owns_keys":   []string{"selected_domains", "include_wildcard_results", "wildcard_domains"},
			"owned_flags": []string{"-l", "-d"},
			"note":        "The scan covers the domains you select in this window.",
		},
		"katana_company": {
			"table":       "katana_company_configs",
			"owns_keys":   []string{"selected_domains", "include_wildcard_results", "selected_wildcard_domains", "selected_live_web_servers"},
			"owned_flags": []string{"-u", "-list"},
			"note":        "The scan covers the domains you select in this window.",
		},
		"cloud_enum": {
			"table": "cloud_enum_configs",
			"owns_keys": []string{
				"keywords", "threads", "enabled_platforms", "custom_dns_server", "dns_resolver_mode",
				"resolver_config", "additional_resolvers", "mutations_file_path", "brute_file_path",
				"resolver_file_path", "selected_services", "selected_regions",
			},
			"owned_flags": []string{
				"-k", "--keyword", "-kf", "--keyfile", "-t", "--threads", "-m", "--mutations", "-b", "--brute",
				"-ns", "--nameserver", "-nsf", "--nameserverfile", "--disable-aws", "--disable-azure",
				"--disable-gcp", "--aws-services", "--azure-services", "--gcp-services", "--aws-regions",
				"--azure-regions", "--gcp-regions",
			},
			"note": "The scan uses the keywords you enter in this window.",
		},
		"nuclei": {
			"table": "nuclei_configs",
			"owns_keys": []string{
				"targets", "templates", "severities", "template_ids", "exclude_ids", "exclude_tags",
				"uploaded_templates", "target_mode",
			},
			"owned_flags": []string{"-list", "-u", "-t", "-tags", "-severity", "-id", "-eid", "-etags", "-ept", "-dast"},
			"note":        "Targets and templates are chosen in the scan settings.",
		},
		"ip_port_scan": {
			"table":       "",
			"owns_keys":   []string{},
			"owned_flags": []string{"consolidated_network_ranges (the target set)"},
			"note":        "The scan covers every range in the consolidated network ranges.",
		},
	}
}
