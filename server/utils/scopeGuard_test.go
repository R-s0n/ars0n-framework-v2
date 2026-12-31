package utils

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"slices"
	"strings"
	"testing"
)

// scopeKinds says for each kind of run that reaches a target which function asks the scan scope, or after
// "none:" why it needs none. A kind that only asks third parties is not listed.
var scopeKinds = map[string]string{
	"amass":                  "ExecuteAndParseAmassScan",
	"httpx":                  "ExecuteAndParseHttpxScan",
	"shuffledns":             "shuffleDNSScope",
	"cewl":                   "ExecuteAndParseCeWLScan",
	"shufflednscustom":       "ExecuteAndParseCeWLScan",
	"gospider":               "executeAndParseGoSpiderScan",
	"subdomainizer":          "executeAndParseSubdomainizerScan",
	"nuclei_screenshot":      "ExecuteAndParseNucleiScreenshotScan",
	"metadata":               "ExecuteAndParseMetaDataScan",
	"nuclei":                 "executeNucleiScan",
	"ip_port_scan":           "ExecuteIPPortScan",
	"company_metadata":       "ExecuteAndParseCompanyMetaDataScan",
	"investigate":            "ExecuteInvestigateScan",
	"investigate_fqdns":      "ExecuteFQDNInvestigation",
	"amass_enum_company":     "ExecuteAmassEnumCompanyScan",
	"katana_company":         "ExecuteKatanaCompanyScan",
	"waf_probe":              "ExecuteAndParseWAFProbeScan",
	"waf_probe_run":          "planProbeRun",
	"flow_detection":         "executeFlowDetectionRun",
	"detected_flow_run":      "RunDetectedFlow",
	"session_refresh":        "executeSessionRefreshRun",
	"linkfinder_url":         "ExecuteAndParseLinkFinderURLScan",
	"katana_url":             "executeCrawlerScan",
	"gospider_url":           "executeCrawlerScan",
	"endpoint_scan":          "ExecuteEndpointInvestigation",
	"endpoint_validation":    "ExecuteEndpointValidation",
	"endpoint_investigation": "ExecuteEndpointInvestigation",
	"arjun":                  "SelectParamEnumTargets",
	"x8":                     "ExecuteX8Scan",
	"fuzz_run":               "executeFuzzFlow",
	"ffuf_url":               "ExecuteAndParseFFUFURLScan",
	"reflection_probe":       "runReflectionProbe",
	"triage_run":             "runTriage",
	"vector_scan":            "runVectorScan",
	"custom_tool":            "loadCustomToolInputs",

	"amass_intel":  "none: looks up the networks of the company by name",
	"dnsx_company": "none: asks DNS resolvers for the records of a domain",
	"cloud_enum":   "none: guesses names at the cloud providers, which its settings choose",
	"auto_scan":    "none: starts the other tools, and each of them asks",
	"ffuf":         "none: the settings of ffuf_url and fuzz_run",
}

// scopeSenders lists each function that starts a program or opens a connection and does not ask the scan
// scope itself: which function asks before it is called, or after "none:" why none has to.
var scopeSenders = map[string]string{
	"engagementTools.go sendRawRequestFor":                     "sendInScope",
	"replayRequestUtils.go runReplayRedirectChain":             "repeaterScope",
	"replayRequestUtils.go SendReplayRequest":                  "repeaterScope",
	"replayRequestVersions.go executeReplaySend":               "repeaterScope",
	"requestFlowBuilder.go replayRequestFlowStepByID":          "LoadFlowSendRails",
	"vectorScan.go vectorToolCommand":                          "runVectorScan",
	"companyDomainStore.go runCompanyDomainTool":               "none: Subfinder, Assetfinder, GAU and dnsx, which ask archives and resolvers",
	"subdomainScrapingUtils.go ExecuteAndParseAssetfinderScan": "none: asks public sources",
	"subdomainScrapingUtils.go ExecuteAndParseGauScan":         "none: asks web archives",
	"subdomainScrapingUtils.go ExecuteAndParseSubfinderScan":   "none: asks public sources",
	"githubReconUtils.go askGitHub":                            "none: asks GitHub",
	"urlArchiveRun.go runArchiveHosts":                         "none: asks web archives",
	"metabigorCompanyUtils.go metabigorStdin":                  "none: asks public network registers",
	"arjunUtils.go runArjunGroup":                              "SelectParamEnumTargets",
	"authFlowsUtils.go sendRawRequestWithNote":                 "sendInScope",
	"authFlowsUtils.go sendStoredRequest":                      "sendInScope",
	"bruteForceUtils.go ExecuteAndParseShuffleDNSScan":         "shuffleDNSScope",
	"bruteForceUtils.go ExecuteAndParseShuffleDNSWithWordlist": "shuffleDNSScope",
	"bypassControl.go bypassScanClient":                        "liveBypassControlProbe",
	"consolidateAttackSurface.go getSSLInfoFast":               "ExecuteFQDNInvestigation",
	"consolidateAttackSurface.go getHTTPInfoFast":              "ExecuteFQDNInvestigation",
	"detectedFlowRun.go sendDetectedFlowRequest":               "RunDetectedFlow",
	"ffufURLScan.go runFFUFPhase":                              "ExecuteAndParseFFUFURLScan",
	"flowConditions.go sendFlowStepRequest":                    "LoadFlowSendRails",
	"ipPortScanUtils.go newIPPortScanRun":                      "ExecuteIPPortScan",
	"scanConnections.go connectDirectly":                       "ExecuteIPPortScan",
	"scanConnections.go viaProxy":                              "ExecuteIPPortScan",
	"metaDataUtils.go runMetaDataSSLScan":                      "ExecuteAndParseMetaDataScan",
	"nucleiUtils.go runNucleiPass":                             "executeNucleiScan",
	"redirectProbe.go ssrfProbeClient":                         "runVectorScan",
	"screenshotUtils.go tryAgain":                              "ExecuteAndParseNucleiScreenshotScan",
	"triageEncode.go SendOrdered":                              "runTriage",
	"triageEncode.go TriageClient":                             "runTriage",
	"triageRun.go triagePreludeClient":                         "runTriage",
	"urlCrawlerRun.go seedAnswer":                              "crawlStart",
	"urlScanUtils.go fetchStatusCode":                          "processURLGroup",

	"vectorScan.go makeContainerDir":              "none: makes a folder in the container of a tool",
	"vectorScan.go missingToolFiles":              "none: looks for files in the container of a tool",
	"customToolBroker.go defaultBrokerCustomPull": "none: pulls an admin-requested image through the docker-broker",
	"customToolBroker.go defaultBrokerCustomRun":  "loadCustomToolInputs",

	"apiPopulatorUtils.go SendRequestToBurp":         "none: a person sees each address before it is sent, without a target",
	"burpsuiteUtils.go PopulateBurpsuiteWithContext": "none: the handler in main.go filters the list of a target, and a person types the other lists",

	"amassIntelUtils.go ExecuteAmassIntelScan":                     "none: see amass_intel in scopeKinds",
	"cloudEnumUtils.go ExecuteAndParseCloudEnumScan":               "none: see cloud_enum in scopeKinds",
	"announcedRanges.go askRIPEstat":                               "none: asks RIPEstat",
	"censysCompanyUtils.go searchCensysForCompany":                 "none: asks Censys",
	"companyDomainUtils.go ExecuteAndParseCTLCompanyScan":          "none: asks crt.sh",
	"consolidateAttackSurface.go getASNInfoFast":                   "none: asks ipapi.co",
	"domainRecords.go fetchIANARDAPBootstrap":                      "none: asks data.iana.org for the RDAP registry list",
	"domainRecords.go rdapHTTPClient":                              "none: asks public RDAP registries and registrars",
	"investigateUtils.go getASNInfoForIP":                          "none: asks ipapi.co and ip-api.com",
	"githubReconUtils.go ExecuteGitHubReconScan":                   "none: asks GitHub",
	"securitytrailsCompanyUtils.go searchSecurityTrailsForCompany": "none: asks SecurityTrails",
	"shodanCompanyUtils.go searchShodanForCompanyWithReasons":      "none: asks Shodan",
	"subdomainScrapingUtils.go fetchSubdomainsFromRapidDNS":        "none: asks RapidDNS",
	"subdomainScrapingUtils.go fetchSubdomainsFromURLScan":         "none: asks urlscan.io",
	"subdomainScrapingUtils.go fetchSubdomainsFromHackerTarget":    "none: asks HackerTarget",
	"subdomainScrapingUtils.go fetchCTLFromCrtSh":                  "none: asks crt.sh",
	"subdomainScrapingUtils.go fetchCTLFromCertspotter":            "none: asks Cert Spotter",
	"ipPortScanUtils.go resolveHostname":                           "none: asks the DNS server",
	"metaDataUtils.go PerformDNSLookups":                           "none: asks the DNS server",
	"oobWebhook.go callRs0nWebhookAPI":                             "none: asks the callback service",
	"oobWebhook.go TestOOBWebhook":                                 "none: asks the callback service",
	"redirectPayloads.go CheckWebhookResultsSince":                 "none: asks the callback service",
	"vectorCanary.go canaryServes":                                 "none: asks the test page of the framework",
	"fuzzBaseline.go fuzzSilenceText":                              "none: opens no connection, it looks a name up for an error text",
}

// scopeInfrastructure is code that every sender goes through, or that only looks after files and processes
// in a container.
var scopeInfrastructure = map[string]string{
	"hackeroneProxyUtils.go hackeroneHTTPClient": "asks HackerOne",
	"ipPortScanUtils.go checkForWebService":      "only for tests",
	"dbImportExport.go newImportDownloadClient":  "downloads a database file that a person chose",
	"fuzzHostScope.go readFuzzWordlist":          "reads a file",
	"containerExec.go":                           "builds the command that a runner gives it",
	"discoveryScanControl.go":                    "stops tools",
	"httpNoFollow.go":                            "builds the client that a sender uses",
	"safeHTTP.go":                                "builds the connection that a sender uses",
	"scanHTTP.go":                                "ScanClient, which asks the scope given to WithScope",
	"nucleiContainer.go":                         "copies and removes files",

	"cloudEnumUtils.go createHybridResolverFile":            "copies a file",
	"ffufURLScan.go resolveWordlist":                        "looks at a file",
	"fuzzCancel.go killFfufForRun":                          "stops ffuf",
	"fuzzCompose.go wordlistLength":                         "looks at a file",
	"metabigorCompanyUtils.go metabigorStdinCommandForTest": "only for tests",
	"nucleiTemplates.go NucleiTemplates":                    "lists the template files",
	"nucleiTemplates.go CountNucleiCategoryTemplates":       "counts templates without running any",
	"scopeTools.go removeShuffleDNSFile":                    "removes a file",
	"vectorCanary.go dockerCanaryContainerState":            "looks at a container",
	"vectorScan.go readContainerFile":                       "copies a file",
	"vectorScan.go writeContainerFile":                      "copies a file",
	"wafProbeUtils.go estimateProbeCost":                    "counts requests without sending any",
	"wafProbeUtils.go DryRunWAFProbe":                       "counts requests without sending any",
	"wafProbeUtils.go recoverCheckpoint":                    "copies a file",
	"wafProbeUtils.go GetWAFProbeSchema":                    "prints the settings",
	"x8Utils.go killX8InContainer":                          "stops x8",
}

var senderNames = []string{"http.Client", "http.Get", "http.Head", "http.Post", "http.PostForm", "http.DefaultClient",
	"exec.Command", "exec.CommandContext", "net.Dialer", "net.Dial", "net.DialTimeout", "tls.Dial", "tls.Dialer", "tls.Client",
	"NewTaggedDockerCommand", "NewTaggedDockerPartCommand", "NewNoFollowClient", "NewScanClient", "NewSafeHTTPClient",
	"TargetEgressDialContext", "dialTargetTLS", "sendStoredRequest", "sendRawRequestWithNote", "sendRawRequestFor"}

var scopeAskers = []string{"LoadScanScope", "loadScanScopeWith", "LiveWebServersInScope", "sendInScope"}

type scopeFunc struct {
	sends, asks bool
	uses        []string
}

// scopeFuncs reads which functions of a file send something, which ask the scan scope, and what they use.
// A function that gets a scope and uses it asks too.
func scopeFuncs(name string, src any) (map[string]*scopeFunc, error) {
	file, err := parser.ParseFile(token.NewFileSet(), name, src, 0)
	if err != nil {
		return nil, err
	}
	out := map[string]*scopeFunc{}
	add := func(name string, params *ast.FieldList, body ast.Node) {
		f := &scopeFunc{}
		scopeParams := map[string]bool{}
		if params != nil {
			for _, p := range params.List {
				if star, ok := p.Type.(*ast.StarExpr); ok {
					if id, ok := star.X.(*ast.Ident); ok && id.Name == "ScanScope" {
						for _, n := range p.Names {
							scopeParams[n.Name] = true
						}
					}
				}
			}
		}
		ast.Inspect(body, func(n ast.Node) bool {
			switch n := n.(type) {
			case *ast.SelectorExpr:
				if pkg, ok := n.X.(*ast.Ident); ok && slices.Contains(senderNames, pkg.Name+"."+n.Sel.Name) {
					f.sends = true
				}
			case *ast.Ident:
				f.uses = append(f.uses, n.Name)
				f.sends = f.sends || slices.Contains(senderNames, n.Name)
				f.asks = f.asks || slices.Contains(scopeAskers, n.Name) || scopeParams[n.Name]
			}
			return true
		})
		if other := out[name]; other != nil { // a method and a function of the same name
			f.sends, f.asks, f.uses = f.sends || other.sends, f.asks || other.asks, append(f.uses, other.uses...)
		}
		out[name] = f
	}
	for _, d := range file.Decls {
		switch d := d.(type) {
		case *ast.FuncDecl:
			if d.Body != nil {
				add(d.Name.Name, d.Type.Params, d.Body)
			}
		case *ast.GenDecl:
			for _, spec := range d.Specs {
				if v, ok := spec.(*ast.ValueSpec); ok {
					for i, value := range v.Values {
						if lit, ok := value.(*ast.FuncLit); ok && i < len(v.Names) {
							add(v.Names[i].Name, lit.Type.Params, lit.Body)
						} else if i < len(v.Names) {
							add(v.Names[i].Name, nil, value)
						}
					}
				}
			}
		}
	}
	return out, nil
}

// Every tool has to leave alone what the scope rules of its target shut out. This walks every kind of run
// and every function that sends something, so a new one has to say where that happens.
func TestEveryToolAsksTheScanScope(t *testing.T) {
	files, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	funcs := map[string]*scopeFunc{}
	senders := map[string]bool{}
	for _, f := range files {
		if !strings.HasSuffix(f.Name(), ".go") || strings.HasSuffix(f.Name(), "_test.go") {
			continue
		}
		found, err := scopeFuncs(f.Name(), nil)
		if err != nil {
			t.Fatal(err)
		}
		for name, fn := range found {
			if other := funcs[name]; other != nil { // methods of the same name
				fn.uses, other.uses = append(fn.uses, other.uses...), nil
			}
			funcs[name] = fn
			if fn.sends && !fn.asks {
				senders[f.Name()+" "+name] = true
			}
		}
	}
	// leadsTo reports whether one function uses another, also through others.
	leadsTo := func(from, to string) bool {
		seen, queue := map[string]bool{from: true}, []string{from}
		for ; len(queue) > 0; queue = queue[1:] {
			if queue[0] == to {
				return true
			}
			for _, next := range funcs[queue[0]].uses {
				if funcs[next] != nil && !seen[next] {
					seen[next] = true
					queue = append(queue, next)
				}
			}
		}
		return false
	}

	used := map[string]bool{}
	for sender := range senders {
		file, name, _ := strings.Cut(sender, " ")
		if scopeInfrastructure[file] != "" || scopeInfrastructure[sender] != "" {
			used[file], used[sender] = true, true
			continue
		}
		asker := scopeSenders[sender]
		used[sender] = true
		switch {
		case asker == "":
			t.Errorf("%s sends something and does not ask the scan scope. Filter what it works on with LoadScanScope(target).Keep, "+
				"or name the function that does in scopeSenders.", sender)
		case strings.HasPrefix(asker, "none: "):
		case funcs[asker] == nil || !funcs[asker].asks:
			t.Errorf("%s relies on %s, which does not ask the scan scope", sender, asker)
		case !leadsTo(asker, name) && !slices.ContainsFunc(senderCallers(funcs, asker), func(caller string) bool { return leadsTo(caller, name) }):
			t.Errorf("%s relies on %s, and no code runs both", sender, asker)
		}
	}
	for _, list := range []map[string]string{scopeSenders, scopeInfrastructure} {
		for key := range list {
			if !used[key] {
				t.Errorf("%s no longer sends anything without asking the scan scope. Take it out of the list.", key)
			}
		}
	}

	for _, kind := range ScanKinds() {
		asker := scopeKinds[kind.Key]
		used["kind "+kind.Key] = true
		switch {
		case strings.HasPrefix(asker, "none: "):
		case asker == "" && (kind.Reach == ReachNone || kind.Reach == ReachThirdPartyOnly):
		case asker == "":
			t.Errorf("runs of %s reach a target. Name the function that asks the scan scope for them in scopeKinds.", kind.Key)
		case funcs[asker] == nil || !funcs[asker].asks:
			t.Errorf("runs of %s rely on %s, which does not ask the scan scope", kind.Key, asker)
		}
		for _, runner := range kind.Runners {
			if asker != "" && !strings.HasPrefix(asker, "none: ") && funcs[runner.Func] != nil && !leadsTo(runner.Func, asker) {
				t.Errorf("runs of %s start in %s, which never gets to %s", kind.Key, runner.Func, asker)
			}
		}
	}
	for key := range scopeKinds {
		if !used["kind "+key] {
			t.Errorf("there is no kind of run called %s", key)
		}
	}
}

// senderCallers lists the functions that use name.
func senderCallers(funcs map[string]*scopeFunc, name string) (callers []string) {
	for caller, f := range funcs {
		if slices.Contains(f.uses, name) {
			callers = append(callers, caller)
		}
	}
	return callers
}

func TestScopeFuncsAreRecognised(t *testing.T) {
	const head = "package x\n"
	for src, want := range map[string]struct{ sends, asks bool }{
		`func f() { exec.Command("docker", "exec", "x") }`:                                  {true, false},
		`func f() { c := &http.Client{}; c.Do(nil) }`:                                       {true, false},
		`func f() { NewTaggedDockerCommand(nil, "", nil) }`:                                 {true, false},
		`var f = func(argv []string) { exec.CommandContext(nil, argv[0]) }`:                 {true, false},
		`func f(id string) { s := LoadScanScope(id); s.Keep(nil); exec.Command("docker") }`: {true, true},
		`func f(s *ScanScope) { s.Keep(nil); exec.Command("docker") }`:                      {true, true},
		`func f(s *ScanScope) { exec.Command("docker") }`:                                   {true, false},
		`func f() { println("LoadScanScope") }`:                                             {false, false},
	} {
		got, err := scopeFuncs("x.go", head+src)
		if err != nil {
			t.Fatal(err)
		}
		if got["f"].sends != want.sends || got["f"].asks != want.asks {
			t.Errorf("%s\n\tsends %v and asks %v, want %+v", src, got["f"].sends, got["f"].asks, want)
		}
	}
}
