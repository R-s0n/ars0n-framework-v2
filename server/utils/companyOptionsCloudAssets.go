package utils

// The Company workflow's option vocabulary, part 3 of 4: Cloud Asset Enumeration (DNS) and the
// cloud_enum brute-force step.
//
// amass enum and dnsx BOTH run once PER SELECTED DOMAIN in a sequential loop with no aggregate
// deadline, and both handle a per-domain failure with `continue` while the overall scan is still
// finalised as status 'success'. That shape is why the timeout and resolver options here carry
// harder warnings than their Wildcard equivalents: a setting that makes one domain fail removes it
// from the results without removing it from the apparent coverage.

// ---------------------------------------------------------------------------------------------
// amass_enum_company  (step 9)
// ---------------------------------------------------------------------------------------------

var amassEnumCompanyGroups = []string{
	"Enumeration Mode", "Brute Forcing", "DNS Resolvers & Rate", "Scope Filters", "Runtime",
}

// Same caffix/amass v4.2.0 image and same `enum` subcommand the Wildcard workflow measured flag by
// flag, so those measurements carry over unchanged: -exclude and -include parse and do nothing,
// -silent exits 0 with zero bytes on both streams, -json/-ip/-src do not exist in v4.2.0, -w fails
// without a volume mount, -bl is the only working filter, and -timeout is MINUTES.
var amassEnumCompanyOwned = map[string]string{
	"-d":  "The scan covers the domains you selected for this step.",
	"-df": "The scan covers the domains you selected for this step.",

	"-nocolor": "Always on, so the framework can read the output.",
	"-passive": "Passive is what you get when active enumeration is off.",
	"-silent":  "Hides the results the framework has to read.",
	"-demo":    "Hides parts of the output, which the framework then could not read.",

	"-exclude": "Has no effect in this version of Amass.",
	"-include": "Has no effect in this version of Amass.",
	"-ef":      "Needs a file inside the tool's container, which a scan does not provide.",
	"-if":      "Needs a file inside the tool's container, which a scan does not provide.",

	"-max-dns-queries": "Replaced by the DNS queries per second setting.",
	"-json":            "This version of the tool does not have this flag.",
	"-ip":              "This version of the tool does not have this flag.",
	"-src":             "This version of the tool does not have this flag.",

	"-addr": "The scan covers the domains you selected for this step.",
	"-asn":  "The scan covers the domains you selected for this step.",
	"-cidr": "The scan covers the domains you selected for this step.",

	"-o":   "Changes the output format or sends the output to a file. The framework reads the normal output, so this stays fixed.",
	"-oA":  "Changes the output format or sends the output to a file. The framework reads the normal output, so this stays fixed.",
	"-dir": "Writes to a folder in a container that is removed after the scan.",
	"-log": "Writes to a folder in a container that is removed after the scan.",
	"-v":   "Only changes what is printed, not what is scanned.",

	"-w":   "Needs a wordlist file inside the Amass container, which a scan does not provide.",
	"-aw":  "Needs a wordlist file inside the Amass container, which a scan does not provide.",
	"-wm":  "Generates far more names than a scan can check in reasonable time.",
	"-awm": "Generates far more names than a scan can check in reasonable time.",
	"-blf": "Needs a file inside the tool's container, which a scan does not provide.",
	"-nf":  "Needs a file inside the tool's container, which a scan does not provide.",
	"-rf":  "Use the list of untrusted resolvers instead.",
	"-trf": "Use the list of trusted resolvers instead.",

	"-config":  "Needs a file inside the tool's container, which a scan does not provide.",
	"-scripts": "Needs a file inside the tool's container, which a scan does not provide.",
	"-iface":   "A scan always uses the container's only network interface.",
	"-list":    "Prints information and exits without scanning.",
	"-h":       "Prints information and exits without scanning.",
	"-help":    "Prints information and exits without scanning.",
	"-version": "Prints information and exits without scanning.",
}

var amassEnumCompanyOptions = map[string]CompanyOptionMeta{
	"activeMode": {
		Kind: "bool", Group: "Enumeration Mode", Label: "Active enumeration",
		Flag: "-active", Provenance: "measured",
		Placeholder: "Off. Only public sources and DNS are used.",
		Why:         "Tries zone transfers and reads names from TLS certificates on the company's own servers. This often finds cloud names that no public source knows.",
		Danger:      "Connects directly to the company's servers. Leave it off on a program that allows passive work only.",
	},
	"bruteForce": {
		Kind: "bool", Group: "Enumeration Mode", Label: "DNS brute force",
		Flag: "-brute", Provenance: "runner",
		Placeholder: "On.",
		Why:         "Tries the names from the built-in wordlist. It finds most on domains that public sources know little about.",
		Danger:      "This is the slowest part of the scan. Turning it off makes the scan shorter and finds less.",
	},
	"alterations": {
		Kind: "bool", Group: "Enumeration Mode", Label: "Try altered names",
		Flag: "-alts", Provenance: "runner",
		Placeholder: "On.",
		Why:         "Tries variations of names it already found, such as dev2 after dev1. Useful when the company follows a naming pattern, otherwise mostly extra DNS queries.",
	},
	"maxDepth": {
		Kind: "int", Group: "Brute Forcing", Label: "Deepest level to brute force",
		Flag: "-max-depth", Provenance: "unverified", Min: cfNum(3),
		Placeholder: "No limit.",
		Why:         "The largest number of name parts to brute force, such as 4 for a.b.example.com. Lower it to keep a large scan short.",
		Danger:      "Values below 3 are refused, because they can stop brute forcing altogether.",
	},
	"minForRecursive": {
		Kind: "int", Group: "Brute Forcing", Label: "Names needed before going one level deeper",
		Flag: "-min-for-recursive", Provenance: "runner", Min: cfNum(1), Max: cfNum(10),
		InertWhenKey: "noRecursive",
		Placeholder:  "2. Amass brute forces below a name once it has found two names there.",
		Why:          "Raise it to go deeper in fewer places and finish sooner. Lower it to 1 to go deeper everywhere.",
	},
	"noRecursive": {
		Kind: "bool", Group: "Brute Forcing", Label: "Do not brute force deeper levels",
		Flag: "-norecursive", Provenance: "measured",
		Placeholder: "Off. Deeper levels are brute forced too.",
		Why:         "Keeps a scan of many domains manageable by checking the first level only.",
		Danger:      "Names below the first level are then only found through public sources.",
	},
	"untrustedResolvers": {
		Kind: "list", Group: "DNS Resolvers & Rate", Label: "Untrusted DNS resolvers",
		Flag: "-r", Repeatable: true, Provenance: "runner",
		Placeholder: "18 public resolvers, such as Google, Cloudflare and Quad9.",
		Why:         "These servers do the bulk of the lookups, so they decide how fast brute forcing goes. Replace them if you run your own.",
		Danger:      "If they do not answer, brute forcing finds nothing and only names from public sources remain.",
	},
	"trustedResolvers": {
		Kind: "list", Group: "DNS Resolvers & Rate", Label: "Trusted DNS resolvers",
		Flag: "-tr", Repeatable: true, Provenance: "measured",
		Placeholder: "The built-in list of Amass.",
		Why:         "These servers confirm the names that the untrusted resolvers found.",
		Danger:      "Names that a trusted resolver cannot confirm are dropped, so use servers you know work.",
	},
	"resolverQPS": {
		Kind: "int", Group: "DNS Resolvers & Rate", Label: "DNS queries per second for each untrusted resolver",
		Flag: "-rqps", Provenance: "runner", Min: cfNum(0), Max: cfNum(10000),
		ShadowedBy:  "Settings has a value for all targets. A value here wins for this target.",
		Placeholder: "The Amass rate limit from Settings, 10 by default. 0 means no limit.",
		Why:         "The main speed control. With 18 resolvers, 10 per resolver is about 180 queries per second in total. A value here wins over the one in Settings.",
	},
	"trustedResolverQPS": {
		Kind: "int", Group: "DNS Resolvers & Rate", Label: "DNS queries per second for each trusted resolver",
		Flag: "-trqps", Provenance: "measured", Min: cfNum(0), Max: cfNum(10000),
		Placeholder: "The built-in limit of Amass.",
		Why:         "Trusted resolvers confirm every name at the end of each domain. Raise it to finish sooner, lower it if they start to refuse queries.",
	},
	"dnsQPS": {
		Kind: "int", Group: "DNS Resolvers & Rate", Label: "DNS queries per second in total",
		Flag: "-dns-qps", Provenance: "measured", Min: cfNum(0), Max: cfNum(50000),
		Placeholder: "No total limit. Only the limit per resolver applies.",
		Why:         "Caps all DNS traffic of the scan together. Set it when your own connection or the program's rules limit how much you may send.",
		Danger:      "With a very low value a domain can reach its time limit before it is done.",
	},
	"blacklistNames": {
		Kind: "list", Group: "Scope Filters", Label: "Names to leave out",
		Flag: "-bl", Repeatable: true, Provenance: "measured",
		Placeholder: "Nothing is left out.",
		Why:         "Amass never looks into these names. Use it for hosts that are out of scope or belong to a noisy CDN.",
		Danger:      "Every subdomain below a name on this list is left out too. A domain you selected for the scan is refused.",
	},
	"timeoutMinutes": {
		Kind: "int", Group: "Runtime", Label: "Time limit for each domain", Unit: "minutes",
		Flag: "-timeout", Provenance: "runner", Min: cfNum(1), Max: cfNum(1440),
		Placeholder: "Amass itself has no shorter limit. The framework stops a domain after 30 minutes, reports it as failed and keeps its earlier results.",
		Why:         "Set it to less than 30, such as 25, so that Amass ends in time and everything it found is stored.",
		Danger:      "Values of 30 and more have no effect.",
	},
	"activePorts": {
		Kind: "list", Group: "Runtime", Label: "Ports to read certificates from",
		Flag: "-p", Provenance: "measured", RequiresKey: "activeMode",
		Placeholder: "Ports 80 and 443.",
		Why:         "Add ports such as 8443 when the company serves TLS elsewhere. Only used while active enumeration is on.",
	},
}

// ---------------------------------------------------------------------------------------------
// dnsx_company  (step 10)
// ---------------------------------------------------------------------------------------------

var dnsxCompanyGroups = []string{"Record Types", "Resolvers", "Reliability", "Output"}

// THE ONE-HOSTNAME-PER-DOCKER-EXEC LOOP IS THE ROOT CAUSE OF THREE FINDINGS AT ONCE: -rl and -t are
// both provably inert, the update check fires once per domain, and every domain pays a full process
// spawn. Batching the selected domains into one invocation would fix all three and would immediately
// promote -rl and -t out of owned flags into real options. They are owned WITH the measurement and
// the unlock condition rather than shipped as dead sliders.
var dnsxCompanyOwned = map[string]string{
	"-l": "The scan covers the domains you selected for this step.",
	"-d": "The scan covers the domains you selected for this step.",
	"-w": "This step looks up the domains you selected. It does not brute force names.",

	"-j":  "Changes the output format or sends the output to a file. The framework reads the normal output, so this stays fixed.",
	"-re": "Changes the output format or sends the output to a file. The framework reads the normal output, so this stays fixed.",
	"-ro": "Changes the output format or sends the output to a file. The framework reads the normal output, so this stays fixed.",
	"-rc": "Hides answers the framework has to read.",
	"-e":  "Turn off the record types you do not want instead.",

	"-all":   "Use the record type settings instead.",
	"-recon": "Use the record type settings instead.",
	"-soa":   "The framework does not store this kind of answer.",
	"-caa":   "The framework does not store this kind of answer.",
	"-any":   "The framework does not store this kind of answer.",
	"-axfr":  "The framework does not store this kind of answer.",

	"-t":  "Each domain is looked up on its own, so there is no rate or number of threads to set.",
	"-rl": "Each domain is looked up on its own, so there is no rate or number of threads to set.",

	"-cdn":   "The framework does not store this kind of answer.",
	"-asn":   "The framework does not store this kind of answer.",
	"-proxy": "Has no effect in this version of dnsx.",

	"-wd": "This step looks up the domains you selected. It does not brute force names.",
	"-wt": "This step looks up the domains you selected. It does not brute force names.",

	"-trace":               "Sends many more queries, and the framework does not store the answer.",
	"-trace-max-recursion": "Sends many more queries, and the framework does not store the answer.",
	"-hf":                  "Reads the hosts file of the container, which holds no names of the company.",
	"-stream":              "Each domain is looked up in its own short run, so there is nothing to resume.",
	"-resume":              "Each domain is looked up in its own short run, so there is nothing to resume.",

	"-o":       "Changes the output format or sends the output to a file. The framework reads the normal output, so this stays fixed.",
	"-silent":  "Only changes what is printed, not what is scanned.",
	"-nc":      "Only changes what is printed, not what is scanned.",
	"-v":       "Only changes what is printed, not what is scanned.",
	"-raw":     "Only changes what is printed, not what is scanned.",
	"-debug":   "Only changes what is printed, not what is scanned.",
	"-stats":   "Only changes what is printed, not what is scanned.",
	"-auth":    "Needs an account for a paid service.",
	"-up":      "Updates the tool in the middle of a scan.",
	"-update":  "Updates the tool in the middle of a scan.",
	"-duc":     "Always on. The tool never checks for updates during a scan.",
	"-hc":      "Prints information and exits without scanning.",
	"-version": "Prints information and exits without scanning.",
}

var dnsxCompanyOptions = map[string]CompanyOptionMeta{
	"queryA": {
		Kind: "bool", Group: "Record Types", Label: "A records (IPv4)",
		Flag: "-a", Provenance: "runner",
		Placeholder: "On.",
		Why:         "Finds the IPv4 addresses of each domain.",
		Danger:      "The company's list of IP addresses is built from these records. Without them that list and many cloud matches are missing.",
	},
	"queryAAAA": {
		Kind: "bool", Group: "Record Types", Label: "AAAA records (IPv6)",
		Flag: "-aaaa", Provenance: "runner",
		Placeholder: "On.",
		Why:         "Finds the IPv6 addresses of each domain.",
	},
	"queryCNAME": {
		Kind: "bool", Group: "Record Types", Label: "CNAME records",
		Flag: "-cname", Provenance: "runner",
		Placeholder: "On.",
		Why:         "Shows which cloud or hosting service a name points to.",
		Danger:      "Without them, cloud services and possible subdomain takeovers are missed.",
	},
	"queryMX": {
		Kind: "bool", Group: "Record Types", Label: "MX records",
		Flag: "-mx", Provenance: "runner",
		Placeholder: "On.",
		Why:         "Shows the mail provider of each domain.",
	},
	"queryNS": {
		Kind: "bool", Group: "Record Types", Label: "NS records",
		Flag: "-ns", Provenance: "runner",
		Placeholder: "On.",
		Why:         "Shows which name servers a domain uses.",
		Danger:      "Without them you cannot see domains that point to a name server the company no longer controls.",
	},
	"queryTXT": {
		Kind: "bool", Group: "Record Types", Label: "TXT records",
		Flag: "-txt", Provenance: "runner",
		Placeholder: "On.",
		Why:         "Shows mail rules and proof of ownership entries, which name many of the services a company uses.",
	},
	"queryPTR": {
		Kind: "bool", Group: "Record Types", Label: "PTR records",
		Flag: "-ptr", Provenance: "runner",
		Placeholder: "On.",
		Why:         "Looks up the name that belongs to an address. A domain rarely has one, so you can turn it off to save time.",
	},
	"querySRV": {
		Kind: "bool", Group: "Record Types", Label: "SRV records",
		Flag: "-srv", Provenance: "runner",
		Placeholder: "On.",
		Why:         "Shows where services such as chat or phone systems run. A root domain rarely has one, so you can turn it off to save time.",
	},
	"resolvers": {
		Kind: "list", Group: "Resolvers", Label: "DNS resolvers",
		Flag: "-r", Provenance: "measured",
		Placeholder: "The built-in list of dnsx, such as Google, Cloudflare and Quad9.",
		Why:         "Set your own servers when public ones are blocked on your network or give wrong answers.",
		Danger:      "If these servers do not answer, the scan finds nothing and still finishes. File names and 127.0.0.1 are refused.",
	},
	"retries": {
		Kind: "int", Group: "Reliability", Label: "Tries for each lookup",
		Flag: "-retry", Provenance: "runner", Min: cfNum(1), Max: cfNum(10),
		Placeholder: "3.",
		Why:         "Raise it on an unreliable connection. Lower it to finish a large scan sooner.",
		Danger:      "With fewer tries, a slow answer is missed.",
	},
	"omitRaw": {
		Kind: "bool", Group: "Output", Label: "Leave out the raw answers",
		Flag: "-or", Provenance: "measured",
		Placeholder: "Off. The raw answers are stored with each domain.",
		Why:         "Makes the stored results smaller. The records themselves are the same.",
	},
}

// ---------------------------------------------------------------------------------------------
// cloud_enum  (step 11)
// ---------------------------------------------------------------------------------------------

var cloudEnumCompanyGroups = []string{
	"Enumeration Coverage", "Wordlists & Mutations", "AWS Credentials", "Diagnostics",
}

var cloudEnumCompanyOwned = map[string]string{
	"-l":        "Changes the output format or sends the output to a file. The framework reads the normal output, so this stays fixed.",
	"--logfile": "Changes the output format or sends the output to a file. The framework reads the normal output, so this stays fixed.",
	"-f":        "Changes the output format or sends the output to a file. The framework reads the normal output, so this stays fixed.",
	"--format":  "Changes the output format or sends the output to a file. The framework reads the normal output, so this stays fixed.",

	"-k":        "Set in the other sections of this window.",
	"--keyword": "Set in the other sections of this window.",
	"-kf":       "The keywords come from this window, so no file is needed.",
	"--keyfile": "The keywords come from this window, so no file is needed.",

	"-t":        "Set in the other sections of this window.",
	"--threads": "Set in the other sections of this window.",

	"-m":          "Use the word list below or upload your own file.",
	"--mutations": "Use the word list below or upload your own file.",
	"-b":          "Use the Azure container list below or upload your own file.",
	"--brute":     "Use the Azure container list below or upload your own file.",

	"-ns":              "Set in the other sections of this window.",
	"--nameserver":     "Set in the other sections of this window.",
	"-nsf":             "Set in the other sections of this window.",
	"--nameserverfile": "Set in the other sections of this window.",

	"--disable-aws":    "Set in the other sections of this window.",
	"--disable-azure":  "Set in the other sections of this window.",
	"--disable-gcp":    "Set in the other sections of this window.",
	"--aws-services":   "Set in the other sections of this window.",
	"--azure-services": "Set in the other sections of this window.",
	"--gcp-services":   "Set in the other sections of this window.",
	"--aws-regions":    "Set in the other sections of this window.",
	"--azure-regions":  "Set in the other sections of this window.",
	"--gcp-regions":    "Set in the other sections of this window.",

	"--show-regions":  "Prints information and exits without scanning.",
	"--show-services": "Prints information and exits without scanning.",
	"-h":              "Prints information and exits without scanning.",
	"--help":          "Prints information and exits without scanning.",
}

var cloudEnumCompanyOptions = map[string]CompanyOptionMeta{
	"quickScan": {
		Kind: "bool", Group: "Enumeration Coverage", Label: "Quick scan",
		Flag: "-qs", Provenance: "measured",
		Placeholder: "Off.",
		Why:         "Checks your keywords as they are, without added words. Good for a first look at many keywords.",
		Danger:      "Finds much less than a full scan.",
	},
	"keywordLogic": {
		Kind: "enum", Group: "Enumeration Coverage", Label: "How keywords are combined",
		Choices: []string{"seq", "conc"}, Flag: "--keyword-logic", Provenance: "measured",
		Placeholder: "conc.",
		Why:         "conc also joins your keywords to each other, such as example and cloud to example-cloud. seq uses each keyword on its own. With a single keyword both are the same.",
		Danger:      "conc tries many more names when you have several keywords.",
	},
	"mutationsPreset": {
		Kind: "enum", Group: "Wordlists & Mutations", Label: "Words to add to each keyword",
		Choices:     []string{"fuzz_small (141)", "fuzz (1095)", "fuzz_large (1790)", "rs0nfuzz (1013)"},
		Provenance:  "measured",
		Placeholder: "fuzz_small (141).",
		Why:         "Each keyword is combined with every word on the list. The number shows how many words it has. An uploaded file wins over this setting.",
		Danger:      "The longest list tries about twelve times as many names as the shortest, and takes that much longer.",
	},
	"bruteListPreset": {
		Kind: "enum", Group: "Wordlists & Mutations", Label: "Azure container names to try",
		Choices:     []string{"fuzz_small (141)", "fuzz (1095)", "fuzz_large (1790)", "rs0nfuzz (1013)"},
		Provenance:  "measured",
		Placeholder: "fuzz_small (141).",
		Why:         "The number shows how many container names are tried in every Azure storage account the scan finds. A longer list finds more and takes longer. An uploaded file wins over this setting.",
	},
	"awsAccessKey": {
		Kind: "string", Group: "AWS Credentials", Label: "AWS access key ID",
		Flag: "--aws-access-key", Provenance: "unverified",
		Placeholder: "No key. S3 is checked without signing in.",
		Why:         "Add a key and its secret when S3 limits requests from your address and bucket names are skipped.",
		Danger:      "Stored with this target's settings and visible to anyone who can open them. Use a key without any permissions.",
	},
	"awsSecretKey": {
		Kind: "string", Group: "AWS Credentials", Label: "AWS secret access key",
		Flag: "--aws-secret-key", Provenance: "unverified",
		Placeholder: "No key.",
		Why:         "Belongs to the access key ID. Both are needed.",
		Danger:      "Stored with this target's settings and visible to anyone who can open them.",
	},
	"awsAccountId": {
		Kind: "string", Group: "AWS Credentials", Label: "AWS account ID",
		Flag: "--aws-account-id", Provenance: "unverified",
		Placeholder: "None. SQS queues are not checked.",
		Why:         "The 12 digit account number that is needed to look for SQS queues.",
	},
	"verbose": {
		Kind: "bool", Group: "Diagnostics", Label: "Detailed scan log",
		Flag: "-v", Provenance: "unverified",
		Placeholder: "Off.",
		Why:         "Adds more detail to the log of the scan. The results are the same.",
	},
}
