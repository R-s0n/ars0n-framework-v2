package utils

// The Company workflow's option vocabulary, part 1 of 4: the network-discovery phase.
//
// amass intel, metabigor and the on-prem IP/port scanner. Split across four files by PHASE rather
// than kept as one 3000-line file, because the phases were researched separately and a reviewer
// checking one tool's measurements should not have to page past twelve others to reach them.
//
// PROVENANCE, per option, exactly as the Wildcard registry records it:
//
//	measured   - run against the installed container or the live API, with the behaviour observed.
//	runner     - taken from the command line the runner executes today, so the flag is certainly
//	             accepted, but what a DIFFERENT value does was not measured.
//	unverified - the flag exists and is accepted, but its semantics were not proven.
//
// THE DOMINANT FAILURE MODE IN THIS WORKFLOW IS NOT AN ERROR. It is a tool that exits 0, prints
// nothing, and is stored as a successful scan. amass intel returned zero bytes on both streams for a
// company metabigor found an ASN for one second later, and the row still reads 'success'. Every
// Danger note below that says "silent" was seen to be silent.

func cfNum(v float64) *float64 { return &v }

// ---------------------------------------------------------------------------------------------
// amass intel  (step 1)  -  ASN / network range discovery for a company
// ---------------------------------------------------------------------------------------------

var amassIntelCompanyGroups = []string{"Runtime", "Seeds", "DNS", "Active probing"}

// THE COPY-FROM-ENUM TRAP IS THE HEADLINE HERE. `amass intel` is not `amass enum`. -nocolor and
// -silent exist on enum and DO NOT EXIST on intel: both were measured exiting 1 with "flag provided
// but not defined". Anyone porting the Wildcard amass vocabulary across would ship two flags that
// turn every company intel scan into a hard error.
var amassIntelCompanyOwned = map[string]string{
	"-org": "Set from the scope target.",
	"-d":   "The scan starts from the company name. Domains are covered by the later steps.",
	"-df":  "Needs a file inside the tool's container, which a scan does not provide.",

	"-addr": "The scan starts from the company name. IP ranges and AS numbers are what it finds.",
	"-asn":  "The scan starts from the company name. IP ranges and AS numbers are what it finds.",
	"-cidr": "The scan starts from the company name. IP ranges and AS numbers are what it finds.",

	"-o":   "Changes the output format or sends the output to a file. The framework reads the normal output, so this stays fixed.",
	"-dir": "Writes to a folder in a container that is removed after the scan.",
	"-log": "Writes to a folder in a container that is removed after the scan.",

	"-demo":   "Hides parts of the output, which the framework then could not read.",
	"-config": "Needs a file inside the tool's container, which a scan does not provide.",

	"-exclude": "Has no effect in this version of Amass.",
	"-include": "Has no effect in this version of Amass.",
	"-ef":      "Needs a file inside the tool's container, which a scan does not provide.",
	"-if":      "Needs a file inside the tool's container, which a scan does not provide.",

	"-ip":   "Changes the output format or sends the output to a file. The framework reads the normal output, so this stays fixed.",
	"-ipv4": "Changes the output format or sends the output to a file. The framework reads the normal output, so this stays fixed.",
	"-ipv6": "Changes the output format or sends the output to a file. The framework reads the normal output, so this stays fixed.",

	"-list": "Prints information and exits without scanning.",
	"-v":    "Only changes what is printed, not what is scanned.",

	"-nocolor": "This version of the tool does not have this flag.",
	"-silent":  "This version of the tool does not have this flag.",
	"-json":    "This version of the tool does not have this flag.",

	"-h":    "Prints information and exits without scanning.",
	"-help": "Prints information and exits without scanning.",
}

var amassIntelCompanyOptions = map[string]CompanyOptionMeta{
	"timeoutMinutes": {
		Kind: "int", Group: "Runtime", Label: "Time limit", Unit: "minutes",
		Flag: "-timeout", Provenance: "measured", Min: cfNum(1), Max: cfNum(1440),
		Placeholder: "60 minutes.",
		Why:         "The scan is stopped after this time and keeps the ranges it has found so far. Raise it for a very large company.",
	},
	"activeMode": {
		Kind: "bool", Group: "Active probing", Label: "Active certificate checks",
		Flag: "-active", Provenance: "unverified",
		Placeholder: "On.",
		Why:         "Lets Amass connect to servers to read names from their certificates. Turn it off when the program allows passive work only.",
		Danger:      "Can connect directly to the target.",
	},
	"whoisMode": {
		Kind: "bool", Group: "Seeds", Label: "Reverse WHOIS",
		Flag: "-whois", Provenance: "measured",

		Why:    "Only applies to scans that start from a domain. This scan starts from the company name.",
		Hidden: true},
	"preferredResolvers": {
		Kind: "list", Group: "DNS", Label: "DNS resolvers",
		Flag: "-r", Repeatable: true, Provenance: "unverified",
		Placeholder: "The built-in list of Amass.",
		Why:         "Set your own servers when public ones are blocked on your network.",
		Danger:      "If these servers do not answer, the scan finds nothing and still finishes. File names and 127.0.0.1 are refused.",
	},
	"maxDnsQueries": {
		Kind: "int", Group: "DNS", Label: "DNS queries at the same time",
		Flag: "-max-dns-queries", Provenance: "unverified", Min: cfNum(1), Max: cfNum(20000),
		Placeholder: "The built-in limit of Amass.",
		Why:         "Lower it on a weak connection. A search by company name sends few DNS queries, so this rarely needs a change.",
		Danger:      "A very low value slows the scan down.",
	},
	"certGrabPorts": {
		Kind: "list", Group: "Active probing", Label: "Ports to read certificates from",
		Flag: "-p", Provenance: "unverified", RequiresKey: "activeMode",
		Placeholder: "Ports 80 and 443.",
		Why:         "Add ports such as 8443 when the company serves TLS elsewhere. Only used while active certificate checks are on.",
	},
}

// ---------------------------------------------------------------------------------------------
// metabigor  (step 2)  -  company name to ASN / network ranges
// ---------------------------------------------------------------------------------------------

var metabigorCompanyGroups = []string{"Upstream request", "Result handling"}

// THE HONEST SUMMARY FOR THIS TOOL: metabigor has a large global flag set and only TWO of them are
// worth an operator's time, because `net --org` is a single sub-second request. Three flags that
// LOOK worth exposing were measured to do nothing (-x, --proxy, -c) and two more would silently
// destroy the results (-J, -q). The main job of this vocabulary is to say what is NOT configurable
// and why, backed by the measurement.
var metabigorCompanyOwned = map[string]string{
	"-v":        "Fixed, because the framework reads the detailed output.",
	"--verbose": "Fixed, because the framework reads the detailed output.",
	"-J":        "Changes the output format or sends the output to a file. The framework reads the normal output, so this stays fixed.",
	"--json":    "Changes the output format or sends the output to a file. The framework reads the normal output, so this stays fixed.",
	"-q":        "Changes the output format or sends the output to a file. The framework reads the normal output, so this stays fixed.",
	"--quiet":   "Changes the output format or sends the output to a file. The framework reads the normal output, so this stays fixed.",
	"--debug":   "Fixed, because the framework reads the detailed output.",

	"-x":            "Has no effect in this version of Metabigor.",
	"--exact":       "Has no effect in this version of Metabigor.",
	"--proxy":       "Has no effect in this version of Metabigor.",
	"-c":            "One company is searched at a time, so there is nothing to run side by side.",
	"--concurrency": "One company is searched at a time, so there is nothing to run side by side.",

	"-o":          "Changes the output format or sends the output to a file. The framework reads the normal output, so this stays fixed.",
	"--output":    "Changes the output format or sends the output to a file. The framework reads the normal output, so this stays fixed.",
	"-T":          "A folder for temporary files inside the container.",
	"--tmp":       "A folder for temporary files inside the container.",
	"-i":          "Set from the scope target.",
	"--input":     "Set from the scope target.",
	"-I":          "Needs a file inside the tool's container, which a scan does not provide.",
	"--inputFile": "Needs a file inside the tool's container, which a scan does not provide.",

	"--org":    "Always on. It selects the search by company name.",
	"--asn":    "The scan searches by company name.",
	"--domain": "The scan searches by company name.",
	"--ip":     "The scan searches by company name.",

	"netd": "Needs a browser that is not part of this container.",
	"scan": "A different tool that scans ports. Use the live web server step instead.",

	"-h":     "Prints information and exits without scanning.",
	"--help": "Prints information and exits without scanning.",
}

var metabigorCompanyOptions = map[string]CompanyOptionMeta{
	"retries": {
		Kind: "int", Group: "Upstream request", Label: "Retries",
		Flag: "--retry", Provenance: "measured", Min: cfNum(0), Max: cfNum(10),
		Placeholder: "3.",
		Why:         "How often a failed request is repeated. Raise it when the data source is unreliable.",
		Danger:      "With 0, a short outage looks like a company without network ranges.",
	},
	"timeoutSeconds": {
		Kind: "int", Group: "Upstream request", Label: "Request time limit", Unit: "seconds",
		Flag: "--timeout", Provenance: "measured", Min: cfNum(5), Max: cfNum(600),
		Placeholder: "40 seconds.",
		Why:         "How long to wait for the data source. Raise it on a slow connection.",
	},
	"retryWithoutSpaces": {
		Kind: "bool", Group: "Result handling", Label: "Try the name without spaces",
		Provenance:  "runner",
		Placeholder: "On.",
		Why:         "If the company name finds nothing, the search runs again with the spaces removed, so Example Corp becomes ExampleCorp.",
		Danger:      "The shorter name can match other companies. Check the ranges before you scan them.",
	},
	"includeIPv6Ranges": {
		Kind: "bool", Group: "Result handling", Label: "Keep IPv6 ranges",
		Provenance:  "measured",
		Placeholder: "On.",
		Why:         "Stores the IPv6 ranges next to the IPv4 ones. Turn it off for a shorter list.",
		Danger:      "The port scan that follows covers IPv4 only.",
	},
}

// ---------------------------------------------------------------------------------------------
// ip_port_scan  (step 3)  -  Discover Live Web Servers (On-Prem)
// ---------------------------------------------------------------------------------------------

var ipPortScanCompanyGroups = []string{
	"Range Coverage", "Host Discovery", "Port Scanning", "Web Service Probe", "Concurrency",
}

var ipPortScanCompanyOwned = map[string]string{
	"consolidated_network_ranges (the target set)":    "The scan covers every network range in the consolidated list.",
	"scanTCPPorts per-IP semaphore = 10":              "At most 10 ports of one host are checked at the same time.",
	"generateIPsFromCIDR maxIPs = 65536":              "At most 65,536 addresses are read from one range.",
	"generateIPsFromCIDR network/broadcast skip":      "The first and last address of a range are not hosts and are skipped.",
	"IPv4-only (ip.To4() == nil returns empty)":       "The scan covers IPv4 ranges. IPv6 ranges are skipped.",
	"checkForWebService protocol order [http, https]": "Each open port is tried with HTTP first and then with HTTPS.",
	"checkForWebService User-Agent":                   "Every request is sent with the same browser User-Agent.",
	"tls.Config{InsecureSkipVerify: true}":            "Servers with an expired or self-signed certificate are included on purpose.",
	"extractPageTitle 8192-byte read cap":             "The page title is read from the first 8 KB of a page.",
	"resolveHostname 2s dial / 3s context timeouts":   "Looking up the host name of an address may take up to 3 seconds. Without an answer the address is stored without a name.",
	"http.Transport DisableKeepAlives":                "Every request uses its own connection.",
}

var ipPortScanCompanyOptions = map[string]CompanyOptionMeta{
	"maxIpsPerRange": {
		Kind: "int", Group: "Range Coverage", Label: "Addresses to check in each range",
		Provenance: "measured", Min: cfNum(1), Max: cfNum(65534),
		Placeholder: "65534 addresses, which is every address of a range up to a /16.",
		Why:         "Lower it for a quick first look at large ranges. With 254, only the first 254 addresses of each range are scanned.",
		Danger:      "Addresses beyond this number are not scanned. The scan names the ranges it cut short.",
	},
	"hostDiscoveryPorts": {
		Kind: "list", Group: "Host Discovery", Label: "Ports that show a host is alive",
		Provenance: "measured", MinItems: cfNum(1),
		Placeholder: "80, 443, 22, 21, 25, 53, 110, 995, 993 and 143.",
		Why:         "The scan first tries these ports. An address that answers on none of them is treated as offline and is not scanned further. Add ports such as 8080 or 8443 to find hosts that only serve there.",
		Danger:      "Every added port makes each address without a host take longer.",
	},
	"hostProbeTimeout": {
		Kind: "int", Group: "Host Discovery", Label: "Time to wait for a host", Unit: "milliseconds",
		Provenance: "measured", Min: cfNum(100), Max: cfNum(10000),
		Placeholder: "1000 milliseconds for each port.",
		Why:         "Raise it for hosts that are far away or slow to answer. They are missed when the limit is too short.",
		Danger:      "The wait applies to every port of every address without a host, so a higher value makes the scan much longer.",
	},
	"webPorts": {
		Kind: "list", Group: "Port Scanning", Label: "Ports to scan on live hosts",
		Provenance: "measured", MinItems: cfNum(1),
		Placeholder: "40 common web and service ports, such as 80, 443, 8080, 8443 and 3000.",
		Why:         "Every live host is checked on these ports, and each open one is tested for a web server. Add ports that the company uses for its applications.",
		Danger:      "A host that only answers on one of these ports is found only if the port is also on the list of ports that show a host is alive.",
	},
	"portScanTimeout": {
		Kind: "int", Group: "Port Scanning", Label: "Time to wait for a port", Unit: "milliseconds",
		Provenance: "measured", Min: cfNum(100), Max: cfNum(10000),
		Placeholder: "1000 milliseconds.",
		Why:         "Used on hosts that are known to be alive. Raise it if you expect slow servers.",
		Danger:      "A port that answers too late counts as closed.",
	},
	"webServiceTimeout": {
		Kind: "int", Group: "Web Service Probe", Label: "Time to wait for a web server", Unit: "milliseconds",
		Provenance: "measured", Min: cfNum(500), Max: cfNum(60000),
		Placeholder: "5000 milliseconds.",
		Why:         "How long an open port has to answer a web request. Raise it for slow applications.",
		Danger:      "A web server that takes longer is not listed. Higher values make hosts with many open ports slow to scan.",
	},
	"maxConcurrentIps": {
		Kind: "int", Group: "Concurrency", Label: "Addresses checked at the same time",
		Provenance: "measured", Min: cfNum(1), Max: cfNum(1000),
		Placeholder: "200.",
		Why:         "Lower it to make the scan slower and harder to notice.",
		Danger:      "A higher value rarely makes the scan faster. The framework limits new connections to what your connection can take, because live hosts are missed beyond that.",
	},
	"maxConcurrentPorts": {
		Kind: "int", Group: "Concurrency", Label: "Live hosts scanned at the same time",
		Provenance: "measured", Min: cfNum(1), Max: cfNum(500),
		Placeholder: "20.",
		Why:         "Raise it to finish the port scan sooner. Up to 10 ports of each host are checked at once, so 20 hosts mean up to 200 connections.",
		Danger:      "A very high value can overload your own connection, and open ports are then missed.",
	},
}
