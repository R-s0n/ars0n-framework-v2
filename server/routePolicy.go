package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"strings"

	"ars0n-framework-v2-server/utils"

	"github.com/google/uuid"
	"github.com/gorilla/mux"
	"github.com/jackc/pgx/v5"
)

type PolicyKind int

const (
	PolicyUnclassified PolicyKind = iota
	PolicyPublic
	PolicyAuth
	PolicyAdmin
	PolicyTargetParam
	PolicyTargetBody
	PolicyChildResource
	PolicyToolScan
	PolicyReplayFlow
)

// RoutePolicy declares the exact authentication, RBAC role, target ACL, and Bearer token scope
// contract for one registered mux route template.
type RoutePolicy struct {
	Kind      PolicyKind
	ParamName string
	Child     utils.ChildTargetLookup
	ExtScope  string // non-empty only for routes reachable by scoped Chrome Extension tokens
	Write     bool   // overrides HTTP-method inference for legacy mutating GETs (e.g. /consolidate-*)
	// ReadScope lets a read-only Bearer token use a POST that only writes the caller's own log line.
	// The handler must not touch anything else.
	ReadScope bool
	// SessionOnly refuses every Bearer token. A token that could reach these routes could give itself
	// a stronger token, a passkey, a new password or a new admin.
	SessionOnly bool
	// NameField is the body field a PolicyTargetBody handler finds its target by when the body has no
	// id: "fqdn", "company_name" or "url".
	NameField string
	// TargetOptional lets a PolicyTargetBody route run without a target. A target the body does name
	// is still checked.
	TargetOptional bool
}

var vectorCategories = map[string]bool{
	"xss": true, "sqli": true, "cmdi": true, "redirect-ssrf": true,
	"lfi": true, "cache": true, "smuggling": true, "access-bypass": true,
	"graphql": true, "sensitive-leak": true, "exposed-git": true, "misc": true,
}

func isWriteMethod(method string, policyWrite bool) bool {
	if policyWrite {
		return true
	}
	switch method {
	case http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
		return true
	default:
		return false
	}
}

// exactRoutePolicies holds explicit classifications for routes whose semantics are determined
// directly by their mux path template (plus optional method-specific overrides below).
var exactRoutePolicies = map[string]RoutePolicy{
	// --- Public endpoints (health, version, auth entrypoints only) ---
	"/health":                     {Kind: PolicyPublic},
	"/healthz":                    {Kind: PolicyPublic},
	"/readyz":                     {Kind: PolicyPublic},
	"/version":                    {Kind: PolicyPublic},
	"/auth/status":                {Kind: PolicyPublic},
	"/auth/setup":                 {Kind: PolicyPublic},
	"/auth/login":                 {Kind: PolicyPublic},
	"/auth/accept-invite":         {Kind: PolicyPublic},
	"/auth/extension/exchange":    {Kind: PolicyPublic},
	"/auth/webauthn/login/begin":  {Kind: PolicyPublic},
	"/auth/webauthn/login/finish": {Kind: PolicyPublic},

	// --- Authenticated self-service & passkey/MFA/token management ---
	"/auth/logout":                    {Kind: PolicyAuth},
	"/auth/sessions":                  {Kind: PolicyAuth, SessionOnly: true},
	"/auth/sessions/{id}":             {Kind: PolicyAuth, SessionOnly: true},
	"/auth/password":                  {Kind: PolicyAuth, SessionOnly: true},
	"/auth/mfa/enroll":                {Kind: PolicyAuth, SessionOnly: true},
	"/auth/mfa/verify":                {Kind: PolicyAuth, SessionOnly: true},
	"/auth/mfa/recovery-codes":        {Kind: PolicyAuth, SessionOnly: true},
	"/auth/tokens":                    {Kind: PolicyAuth, SessionOnly: true},
	"/auth/tokens/{id}":               {Kind: PolicyAuth, SessionOnly: true},
	"/auth/extension/pair-code":       {Kind: PolicyAuth, SessionOnly: true},
	"/auth/webauthn/register/begin":   {Kind: PolicyAuth, SessionOnly: true},
	"/auth/webauthn/register/finish":  {Kind: PolicyAuth, SessionOnly: true},
	"/auth/webauthn/credentials":      {Kind: PolicyAuth, SessionOnly: true},
	"/auth/webauthn/credentials/{id}": {Kind: PolicyAuth, SessionOnly: true},
	"/user/preferences":               {Kind: PolicyAuth},
	"/users/collaborators":            {Kind: PolicyAuth},
	"/api/api-keys/status":            {Kind: PolicyAuth},

	// --- Admin-only instance administration, secrets, wordlists & full DB management ---
	"/admin/users":                       {Kind: PolicyAdmin, SessionOnly: true},
	"/admin/users/{id}":                  {Kind: PolicyAdmin, SessionOnly: true},
	"/admin/users/{id}/reset-password":   {Kind: PolicyAdmin, SessionOnly: true},
	"/admin/users/{id}/reset-two-factor": {Kind: PolicyAdmin, SessionOnly: true},
	"/admin/invites":                     {Kind: PolicyAdmin, SessionOnly: true},
	"/admin/invites/{id}":                {Kind: PolicyAdmin, SessionOnly: true},
	"/admin/audit-log":                   {Kind: PolicyAdmin},
	"/api/api-keys":                      {Kind: PolicyAdmin},
	"/api/api-keys/{id}":                 {Kind: PolicyAdmin},
	"/api/api-keys/{id}/select":          {Kind: PolicyAdmin},
	"/api/ai-api-keys":                   {Kind: PolicyAdmin},
	"/api/ai-api-keys/{id}":              {Kind: PolicyAdmin},
	"/encryption-status":                 {Kind: PolicyAdmin},
	"/api/database-export":               {Kind: PolicyAdmin},
	"/api/database-import":               {Kind: PolicyAdmin},
	"/api/database-import-url":           {Kind: PolicyAdmin},
	"/api/database-import-base64":        {Kind: PolicyAdmin},
	"/api/debug-export-file":             {Kind: PolicyAdmin},
	"/api/export-data":                   {Kind: PolicyAdmin},
	"/api/scope-targets-for-export":      {Kind: PolicyAdmin},
	"/api/maintenance/prune":             {Kind: PolicyAdmin},
	"/burpsuite/populate":                {Kind: PolicyAdmin},
	"/api-populator/process":             {Kind: PolicyAdmin}, // goes through the same Burp proxy
	"/ffuf-wordlists/upload":             {Kind: PolicyAdmin},
	"/ffuf-wordlists/{wordlist_id}":      {Kind: PolicyAdmin},
	"/oob-webhook/test":                  {Kind: PolicyAdmin},
	"/oob-webhook/rs0n/sync":             {Kind: PolicyAdmin},
	"/oob-webhook/rs0n/create":           {Kind: PolicyAdmin},

	// --- Authenticated read-only catalogs, reference metadata & target listing ---
	"/scopetarget/add":           {Kind: PolicyAuth},
	"/scope-rules/from-import":   {Kind: PolicyAuth},
	"/scopetarget/read":          {Kind: PolicyAuth, ExtScope: "targets:read"},
	"/workflows":                 {Kind: PolicyAuth},
	"/workflows/import":          {Kind: PolicyAuth},
	"/workflows/{id}":            {Kind: PolicyAuth},
	"/scope-target-metrics":      {Kind: PolicyAuth},
	"/scope-target-percentages":  {Kind: PolicyAuth},
	"/activity":                  {Kind: PolicyAuth},
	"/activity/history":          {Kind: PolicyAuth},
	"/assistant/events":          {Kind: PolicyAuth, ReadScope: true},
	"/methodology":               {Kind: PolicyAuth},
	"/methodology/{step}":        {Kind: PolicyAuth},
	"/attack-vector-model":       {Kind: PolicyAuth},
	"/tool-guidance":             {Kind: PolicyAuth},
	"/knowledge-base":            {Kind: PolicyAuth},
	"/knowledge-base/search":     {Kind: PolicyAuth},
	"/knowledge-base/file":       {Kind: PolicyAuth},
	"/docs":                      {Kind: PolicyAuth},
	"/docs/file":                 {Kind: PolicyAuth},
	"/docs/search":               {Kind: PolicyAuth},
	"/docs/image":                {Kind: PolicyAuth},
	"/wildcard-tools":            {Kind: PolicyAuth},
	"/company-tools":             {Kind: PolicyAuth},
	"/tool-output/tools":         {Kind: PolicyAuth},
	"/nuclei-templates":          {Kind: PolicyAuth},
	"/nuclei-templates/count":    {Kind: PolicyAuth},
	"/waf-probe/config-schema":   {Kind: PolicyAuth},
	"/waf-probe/trip-ledger":     {Kind: PolicyAuth},
	"/fuzz/option-reference":     {Kind: PolicyAuth},
	"/fuzz/triage-states":        {Kind: PolicyAuth},
	"/api/hackerone/test-key":    {Kind: PolicyAuth},
	"/api/hackerone/program":     {Kind: PolicyAuth},
	"/api/hackerone/programs":    {Kind: PolicyAuth},
	"/manual-crawl/sessions/all": {Kind: PolicyAuth, ExtScope: "crawl:write"},
	"/manual-crawl/cleanup":      {Kind: PolicyAuth, ExtScope: "crawl:write"},
	"/api/auto-scan/sessions":    {Kind: PolicyAuth},
	"/scope-rules/preview":       {Kind: PolicyTargetBody, TargetOptional: true, ExtScope: "scope_rules:read"},

	// --- Scope Target ID in path parameter ---
	"/scopetarget/delete/{id}":                                 {Kind: PolicyTargetParam, ParamName: "id", Write: true},
	"/scopetarget/{id}/activate":                               {Kind: PolicyTargetParam, ParamName: "id"},
	"/scopetarget/{id}/data":                                   {Kind: PolicyTargetParam, ParamName: "id"},
	"/scopetarget/{id}/children":                               {Kind: PolicyTargetParam, ParamName: "id"},
	"/scopetarget/{id}/progress":                               {Kind: PolicyTargetParam, ParamName: "id"},
	"/scopetarget/{id}/progress/marks":                         {Kind: PolicyTargetParam, ParamName: "id"},
	"/scopetarget/{id}/recommendations":                        {Kind: PolicyTargetParam, ParamName: "id"},
	"/scopetarget/{id}/assets":                                 {Kind: PolicyTargetParam, ParamName: "id"},
	"/scopetarget/{id}/asset-scans":                            {Kind: PolicyTargetParam, ParamName: "id"},
	"/scopetarget/{id}/asset-changes":                          {Kind: PolicyTargetParam, ParamName: "id"},
	"/scopetarget/{id}/wildcard-candidates":                    {Kind: PolicyTargetParam, ParamName: "id"},
	"/scopetarget/{id}/custom-tools/{tool_id}/run":             {Kind: PolicyTargetParam, ParamName: "id", Write: true},
	"/scopetarget/{id}/custom-tools/runs":                      {Kind: PolicyTargetParam, ParamName: "id"},
	"/scopetarget/{id}/custom-tools/runs/{scan_id}":            {Kind: PolicyTargetParam, ParamName: "id"},
	"/custom-tools/lookup":                                     {Kind: PolicyAdmin, Write: true, SessionOnly: true},
	"/custom-tools/test":                                       {Kind: PolicyAdmin, Write: true, SessionOnly: true},
	"/custom-tools/{id}":                                       {Kind: PolicyAdmin, Write: true, SessionOnly: true},
	"/custom-steps/{id}":                                       {Kind: PolicyAdmin, Write: true, SessionOnly: true},
	"/scopetarget/{id}/workflow":                               {Kind: PolicyTargetParam, ParamName: "id"},
	"/scopetarget/{id}/access":                                 {Kind: PolicyTargetParam, ParamName: "id"},
	"/scopetarget/{id}/members":                                {Kind: PolicyTargetParam, ParamName: "id", Write: true},
	"/scopetarget/{id}/members/{user_id}":                      {Kind: PolicyTargetParam, ParamName: "id", Write: true},
	"/consolidate-subdomains/{id}":                             {Kind: PolicyTargetParam, ParamName: "id", Write: true},
	"/consolidated-subdomains/{id}":                            {Kind: PolicyTargetParam, ParamName: "id"},
	"/consolidate-company-domains/{id}":                        {Kind: PolicyTargetParam, ParamName: "id", Write: true},
	"/consolidated-company-domains/{id}":                       {Kind: PolicyTargetParam, ParamName: "id"},
	"/consolidate-network-ranges/{id}":                         {Kind: PolicyTargetParam, ParamName: "id", Write: true},
	"/consolidated-network-ranges/{id}":                        {Kind: PolicyTargetParam, ParamName: "id"},
	"/api/scope-targets/{id}/shufflednscustom-scans":           {Kind: PolicyTargetParam, ParamName: "id"},
	"/api/scope-targets/{id}/target-urls":                      {Kind: PolicyTargetParam, ParamName: "id"},
	"/scopetarget/{id}/nuclei-screenshot/run":                  {Kind: PolicyTargetParam, ParamName: "id", Write: true},
	"/scopetarget/{id}/wildcard-nuclei-targets":                {Kind: PolicyTargetParam, ParamName: "id"},
	"/scope-rules/{scope_target_id}":                           {Kind: PolicyTargetParam, ParamName: "scope_target_id", ExtScope: "scope_rules:read"},
	"/scope-rules/{scope_target_id}/whole-domain":              {Kind: PolicyTargetParam, ParamName: "scope_target_id", Write: true},
	"/manual-crawl/sessions/{scope_target_id}":                 {Kind: PolicyTargetParam, ParamName: "scope_target_id", ExtScope: "crawl:write"},
	"/manual-crawl/hosts/{scope_target_id}":                    {Kind: PolicyTargetParam, ParamName: "scope_target_id", ExtScope: "crawl:write"},
	"/manual-crawl/hosts/{scope_target_id}/promote":            {Kind: PolicyTargetParam, ParamName: "scope_target_id", Write: true, ExtScope: "crawl:write"},
	"/manual-crawl/hosts/{scope_target_id}/purge-out-of-scope": {Kind: PolicyTargetParam, ParamName: "scope_target_id", Write: true, ExtScope: "crawl:write"},
	"/auth-recording/target/{scope_target_id}":                 {Kind: PolicyTargetParam, ParamName: "scope_target_id", ExtScope: "auth_recording:write"},
	"/auth-recording/active/{scope_target_id}":                 {Kind: PolicyTargetParam, ParamName: "scope_target_id", ExtScope: "auth_recording:write"},

	// --- Target-scoped POST routes passing scope_target_id / fqdn / company in JSON body ---
	"/amass/run":                   {Kind: PolicyTargetBody, Write: true, NameField: "fqdn"},
	"/amass-intel/run":             {Kind: PolicyTargetBody, Write: true, NameField: "company_name"},
	"/httpx/run":                   {Kind: PolicyTargetBody, Write: true, NameField: "fqdn"},
	"/gau/run":                     {Kind: PolicyTargetBody, Write: true, NameField: "fqdn"},
	"/sublist3r/run":               {Kind: PolicyTargetBody, Write: true, NameField: "fqdn"},
	"/assetfinder/run":             {Kind: PolicyTargetBody, Write: true, NameField: "fqdn"},
	"/ctl/run":                     {Kind: PolicyTargetBody, Write: true, NameField: "fqdn"},
	"/ctl-company/run":             {Kind: PolicyTargetBody, Write: true, NameField: "company_name"},
	"/cloud-enum/run":              {Kind: PolicyTargetBody, Write: true, NameField: "company_name"},
	"/metabigor-company/run":       {Kind: PolicyTargetBody, Write: true, NameField: "company_name"},
	"/metabigor-asn/run":           {Kind: PolicyTargetBody, Write: true, TargetOptional: true},
	"/metabigor-ip/run":            {Kind: PolicyTargetBody, Write: true, TargetOptional: true},
	"/subfinder/run":               {Kind: PolicyTargetBody, Write: true, NameField: "fqdn"},
	"/shuffledns/run":              {Kind: PolicyTargetBody, Write: true, NameField: "fqdn"},
	"/cewl/run":                    {Kind: PolicyTargetBody, Write: true, NameField: "fqdn"},
	"/cewl-urls/run":               {Kind: PolicyTargetBody, Write: true, TargetOptional: true},
	"/cewl-wordlist/run":           {Kind: PolicyTargetBody, Write: true},
	"/gospider/run":                {Kind: PolicyTargetBody, Write: true, NameField: "fqdn"},
	"/subdomainizer/run":           {Kind: PolicyTargetBody, Write: true, NameField: "fqdn"},
	"/nuclei-screenshot/run":       {Kind: PolicyTargetBody, Write: true},
	"/metadata/run":                {Kind: PolicyTargetBody, Write: true},
	"/metadata/run-company":        {Kind: PolicyTargetBody, Write: true},
	"/investigate/run":             {Kind: PolicyTargetBody, Write: true},
	"/securitytrails-company/run":  {Kind: PolicyTargetBody, Write: true, NameField: "company_name"},
	"/censys-company/run":          {Kind: PolicyTargetBody, Write: true, NameField: "company_name"},
	"/shodan-company/run":          {Kind: PolicyTargetBody, Write: true, NameField: "company_name"},
	"/github-recon/run":            {Kind: PolicyTargetBody, Write: true, NameField: "company_name"},
	"/ip-port-scan/run":            {Kind: PolicyTargetBody, Write: true},
	"/katana-url/run":              {Kind: PolicyTargetBody, Write: true, NameField: "url"},
	"/linkfinder-url/run":          {Kind: PolicyTargetBody, Write: true, NameField: "url"},
	"/waybackurls/run":             {Kind: PolicyTargetBody, Write: true, NameField: "url"},
	"/gau-url/run":                 {Kind: PolicyTargetBody, Write: true, NameField: "url"},
	"/gospider-url/run":            {Kind: PolicyTargetBody, Write: true, NameField: "url"},
	"/ffuf-url/run":                {Kind: PolicyTargetBody, Write: true, TargetOptional: true},
	"/waf-probe/run":               {Kind: PolicyTargetBody, Write: true},
	"/waf-probe/run-multi":         {Kind: PolicyTargetBody, Write: true},
	"/arjun/run":                   {Kind: PolicyTargetBody, Write: true},
	"/x8/run":                      {Kind: PolicyTargetBody, Write: true},
	"/graphql/detect-endpoints":    {Kind: PolicyTargetBody, Write: true, TargetOptional: true},
	"/attack-surface-assets/add":   {Kind: PolicyTargetBody, Write: true},
	"/api/auto-scan/session/start": {Kind: PolicyTargetBody, Write: true},
	"/api/google-dorking-domains":  {Kind: PolicyTargetBody, Write: true},
	"/api/reverse-whois-domains":   {Kind: PolicyTargetBody, Write: true},
	"/manual-crawl/start":          {Kind: PolicyTargetBody, Write: true, ExtScope: "crawl:write"},
	"/manual-crawl/capture":        {Kind: PolicyTargetBody, Write: true, ExtScope: "crawl:write"},
	"/manual-crawl/capture/batch":  {Kind: PolicyTargetBody, Write: true, ExtScope: "crawl:write"},
	"/manual-crawl/heartbeat":      {Kind: PolicyTargetBody, Write: true, ExtScope: "crawl:write"},
	"/manual-crawl/stop":           {Kind: PolicyTargetBody, Write: true, ExtScope: "crawl:write"},
	"/auth-recording/start":        {Kind: PolicyTargetBody, Write: true, ExtScope: "auth_recording:write"},
	"/auth-recording/capture":      {Kind: PolicyTargetBody, Write: true, ExtScope: "auth_recording:write"},
	"/auth-recording/heartbeat":    {Kind: PolicyTargetBody, Write: true, ExtScope: "auth_recording:write"},
	"/auth-recording/stop":         {Kind: PolicyTargetBody, Write: true, ExtScope: "auth_recording:write"},
	"/replay-request/send":         {Kind: PolicyTargetBody, Write: true, TargetOptional: true},
	"/scope-rules":                 {Kind: PolicyTargetBody, Write: true, ExtScope: "scope_rules:read"},
	"/notes":                       {Kind: PolicyTargetBody, Write: true},
	"/goals":                       {Kind: PolicyTargetBody, Write: true},
	"/roles":                       {Kind: PolicyTargetBody, Write: true},
	"/threat-notes":                {Kind: PolicyTargetBody, Write: true},
	"/fuzz/findings/triage":        {Kind: PolicyTargetBody, Write: true},

	// --- Tool-parameterized discovery scan routes ---
	"/scans/{tool}/{scan_id}/cancel":    {Kind: PolicyToolScan, Write: true},
	"/scans/{tool}/{scan_id}/state":     {Kind: PolicyToolScan},
	"/scans/{tool}/{scan_id}":           {Kind: PolicyToolScan, Write: true},
	"/tool-output/run/{tool}/{scan_id}": {Kind: PolicyToolScan},

	// --- Detected replay-flow routes (flow_id decodes to manual_crawl_sessions.id) ---
	"/replay-request/flow/{flow_id}":                     {Kind: PolicyReplayFlow},
	"/replay-request/flow/{flow_id}/name":                {Kind: PolicyReplayFlow, Write: true},
	"/replay-request/flow/{flow_id}/run":                 {Kind: PolicyReplayFlow, Write: true},
	"/replay-request/flow/{flow_id}/run/{run_id}":        {Kind: PolicyReplayFlow},
	"/replay-request/flow/{flow_id}/run/{run_id}/cancel": {Kind: PolicyReplayFlow, Write: true},

	// --- Child-resource-ID routes (resolved via 1-hop or 2-hop parent table lookup) ---
	"/amass/{scanID}":                             {Kind: PolicyChildResource, ParamName: "scanID", Child: utils.ChildTargetLookup{Table: "amass_scans", IDColumn: "scan_id"}},
	"/amass/{scan_id}/dns":                        {Kind: PolicyChildResource, ParamName: "scan_id", Child: utils.ChildTargetLookup{Table: "amass_scans", IDColumn: "scan_id"}},
	"/amass/{scan_id}/ip":                         {Kind: PolicyChildResource, ParamName: "scan_id", Child: utils.ChildTargetLookup{Table: "amass_scans", IDColumn: "scan_id"}},
	"/amass/{scan_id}/subdomain":                  {Kind: PolicyChildResource, ParamName: "scan_id", Child: utils.ChildTargetLookup{Table: "amass_scans", IDColumn: "scan_id"}},
	"/amass/{scan_id}/cloud":                      {Kind: PolicyChildResource, ParamName: "scan_id", Child: utils.ChildTargetLookup{Table: "amass_scans", IDColumn: "scan_id"}},
	"/amass/{scan_id}/sp":                         {Kind: PolicyChildResource, ParamName: "scan_id", Child: utils.ChildTargetLookup{Table: "amass_scans", IDColumn: "scan_id"}},
	"/amass/{scan_id}/asn":                        {Kind: PolicyChildResource, ParamName: "scan_id", Child: utils.ChildTargetLookup{Table: "amass_scans", IDColumn: "scan_id"}},
	"/amass/{scan_id}/subnet":                     {Kind: PolicyChildResource, ParamName: "scan_id", Child: utils.ChildTargetLookup{Table: "amass_scans", IDColumn: "scan_id"}},
	"/amass-intel/{scanID}":                       {Kind: PolicyChildResource, ParamName: "scanID", Child: utils.ChildTargetLookup{Table: "amass_intel_scans", IDColumn: "scan_id"}},
	"/amass-intel/{scan_id}/networks":             {Kind: PolicyChildResource, ParamName: "scan_id", Child: utils.ChildTargetLookup{Table: "amass_intel_scans", IDColumn: "scan_id"}},
	"/amass-intel/{scan_id}/asn":                  {Kind: PolicyChildResource, ParamName: "scan_id", Child: utils.ChildTargetLookup{Table: "amass_intel_scans", IDColumn: "scan_id"}},
	"/amass-intel/network-range/{id}":             {Kind: PolicyChildResource, ParamName: "id", Child: utils.ChildTargetLookup{Table: "intel_network_ranges", IDColumn: "id", ParentTable: "amass_intel_scans", ParentFKCol: "scan_id", ParentIDCol: "scan_id"}},
	"/amass-intel/scan/{scan_id}/network-ranges":  {Kind: PolicyChildResource, ParamName: "scan_id", Child: utils.ChildTargetLookup{Table: "amass_intel_scans", IDColumn: "scan_id"}},
	"/httpx/{scanID}":                             {Kind: PolicyChildResource, ParamName: "scanID", Child: utils.ChildTargetLookup{Table: "httpx_scans", IDColumn: "scan_id"}},
	"/gau/{scanID}":                               {Kind: PolicyChildResource, ParamName: "scanID", Child: utils.ChildTargetLookup{Table: "gau_scans", IDColumn: "scan_id"}},
	"/sublist3r/{scan_id}":                        {Kind: PolicyChildResource, ParamName: "scan_id", Child: utils.ChildTargetLookup{Table: "sublist3r_scans", IDColumn: "scan_id"}},
	"/assetfinder/{scan_id}":                      {Kind: PolicyChildResource, ParamName: "scan_id", Child: utils.ChildTargetLookup{Table: "assetfinder_scans", IDColumn: "scan_id"}},
	"/ctl/{scan_id}":                              {Kind: PolicyChildResource, ParamName: "scan_id", Child: utils.ChildTargetLookup{Table: "ctl_scans", IDColumn: "scan_id"}},
	"/ctl-company/{scan_id}":                      {Kind: PolicyChildResource, ParamName: "scan_id", Child: utils.ChildTargetLookup{Table: "ctl_company_scans", IDColumn: "scan_id"}},
	"/cloud-enum/{scan_id}":                       {Kind: PolicyChildResource, ParamName: "scan_id", Child: utils.ChildTargetLookup{Table: "cloud_enum_scans", IDColumn: "scan_id"}},
	"/metabigor-company/{scan_id}":                {Kind: PolicyChildResource, ParamName: "scan_id", Child: utils.ChildTargetLookup{Table: "metabigor_company_scans", IDColumn: "scan_id"}},
	"/metabigor-company/{scan_id}/networks":       {Kind: PolicyChildResource, ParamName: "scan_id", Child: utils.ChildTargetLookup{Table: "metabigor_company_scans", IDColumn: "scan_id"}},
	"/metabigor-company/{scan_id}/asn":            {Kind: PolicyChildResource, ParamName: "scan_id", Child: utils.ChildTargetLookup{Table: "metabigor_company_scans", IDColumn: "scan_id"}},
	"/metabigor/network-range/{id}":               {Kind: PolicyChildResource, ParamName: "id", Child: utils.ChildTargetLookup{Table: "metabigor_network_ranges", IDColumn: "id", ParentTable: "metabigor_company_scans", ParentFKCol: "scan_id", ParentIDCol: "scan_id"}},
	"/metabigor/scan/{scan_id}/network-ranges":    {Kind: PolicyChildResource, ParamName: "scan_id", Child: utils.ChildTargetLookup{Table: "metabigor_company_scans", IDColumn: "scan_id"}},
	"/metabigor-ip/{scan_id}/intelligence":        {Kind: PolicyChildResource, ParamName: "scan_id", Child: utils.ChildTargetLookup{Table: "metabigor_company_scans", IDColumn: "scan_id"}},
	"/subfinder/{scan_id}":                        {Kind: PolicyChildResource, ParamName: "scan_id", Child: utils.ChildTargetLookup{Table: "subfinder_scans", IDColumn: "scan_id"}},
	"/shuffledns/{scan_id}":                       {Kind: PolicyChildResource, ParamName: "scan_id", Child: utils.ChildTargetLookup{Table: "shuffledns_scans", IDColumn: "scan_id"}},
	"/cewl/{scan_id}":                             {Kind: PolicyChildResource, ParamName: "scan_id", Child: utils.ChildTargetLookup{Table: "cewl_scans", IDColumn: "scan_id"}},
	"/cewl-wordlist/{scan_id}":                    {Kind: PolicyChildResource, ParamName: "scan_id", Child: utils.ChildTargetLookup{Table: "shuffledns_scans", IDColumn: "scan_id"}},
	"/gospider/{scan_id}":                         {Kind: PolicyChildResource, ParamName: "scan_id", Child: utils.ChildTargetLookup{Table: "gospider_scans", IDColumn: "scan_id"}},
	"/subdomainizer/{scan_id}":                    {Kind: PolicyChildResource, ParamName: "scan_id", Child: utils.ChildTargetLookup{Table: "subdomainizer_scans", IDColumn: "scan_id"}},
	"/nuclei-screenshot/{scan_id}":                {Kind: PolicyChildResource, ParamName: "scan_id", Child: utils.ChildTargetLookup{Table: "nuclei_screenshots", IDColumn: "scan_id"}},
	"/metadata/{scan_id}":                         {Kind: PolicyChildResource, ParamName: "scan_id", Child: utils.ChildTargetLookup{Table: "metadata_scans", IDColumn: "scan_id"}},
	"/metadata/{scan_id}/cancel":                  {Kind: PolicyChildResource, ParamName: "scan_id", Child: utils.ChildTargetLookup{Table: "metadata_scans", IDColumn: "scan_id"}, Write: true},
	"/ip-port-scan/{scan_id}/metadata-scans":      {Kind: PolicyChildResource, ParamName: "scan_id", Child: utils.ChildTargetLookup{Table: "ip_port_scans", IDColumn: "scan_id"}},
	"/ip-port-scan/{scan_id}/metadata-results":    {Kind: PolicyChildResource, ParamName: "scan_id", Child: utils.ChildTargetLookup{Table: "ip_port_scans", IDColumn: "scan_id"}},
	"/ip-port-scan/status/{scan_id}":              {Kind: PolicyChildResource, ParamName: "scan_id", Child: utils.ChildTargetLookup{Table: "ip_port_scans", IDColumn: "scan_id"}},
	"/ip-port-scan/{scan_id}/live-web-servers":    {Kind: PolicyChildResource, ParamName: "scan_id", Child: utils.ChildTargetLookup{Table: "ip_port_scans", IDColumn: "scan_id"}},
	"/ip-port-scan/{scan_id}/discovered-ips":      {Kind: PolicyChildResource, ParamName: "scan_id", Child: utils.ChildTargetLookup{Table: "ip_port_scans", IDColumn: "scan_id"}},
	"/investigate/{scan_id}":                      {Kind: PolicyChildResource, ParamName: "scan_id", Child: utils.ChildTargetLookup{Table: "investigate_scans", IDColumn: "scan_id"}},
	"/securitytrails-company/status/{scan_id}":    {Kind: PolicyChildResource, ParamName: "scan_id", Child: utils.ChildTargetLookup{Table: "securitytrails_company_scans", IDColumn: "scan_id"}},
	"/censys-company/status/{scan_id}":            {Kind: PolicyChildResource, ParamName: "scan_id", Child: utils.ChildTargetLookup{Table: "censys_company_scans", IDColumn: "scan_id"}},
	"/shodan-company/status/{scan_id}":            {Kind: PolicyChildResource, ParamName: "scan_id", Child: utils.ChildTargetLookup{Table: "shodan_company_scans", IDColumn: "scan_id"}},
	"/github-recon/status/{scan_id}":              {Kind: PolicyChildResource, ParamName: "scan_id", Child: utils.ChildTargetLookup{Table: "github_recon_scans", IDColumn: "scan_id"}},
	"/amass-enum-company/status/{scan_id}":        {Kind: PolicyChildResource, ParamName: "scan_id", Child: utils.ChildTargetLookup{Table: "amass_enum_company_scans", IDColumn: "scan_id"}},
	"/amass-enum-company/{scan_id}/cloud-domains": {Kind: PolicyChildResource, ParamName: "scan_id", Child: utils.ChildTargetLookup{Table: "amass_enum_company_scans", IDColumn: "scan_id"}},
	"/amass-enum-company/{scan_id}/raw-results":   {Kind: PolicyChildResource, ParamName: "scan_id", Child: utils.ChildTargetLookup{Table: "amass_enum_company_scans", IDColumn: "scan_id"}},
	"/dnsx-company/status/{scan_id}":              {Kind: PolicyChildResource, ParamName: "scan_id", Child: utils.ChildTargetLookup{Table: "dnsx_company_scans", IDColumn: "scan_id"}},
	"/dnsx-company/{scan_id}/dns-records":         {Kind: PolicyChildResource, ParamName: "scan_id", Child: utils.ChildTargetLookup{Table: "dnsx_company_scans", IDColumn: "scan_id"}},
	"/dnsx-company/{scan_id}/raw-results":         {Kind: PolicyChildResource, ParamName: "scan_id", Child: utils.ChildTargetLookup{Table: "dnsx_company_scans", IDColumn: "scan_id"}},
	"/nuclei-scan/{scan_id}/status":               {Kind: PolicyChildResource, ParamName: "scan_id", Child: utils.ChildTargetLookup{Table: "nuclei_scans", IDColumn: "scan_id"}},
	"/katana-company/status/{scan_id}":            {Kind: PolicyChildResource, ParamName: "scan_id", Child: utils.ChildTargetLookup{Table: "katana_company_scans", IDColumn: "scan_id"}},
	"/katana-url/status/{scan_id}":                {Kind: PolicyChildResource, ParamName: "scan_id", Child: utils.ChildTargetLookup{Table: "katana_url_scans", IDColumn: "scan_id"}},
	"/linkfinder-url/status/{scan_id}":            {Kind: PolicyChildResource, ParamName: "scan_id", Child: utils.ChildTargetLookup{Table: "linkfinder_url_scans", IDColumn: "scan_id"}},
	"/waybackurls/status/{scan_id}":               {Kind: PolicyChildResource, ParamName: "scan_id", Child: utils.ChildTargetLookup{Table: "waybackurls_scans", IDColumn: "scan_id"}},
	"/gau-url/status/{scan_id}":                   {Kind: PolicyChildResource, ParamName: "scan_id", Child: utils.ChildTargetLookup{Table: "gau_url_scans", IDColumn: "scan_id"}},
	"/gospider-url/status/{scan_id}":              {Kind: PolicyChildResource, ParamName: "scan_id", Child: utils.ChildTargetLookup{Table: "gospider_url_scans", IDColumn: "scan_id"}},
	"/discovered-endpoints/{scan_id}":             {Kind: PolicyChildResource, ParamName: "scan_id", Child: utils.ChildTargetLookup{Table: "discovered_endpoints", IDColumn: "scan_id"}},
	"/ffuf-url/status/{scan_id}":                  {Kind: PolicyChildResource, ParamName: "scan_id", Child: utils.ChildTargetLookup{Table: "ffuf_url_scans", IDColumn: "scan_id"}},
	"/waf-probe/status/{scan_id}":                 {Kind: PolicyChildResource, ParamName: "scan_id", Child: utils.ChildTargetLookup{Table: "waf_probe_scans", IDColumn: "scan_id"}},
	"/waf-probe/abort/{scan_id}":                  {Kind: PolicyChildResource, ParamName: "scan_id", Child: utils.ChildTargetLookup{Table: "waf_probe_scans", IDColumn: "scan_id"}, Write: true},
	"/waf-probe/run/{run_id}/results":             {Kind: PolicyChildResource, ParamName: "run_id", Child: utils.ChildTargetLookup{Table: "waf_probe_scans", IDColumn: "run_id"}},
	"/arjun/status/{scan_id}":                     {Kind: PolicyChildResource, ParamName: "scan_id", Child: utils.ChildTargetLookup{Table: "arjun_scans", IDColumn: "scan_id"}},
	"/arjun/results/{scan_id}":                    {Kind: PolicyChildResource, ParamName: "scan_id", Child: utils.ChildTargetLookup{Table: "arjun_scans", IDColumn: "scan_id"}},
	"/x8/status/{scan_id}":                        {Kind: PolicyChildResource, ParamName: "scan_id", Child: utils.ChildTargetLookup{Table: "x8_scans", IDColumn: "scan_id"}},
	"/x8/results/{scan_id}":                       {Kind: PolicyChildResource, ParamName: "scan_id", Child: utils.ChildTargetLookup{Table: "x8_scans", IDColumn: "scan_id"}},

	"/attack-vectors/item/{id}/request":                 {Kind: PolicyChildResource, ParamName: "id", Child: utils.ChildTargetLookup{Table: "attack_vectors", IDColumn: "id"}},
	"/attack-vectors/item/{id}/notes":                   {Kind: PolicyChildResource, ParamName: "id", Child: utils.ChildTargetLookup{Table: "attack_vectors", IDColumn: "id"}},
	"/attack-vectors/item/{id}":                         {Kind: PolicyChildResource, ParamName: "id", Child: utils.ChildTargetLookup{Table: "attack_vectors", IDColumn: "id"}},
	"/attack-surface-assets/{asset_id}":                 {Kind: PolicyChildResource, ParamName: "asset_id", Child: utils.ChildTargetLookup{Table: "consolidated_attack_surface_assets", IDColumn: "id"}},
	"/api/target-urls/{id}/roi-score":                   {Kind: PolicyChildResource, ParamName: "id", Child: utils.ChildTargetLookup{Table: "target_urls", IDColumn: "id"}},
	"/api/target-urls/{id}/screenshot":                  {Kind: PolicyChildResource, ParamName: "id", Child: utils.ChildTargetLookup{Table: "target_urls", IDColumn: "id"}},
	"/api/target-urls/{id}":                             {Kind: PolicyChildResource, ParamName: "id", Child: utils.ChildTargetLookup{Table: "target_urls", IDColumn: "id"}},
	"/api/auto-scan/session/{id}":                       {Kind: PolicyChildResource, ParamName: "id", Child: utils.ChildTargetLookup{Table: "auto_scan_sessions", IDColumn: "id"}},
	"/api/auto-scan/session/{id}/cancel":                {Kind: PolicyChildResource, ParamName: "id", Child: utils.ChildTargetLookup{Table: "auto_scan_sessions", IDColumn: "id"}, Write: true},
	"/api/auto-scan/session/{id}/final-stats":           {Kind: PolicyChildResource, ParamName: "id", Child: utils.ChildTargetLookup{Table: "auto_scan_sessions", IDColumn: "id"}, Write: true},
	"/api/google-dorking-domains/{domain_id}":           {Kind: PolicyChildResource, ParamName: "domain_id", Child: utils.ChildTargetLookup{Table: "google_dorking_domains", IDColumn: "id"}},
	"/api/reverse-whois-domains/{domain_id}":            {Kind: PolicyChildResource, ParamName: "domain_id", Child: utils.ChildTargetLookup{Table: "reverse_whois_domains", IDColumn: "id"}},
	"/application-questions/answers/{answer_id}":        {Kind: PolicyChildResource, ParamName: "answer_id", Child: utils.ChildTargetLookup{Table: "application_questions_answers", IDColumn: "id"}},
	"/mechanisms/examples/{example_id}":                 {Kind: PolicyChildResource, ParamName: "example_id", Child: utils.ChildTargetLookup{Table: "mechanisms_examples", IDColumn: "id"}},
	"/notable-objects/{object_id}":                      {Kind: PolicyChildResource, ParamName: "object_id", Child: utils.ChildTargetLookup{Table: "notable_objects", IDColumn: "id"}},
	"/security-controls/notes/{note_id}":                {Kind: PolicyChildResource, ParamName: "note_id", Child: utils.ChildTargetLookup{Table: "security_controls_notes", IDColumn: "id"}},
	"/auth-recording/{recording_id}/requests":           {Kind: PolicyChildResource, ParamName: "recording_id", Child: utils.ChildTargetLookup{Table: "auth_recordings", IDColumn: "id"}, ExtScope: "auth_recording:write"},
	"/auth-recording/{recording_id}/import":             {Kind: PolicyChildResource, ParamName: "recording_id", Child: utils.ChildTargetLookup{Table: "auth_recordings", IDColumn: "id"}, Write: true, ExtScope: "auth_recording:write"},
	"/auth-recording/{recording_id}":                    {Kind: PolicyChildResource, ParamName: "recording_id", Child: utils.ChildTargetLookup{Table: "auth_recordings", IDColumn: "id"}, ExtScope: "auth_recording:write"},
	"/session-tokens/{id}/activate":                     {Kind: PolicyChildResource, ParamName: "id", Child: utils.ChildTargetLookup{Table: "session_tokens", IDColumn: "id"}, Write: true},
	"/session-tokens/{id}/validate":                     {Kind: PolicyChildResource, ParamName: "id", Child: utils.ChildTargetLookup{Table: "session_tokens", IDColumn: "id"}, Write: true},
	"/session-tokens/{id}/refresh":                      {Kind: PolicyChildResource, ParamName: "id", Child: utils.ChildTargetLookup{Table: "session_tokens", IDColumn: "id"}, Write: true},
	"/session-tokens/{id}/refresh-recapture":            {Kind: PolicyChildResource, ParamName: "id", Child: utils.ChildTargetLookup{Table: "session_tokens", IDColumn: "id"}, Write: true},
	"/session-tokens/{id}/prove-refresh":                {Kind: PolicyChildResource, ParamName: "id", Child: utils.ChildTargetLookup{Table: "session_tokens", IDColumn: "id"}, Write: true},
	"/session-tokens/{id}/events":                       {Kind: PolicyChildResource, ParamName: "id", Child: utils.ChildTargetLookup{Table: "session_tokens", IDColumn: "id"}},
	"/session-tokens/{id}":                              {Kind: PolicyChildResource, ParamName: "id", Child: utils.ChildTargetLookup{Table: "session_tokens", IDColumn: "id"}},
	"/session-refresh-runs/{run_id}/input":              {Kind: PolicyChildResource, ParamName: "run_id", Child: utils.ChildTargetLookup{Table: "session_refresh_runs", IDColumn: "id"}, Write: true},
	"/session-refresh-runs/{run_id}/cancel":             {Kind: PolicyChildResource, ParamName: "run_id", Child: utils.ChildTargetLookup{Table: "session_refresh_runs", IDColumn: "id"}, Write: true},
	"/session-refresh-runs/{run_id}":                    {Kind: PolicyChildResource, ParamName: "run_id", Child: utils.ChildTargetLookup{Table: "session_refresh_runs", IDColumn: "id"}},
	"/session-keepers/{id}/adopt-cookies":               {Kind: PolicyChildResource, ParamName: "id", Child: utils.ChildTargetLookup{Table: "session_keepers", IDColumn: "id"}, Write: true},
	"/session-keepers/{id}/login-config":                {Kind: PolicyChildResource, ParamName: "id", Child: utils.ChildTargetLookup{Table: "session_keepers", IDColumn: "id"}, Write: true},
	"/session-keepers/{id}/credentials":                 {Kind: PolicyChildResource, ParamName: "id", Child: utils.ChildTargetLookup{Table: "session_keepers", IDColumn: "id"}, Write: true},
	"/session-keepers/{id}/start":                       {Kind: PolicyChildResource, ParamName: "id", Child: utils.ChildTargetLookup{Table: "session_keepers", IDColumn: "id"}, Write: true},
	"/session-keepers/{id}/stop":                        {Kind: PolicyChildResource, ParamName: "id", Child: utils.ChildTargetLookup{Table: "session_keepers", IDColumn: "id"}, Write: true},
	"/session-keepers/{id}":                             {Kind: PolicyChildResource, ParamName: "id", Child: utils.ChildTargetLookup{Table: "session_keepers", IDColumn: "id"}},
	"/auth-flows/flow/{flow_id}":                        {Kind: PolicyChildResource, ParamName: "flow_id", Child: utils.ChildTargetLookup{Table: "auth_flows", IDColumn: "id"}},
	"/auth-flows/flow/{flow_id}/steps":                  {Kind: PolicyChildResource, ParamName: "flow_id", Child: utils.ChildTargetLookup{Table: "auth_flows", IDColumn: "id"}},
	"/auth-flows/flow/{flow_id}/refresh-classification": {Kind: PolicyChildResource, ParamName: "flow_id", Child: utils.ChildTargetLookup{Table: "auth_flows", IDColumn: "id"}},
	"/auth-flows/flow/{flow_id}/replay":                 {Kind: PolicyChildResource, ParamName: "flow_id", Child: utils.ChildTargetLookup{Table: "auth_flows", IDColumn: "id"}, Write: true},
	"/auth-flows/steps/{step_id}":                       {Kind: PolicyChildResource, ParamName: "step_id", Child: utils.ChildTargetLookup{Table: "auth_flow_steps", IDColumn: "id", ParentTable: "auth_flows", ParentFKCol: "auth_flow_id"}},
	"/auth-flows/steps/{step_id}/replay":                {Kind: PolicyChildResource, ParamName: "step_id", Child: utils.ChildTargetLookup{Table: "auth_flow_steps", IDColumn: "id", ParentTable: "auth_flows", ParentFKCol: "auth_flow_id"}, Write: true},
	"/authz/client-identifiers/id/{id}":                 {Kind: PolicyChildResource, ParamName: "id", Child: utils.ChildTargetLookup{Table: "authz_client_identifiers", IDColumn: "id"}},
	"/authz/identity-patterns/id/{id}/replay":           {Kind: PolicyChildResource, ParamName: "id", Child: utils.ChildTargetLookup{Table: "authz_identity_patterns", IDColumn: "id"}, Write: true},
	"/authz/identity-patterns/id/{id}":                  {Kind: PolicyChildResource, ParamName: "id", Child: utils.ChildTargetLookup{Table: "authz_identity_patterns", IDColumn: "id"}},
	"/authz/policy/entity/{id}/permissions":             {Kind: PolicyChildResource, ParamName: "id", Child: utils.ChildTargetLookup{Table: "authz_policy_entities", IDColumn: "id"}, Write: true},
	"/authz/policy/entity/{id}/instances":               {Kind: PolicyChildResource, ParamName: "id", Child: utils.ChildTargetLookup{Table: "authz_policy_entities", IDColumn: "id"}, Write: true},
	"/authz/policy/entity/{id}":                         {Kind: PolicyChildResource, ParamName: "id", Child: utils.ChildTargetLookup{Table: "authz_policy_entities", IDColumn: "id"}},
	"/authz/policy/permission/{id}":                     {Kind: PolicyChildResource, ParamName: "id", Child: utils.ChildTargetLookup{Table: "authz_policy_permissions", IDColumn: "id", ParentTable: "authz_policy_entities", ParentFKCol: "entity_id"}},
	"/authz/policy/instance/{id}/settings":              {Kind: PolicyChildResource, ParamName: "id", Child: utils.ChildTargetLookup{Table: "authz_policy_instances", IDColumn: "id", ParentTable: "authz_policy_entities", ParentFKCol: "entity_id"}, Write: true},
	"/authz/policy/instance/{id}":                       {Kind: PolicyChildResource, ParamName: "id", Child: utils.ChildTargetLookup{Table: "authz_policy_instances", IDColumn: "id", ParentTable: "authz_policy_entities", ParentFKCol: "entity_id"}},
	"/authz/rbac/role/{id}":                             {Kind: PolicyChildResource, ParamName: "id", Child: utils.ChildTargetLookup{Table: "authz_roles", IDColumn: "id"}},
	"/authz/rbac/action/{id}":                           {Kind: PolicyChildResource, ParamName: "id", Child: utils.ChildTargetLookup{Table: "authz_actions", IDColumn: "id"}},
	"/authz/dac/object/{id}/levels":                     {Kind: PolicyChildResource, ParamName: "id", Child: utils.ChildTargetLookup{Table: "authz_dac_objects", IDColumn: "id"}, Write: true},
	"/authz/dac/object/{id}":                            {Kind: PolicyChildResource, ParamName: "id", Child: utils.ChildTargetLookup{Table: "authz_dac_objects", IDColumn: "id"}},
	"/authz/dac/level/{id}":                             {Kind: PolicyChildResource, ParamName: "id", Child: utils.ChildTargetLookup{Table: "authz_dac_levels", IDColumn: "id", ParentTable: "authz_dac_objects", ParentFKCol: "object_id"}},
	"/threat-model/{threat_id}":                         {Kind: PolicyChildResource, ParamName: "threat_id", Child: utils.ChildTargetLookup{Table: "threat_model", IDColumn: "id"}},
	"/threat-model/{threat_id}/test-status":             {Kind: PolicyChildResource, ParamName: "threat_id", Child: utils.ChildTargetLookup{Table: "threat_model", IDColumn: "id"}, Write: true},
	"/threat-notes/{threat_id}":                         {Kind: PolicyChildResource, ParamName: "threat_id", Child: utils.ChildTargetLookup{Table: "threat_model", IDColumn: "id"}},
	"/threat-notes/{note_id}":                           {Kind: PolicyChildResource, ParamName: "note_id", Child: utils.ChildTargetLookup{Table: "threat_notes", IDColumn: "id", ParentTable: "threat_model", ParentFKCol: "threat_id"}},
	"/manual-crawl/captures/{session_id}":               {Kind: PolicyChildResource, ParamName: "session_id", Child: utils.ChildTargetLookup{Table: "manual_crawl_sessions", IDColumn: "id"}, ExtScope: "crawl:write"},
	"/replay-request/capture/{id}/raw":                  {Kind: PolicyChildResource, ParamName: "id", Child: utils.ChildTargetLookup{Table: "manual_crawl_captures", IDColumn: "id"}},
	"/replay-request/versions/{id}/send":                {Kind: PolicyChildResource, ParamName: "id", Child: utils.ChildTargetLookup{Table: "replay_request_versions", IDColumn: "id"}, Write: true},
	"/replay-request/versions/{id}/response":            {Kind: PolicyChildResource, ParamName: "id", Child: utils.ChildTargetLookup{Table: "replay_request_versions", IDColumn: "id"}},
	"/replay-request/versions/{id}":                     {Kind: PolicyChildResource, ParamName: "id", Child: utils.ChildTargetLookup{Table: "replay_request_versions", IDColumn: "id"}},
	"/flow-detection/exclusions/{id}":                   {Kind: PolicyChildResource, ParamName: "id", Child: utils.ChildTargetLookup{Table: "flow_detection_exclusions", IDColumn: "id"}},
	"/request-flow-builder/flow/{flow_id}/steps/order":  {Kind: PolicyChildResource, ParamName: "flow_id", Child: utils.ChildTargetLookup{Table: "request_flows", IDColumn: "id"}, Write: true},
	"/request-flow-builder/flow/{flow_id}/steps":        {Kind: PolicyChildResource, ParamName: "flow_id", Child: utils.ChildTargetLookup{Table: "request_flows", IDColumn: "id"}},
	"/request-flow-builder/flow/{flow_id}/preview":      {Kind: PolicyChildResource, ParamName: "flow_id", Child: utils.ChildTargetLookup{Table: "request_flows", IDColumn: "id"}},
	"/request-flow-builder/flow/{flow_id}/replay":       {Kind: PolicyChildResource, ParamName: "flow_id", Child: utils.ChildTargetLookup{Table: "request_flows", IDColumn: "id"}, Write: true},
	"/request-flow-builder/flow/{flow_id}/runs":         {Kind: PolicyChildResource, ParamName: "flow_id", Child: utils.ChildTargetLookup{Table: "request_flows", IDColumn: "id"}},
	"/request-flow-builder/flow/{flow_id}":              {Kind: PolicyChildResource, ParamName: "flow_id", Child: utils.ChildTargetLookup{Table: "request_flows", IDColumn: "id"}},
	"/request-flow-builder/steps/{step_id}/move":        {Kind: PolicyChildResource, ParamName: "step_id", Child: utils.ChildTargetLookup{Table: "request_flow_steps", IDColumn: "id", ParentTable: "request_flows", ParentFKCol: "request_flow_id"}, Write: true},
	"/request-flow-builder/steps/{step_id}/replay":      {Kind: PolicyChildResource, ParamName: "step_id", Child: utils.ChildTargetLookup{Table: "request_flow_steps", IDColumn: "id", ParentTable: "request_flows", ParentFKCol: "request_flow_id"}, Write: true},
	"/request-flow-builder/steps/{step_id}":             {Kind: PolicyChildResource, ParamName: "step_id", Child: utils.ChildTargetLookup{Table: "request_flow_steps", IDColumn: "id", ParentTable: "request_flows", ParentFKCol: "request_flow_id"}},
	"/scope-rules/{rule_id}":                            {Kind: PolicyChildResource, ParamName: "rule_id", Child: utils.ChildTargetLookup{Table: "scope_rules", IDColumn: "id"}, ExtScope: "scope_rules:read"},
	"/notes/{note_id}":                                  {Kind: PolicyChildResource, ParamName: "note_id", Child: utils.ChildTargetLookup{Table: "scope_target_notes", IDColumn: "id"}},
	"/goals/{goal_id}":                                  {Kind: PolicyChildResource, ParamName: "goal_id", Child: utils.ChildTargetLookup{Table: "target_goals", IDColumn: "id"}},
	"/goals/{goal_id}/activate":                         {Kind: PolicyChildResource, ParamName: "goal_id", Child: utils.ChildTargetLookup{Table: "target_goals", IDColumn: "id"}, Write: true},
	"/roles/{id}":                                       {Kind: PolicyChildResource, ParamName: "id", Child: utils.ChildTargetLookup{Table: "role_assignments", IDColumn: "id"}},
	"/fuzz/flow/{flow_id}":                              {Kind: PolicyChildResource, ParamName: "flow_id", Child: utils.ChildTargetLookup{Table: "fuzz_flows", IDColumn: "id"}},
	"/fuzz/seed/{endpoint_id}":                          {Kind: PolicyChildResource, ParamName: "endpoint_id", Child: utils.ChildTargetLookup{Table: "consolidated_url_endpoints", IDColumn: "id"}},
	"/fuzz/steps/{step_id}/preview":                     {Kind: PolicyChildResource, ParamName: "step_id", Child: utils.ChildTargetLookup{Table: "fuzz_steps", IDColumn: "id", ParentTable: "fuzz_flows", ParentFKCol: "flow_id"}},
	"/fuzz/steps/{step_id}":                             {Kind: PolicyChildResource, ParamName: "step_id", Child: utils.ChildTargetLookup{Table: "fuzz_steps", IDColumn: "id", ParentTable: "fuzz_flows", ParentFKCol: "flow_id"}},
	"/fuzz/findings/{finding_id}":                       {Kind: PolicyChildResource, ParamName: "finding_id", Child: utils.ChildTargetLookup{Table: "fuzz_findings", IDColumn: "id"}},
	"/fuzz/runs/{run_id}/cancel":                        {Kind: PolicyChildResource, ParamName: "run_id", Child: utils.ChildTargetLookup{Table: "fuzz_runs", IDColumn: "id"}, Write: true},
	"/fuzz/runs/{run_id}":                               {Kind: PolicyChildResource, ParamName: "run_id", Child: utils.ChildTargetLookup{Table: "fuzz_runs", IDColumn: "id"}},
}

// LookupRoutePolicy resolves the authorization policy for a registered mux path template and HTTP
// method. Unrecognized routes return (PolicyUnclassified, false) and fail closed.
func LookupRoutePolicy(template, method string) (RoutePolicy, bool) {
	// Method-sensitive global settings routes: members may read masked settings / wordlist names,
	// while ONLY admins may mutate global settings, OOB webhooks, MCP config, or auto-scan config.
	switch template {
	case "/custom-tools", "/custom-steps":
		if method == http.MethodGet || method == http.MethodHead {
			return RoutePolicy{Kind: PolicyAuth}, true
		}
		return RoutePolicy{Kind: PolicyAdmin, Write: true, SessionOnly: true}, true
	case "/user/settings", "/mcp-config", "/api/mcp-config", "/oob-webhook", "/api/auto-scan-config", "/ffuf-wordlists":
		if method == http.MethodGet || method == http.MethodHead {
			return RoutePolicy{Kind: PolicyAuth}, true
		}
		return RoutePolicy{Kind: PolicyAdmin, Write: true}, true
	case "/mcp-config/health", "/api/mcp-config/health":
		return RoutePolicy{Kind: PolicyAuth}, true
	}

	if p, ok := exactRoutePolicies[template]; ok {
		return p, true
	}

	// Explicit target-ID variable names anywhere in the route template.
	if strings.Contains(template, "{scope_target_id}") {
		return RoutePolicy{Kind: PolicyTargetParam, ParamName: "scope_target_id"}, true
	}
	if strings.Contains(template, "{target_id}") {
		return RoutePolicy{Kind: PolicyTargetParam, ParamName: "target_id"}, true
	}
	if strings.HasPrefix(template, "/scopetarget/{id}/scans") {
		return RoutePolicy{Kind: PolicyTargetParam, ParamName: "id"}, true
	}

	// Vector category routes registered dynamically in main.go (/{category}/tools, /finding/{id}/triage, /trace/{id}).
	parts := strings.Split(strings.TrimPrefix(template, "/"), "/")
	if len(parts) >= 2 && vectorCategories[parts[0]] {
		switch {
		case len(parts) == 2 && parts[1] == "tools":
			return RoutePolicy{Kind: PolicyAuth}, true
		case len(parts) == 4 && parts[1] == "finding" && parts[2] == "{id}" && parts[3] == "triage":
			return RoutePolicy{
				Kind:      PolicyChildResource,
				ParamName: "id",
				Child:     utils.ChildTargetLookup{Table: "vector_findings", IDColumn: "id", ParentTable: "vector_scans", ParentFKCol: "scan_id"},
				Write:     true,
			}, true
		case len(parts) == 3 && parts[1] == "trace" && parts[2] == "{id}":
			return RoutePolicy{
				Kind:      PolicyChildResource,
				ParamName: "id",
				Child:     utils.ChildTargetLookup{Table: "vector_scan_traces", IDColumn: "id", ParentTable: "vector_scans", ParentFKCol: "scan_id"},
			}, true
		}
	}

	return RoutePolicy{Kind: PolicyUnclassified}, false
}

// bodyIDFields are the body fields that name a target by id, directly or through a record that
// belongs to one. Every one a body sends is checked, whatever the route.
var bodyIDFields = []struct {
	what  string
	names []string
	child utils.ChildTargetLookup // zero value: the id is the target's own
	// skipUnknown is for a list whose handler skips the ids it cannot use and works on the rest.
	skipUnknown bool
}{
	{what: "target", names: []string{"scope_target_id", "scopeTargetId", "target_id", "targetId"}},
	{what: "capture session", names: []string{"session_id", "sessionId"}, child: utils.ChildTargetLookup{Table: "manual_crawl_sessions", IDColumn: "id"}},
	{what: "login recording", names: []string{"recording_id", "recordingId"}, child: utils.ChildTargetLookup{Table: "auth_recordings", IDColumn: "id"}},
	{what: "threat", names: []string{"threat_id", "threatId"}, child: utils.ChildTargetLookup{Table: "threat_model", IDColumn: "id"}},
	{what: "finding", names: []string{"finding_id", "findingId", "finding_ids", "findingIds"}, child: utils.ChildTargetLookup{Table: "fuzz_findings", IDColumn: "id"}, skipUnknown: true},
	{what: "capture", names: []string{"capture_id", "captureId"}, child: utils.ChildTargetLookup{Table: "manual_crawl_captures", IDColumn: "id"}},
	{what: "Auto scan", names: []string{"auto_scan_session_id"}, child: utils.ChildTargetLookup{Table: "auto_scan_sessions", IDColumn: "id"}},
	{what: "IP and port scan", names: []string{"ip_port_scan_id"}, child: utils.ChildTargetLookup{Table: "ip_port_scans", IDColumn: "scan_id"}},
}

// nameFieldTargetTypes says which type of target each RoutePolicy.NameField names.
var nameFieldTargetTypes = map[string]string{"fqdn": "Wildcard", "company_name": "Company", "url": "URL"}

type bodyField struct {
	name   string
	values []string
}

// readBodyFields returns the text values of the JSON object in the request body and puts the body
// back for the handler. It keeps a repeated key as often as it is sent, because the handler's
// decoder and a plain map do not agree on which one counts.
func readBodyFields(r *http.Request) ([]bodyField, error) {
	if r.Body == nil {
		return nil, nil
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, 10<<20))
	if err != nil {
		return nil, err
	}
	r.Body = io.NopCloser(bytes.NewReader(raw))
	if len(bytes.TrimSpace(raw)) == 0 {
		return nil, nil
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
		return nil, errors.New("the request body is not a JSON object")
	}
	var fields []bodyField
	for dec.More() {
		key, err := dec.Token()
		if err != nil {
			return nil, err
		}
		var value interface{}
		if err := dec.Decode(&value); err != nil {
			return nil, err
		}
		items, isList := value.([]interface{})
		if !isList {
			items = []interface{}{value}
		}
		f := bodyField{name: key.(string)}
		for _, item := range items {
			if text, ok := item.(string); ok && strings.TrimSpace(text) != "" {
				f.values = append(f.values, text)
			}
		}
		fields = append(fields, f)
	}
	if _, err := dec.Token(); err != nil {
		return nil, err
	}
	return fields, nil
}

// bodyValues returns every value sent under one of names. Go's JSON decoder ignores the case of a
// key and strings.EqualFold folds letters the same way, so what a handler can read is found here.
func bodyValues(fields []bodyField, names ...string) []string {
	seen := map[string]bool{}
	var out []string
	for _, f := range fields {
		for _, name := range names {
			if !strings.EqualFold(f.name, name) {
				continue
			}
			for _, v := range f.values {
				if !seen[v] {
					seen[v] = true
					out = append(out, v)
				}
			}
			break
		}
	}
	return out
}

// authorizeBodyTargets checks the caller's access to every target the request body names. When it
// answers false it has already written the refusal.
func authorizeBodyTargets(ctx context.Context, w http.ResponseWriter, r *http.Request, user *utils.AuthUser, policy RoutePolicy, requireWrite bool) bool {
	if dbPool == nil {
		return true
	}
	fields, err := readBodyFields(r)
	if err != nil {
		utils.WriteError(w, http.StatusBadRequest, "invalid_body", "The request body is not valid JSON.")
		return false
	}
	lookupFailed := func(what string, err error) bool {
		log.Printf("[WARN] RBAC body lookup failed (%s): %v", what, err)
		utils.WriteTargetLookupFailed(w, err)
		return false
	}

	var targetIDs []string
	named := map[string]bool{}
	add := func(id string) {
		if !named[id] {
			named[id] = true
			targetIDs = append(targetIDs, id)
		}
	}
	withoutTarget := false
	unknown := ""
	for _, field := range bodyIDFields {
		for _, value := range bodyValues(fields, field.names...) {
			// An id that finds nothing is refused here, even next to a good one. PostgreSQL accepts
			// more ways to write a UUID than this does, so the handler might still find the record.
			id, perr := uuid.Parse(strings.TrimSpace(value))
			if perr != nil {
				if field.skipUnknown {
					unknown = field.what
					continue
				}
				utils.WriteError(w, http.StatusBadRequest, "invalid_id", "This "+field.what+" id is not valid.")
				return false
			}
			targetID := id.String()
			if field.child.Table != "" {
				targetID, err = utils.ResolveChildScopeTargetID(ctx, field.child, id.String())
			} else {
				_, _, _, err = utils.CanAccessScopeTarget(ctx, user, targetID, requireWrite)
			}
			if errors.Is(err, pgx.ErrNoRows) {
				if field.skipUnknown {
					unknown = field.what
					continue
				}
				utils.WriteError(w, http.StatusNotFound, "not_found", "This "+field.what+" does not exist. It may have been deleted.")
				return false
			}
			if err != nil {
				return lookupFailed(field.what, err)
			}
			if targetID == "" {
				withoutTarget = true
				continue
			}
			add(targetID)
		}
	}

	if policy.NameField != "" {
		for _, name := range bodyValues(fields, policy.NameField) {
			matches, err := utils.ScopeTargetIDsByName(ctx, nameFieldTargetTypes[policy.NameField], name)
			if err != nil {
				return lookupFailed(policy.NameField, err)
			}
			if len(matches) == 0 {
				utils.WriteError(w, http.StatusNotFound, "target_not_found", "No target has this "+policy.NameField+". Add it as a target first.")
				return false
			}
			// Two targets can share a name. The handlers run on the id when a body has both.
			settled := false
			for _, id := range matches {
				settled = settled || named[id]
			}
			if settled {
				continue
			}
			if len(matches) > 1 {
				for _, id := range matches {
					allowed, _, _, err := utils.CanAccessScopeTarget(ctx, user, id, requireWrite)
					if utils.DatabaseUnavailable(err) {
						return lookupFailed(policy.NameField, err)
					}
					if err != nil || !allowed {
						utils.WriteError(w, http.StatusConflict, "target_ambiguous",
							"More than one target has this "+policy.NameField+", and you cannot use all of them. Send scope_target_id to say which one you mean.")
						return false
					}
				}
			}
			for _, id := range matches {
				add(id)
			}
		}
	}

	if withoutTarget && !allowWithoutTarget(w, user) {
		return false
	}
	if len(targetIDs) == 0 && !withoutTarget && !policy.TargetOptional {
		if unknown != "" {
			utils.WriteError(w, http.StatusNotFound, "not_found", "This "+unknown+" does not exist. It may have been deleted.")
			return false
		}
		utils.WriteError(w, http.StatusBadRequest, "target_required", "Say which target this is for. Send its scope_target_id.")
		return false
	}
	for _, id := range targetIDs {
		if !enforceTargetAccess(ctx, w, r, user, id, requireWrite) {
			return false
		}
	}
	return true
}

// authAndRBACMiddleware enforces fail-closed authentication, CSRF protection, scoped Bearer token
// boundaries, Admin-only controls, and per-scope-target collaboration ACLs on every registered route.
func authAndRBACMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodOptions {
			next.ServeHTTP(w, r)
			return
		}

		route := mux.CurrentRoute(r)
		if route == nil {
			utils.WriteError(w, http.StatusNotFound, "not_found", "Route not found")
			return
		}
		template, err := route.GetPathTemplate()
		if err != nil {
			utils.WriteError(w, http.StatusForbidden, "unclassified_route", "Route policy could not be determined")
			return
		}

		policy, ok := LookupRoutePolicy(template, r.Method)
		if !ok {
			log.Printf("[SECURITY] Fail-closed: blocked unclassified route %s %s", r.Method, template)
			utils.WriteError(w, http.StatusForbidden, "unclassified_route", "Route is not authorized by RBAC policy")
			return
		}

		if policy.Kind == PolicyPublic {
			next.ServeHTTP(w, r)
			return
		}

		// Authenticate session cookie or Bearer token.
		user := utils.AuthUserFromContext(r.Context())
		if user == nil {
			var authErr error
			user, authErr = utils.AuthenticateRequest(r.Context(), r)
			if errors.Is(authErr, utils.ErrDatabaseUnavailable) {
				log.Printf("[ERROR] Sign-in check for %s %s: %v", r.Method, template, authErr)
				utils.WriteDatabaseUnavailable(w)
				return
			}
			if authErr != nil || user == nil {
				utils.WriteError(w, http.StatusUnauthorized, "unauthorized", "Authentication required")
				return
			}
		}

		if policy.SessionOnly && user.AuthMethod != "session" {
			utils.WriteError(w, http.StatusForbidden, "session_required", "A token cannot do this. Sign in with your browser instead.")
			return
		}

		// Verify CSRF on mutating cookie-authenticated browser requests (including legacy mutating GETs).
		if err := utils.VerifyCSRFWithWrite(r, user, policy.Write); err != nil {
			utils.WriteError(w, http.StatusForbidden, "csrf_failed", err.Error())
			return
		}

		// Enforce scoped Bearer token capabilities.
		writeReq := isWriteMethod(r.Method, policy.Write)
		if user.AuthMethod == "token" {
			scopeWrite := writeReq && !policy.ReadScope
			switch user.TokenClientType {
			case "extension":
				if policy.ExtScope == "" || !utils.HasTokenScope(user, policy.ExtScope) {
					utils.WriteError(w, http.StatusForbidden, "insufficient_scope", "Extension token is not permitted on this endpoint")
					return
				}
			case "mcp":
				if policy.Kind == PolicyAdmin {
					if !user.IsAdmin() || !utils.HasTokenScope(user, "mcp:secrets") {
						utils.WriteError(w, http.StatusForbidden, "insufficient_scope", "MCP token requires admin role and mcp:secrets scope")
						return
					}
				} else if scopeWrite {
					if !utils.HasTokenScope(user, "mcp:hunt") {
						utils.WriteError(w, http.StatusForbidden, "insufficient_scope", "MCP token requires mcp:hunt scope for write/scan actions")
						return
					}
				} else if !utils.HasTokenScope(user, "mcp:read") {
					utils.WriteError(w, http.StatusForbidden, "insufficient_scope", "MCP token requires mcp:read scope")
					return
				}
			default:
				if scopeWrite && !utils.HasTokenScope(user, "api:write") {
					utils.WriteError(w, http.StatusForbidden, "insufficient_scope", "API token requires api:write scope")
					return
				}
				if !scopeWrite && !utils.HasTokenScope(user, "api:read") {
					utils.WriteError(w, http.StatusForbidden, "insufficient_scope", "API token requires api:read scope")
					return
				}
			}
		}

		// Enforce Role & Target ACL.
		ctx := utils.WithAuthUser(r.Context(), user)
		r = r.WithContext(ctx)

		switch policy.Kind {
		case PolicyAuth:
			next.ServeHTTP(w, r)
			return

		case PolicyAdmin:
			if !user.IsAdmin() {
				utils.WriteError(w, http.StatusForbidden, "admin_required", "Admin role is required for this endpoint")
				return
			}
			next.ServeHTTP(w, r)
			return

		case PolicyTargetParam:
			targetID := mux.Vars(r)[policy.ParamName]
			if !enforceTargetAccess(ctx, w, r, user, targetID, writeReq) {
				return
			}
			next.ServeHTTP(w, r)
			return

		case PolicyTargetBody:
			if !authorizeBodyTargets(ctx, w, r, user, policy, writeReq) {
				return
			}
			next.ServeHTTP(w, r)
			return

		case PolicyChildResource:
			resID := mux.Vars(r)[policy.ParamName]
			if resID != "" && dbPool != nil {
				targetID, cerr := utils.ResolveChildScopeTargetID(ctx, policy.Child, resID)
				if cerr == nil && targetID != "" {
					if !enforceTargetAccess(ctx, w, r, user, targetID, writeReq) {
						return
					}
				} else if cerr == nil {
					if !allowWithoutTarget(w, user) {
						return
					}
				} else if !errors.Is(cerr, pgx.ErrNoRows) {
					log.Printf("[WARN] RBAC child lookup failed (%s=%s): %v", policy.Child.Table, resID, cerr)
					utils.WriteTargetLookupFailed(w, cerr)
					return
				}
			}
			next.ServeHTTP(w, r)
			return

		case PolicyToolScan:
			vars := mux.Vars(r)
			tool := strings.TrimSpace(vars["tool"])
			anyKind := strings.EqualFold(tool, "any") && !writeReq // "any" is a read-only wildcard
			var kind utils.ScanKind
			if !anyKind {
				k, ok := utils.ScanKindByKey(tool)
				if !ok { // checked before the database, so an unknown key never reaches a handler
					utils.WriteError(w, http.StatusBadRequest, "unknown_tool", unknownScanToolMessage(tool, writeReq))
					return
				}
				kind = k
			}
			if dbPool != nil {
				var targetID string
				var cerr error
				if anyKind {
					targetID, cerr = utils.ResolveAnyScanTargetID(ctx, vars["scan_id"])
				} else {
					targetID, cerr = utils.ResolveScanTargetID(ctx, kind, vars["scan_id"])
				}
				switch {
				case cerr == nil && targetID != "":
					if !enforceTargetAccess(ctx, w, r, user, targetID, writeReq) {
						return
					}
				case cerr == nil:
					if !allowWithoutTarget(w, user) {
						return
					}
				case errors.Is(cerr, pgx.ErrNoRows):
					// no such run: the handler answers 404
				default:
					log.Printf("[WARN] RBAC tool scan lookup failed (%s=%s): %v", tool, vars["scan_id"], cerr)
					utils.WriteTargetLookupFailed(w, cerr)
					return
				}
			}
			next.ServeHTTP(w, r)
			return

		case PolicyReplayFlow:
			flowID := mux.Vars(r)["flow_id"]
			if flowID != "" && dbPool != nil {
				if sessionID, _, _, derr := utils.DecodeFlowID(flowID); derr == nil && sessionID != "" {
					targetID, cerr := utils.ResolveChildScopeTargetID(ctx, utils.ChildTargetLookup{Table: "manual_crawl_sessions", IDColumn: "id"}, sessionID)
					if cerr == nil && targetID != "" {
						if !enforceTargetAccess(ctx, w, r, user, targetID, writeReq) {
							return
						}
					} else if cerr == nil {
						if !allowWithoutTarget(w, user) {
							return
						}
					} else if !errors.Is(cerr, pgx.ErrNoRows) {
						log.Printf("[WARN] RBAC replay flow lookup failed (%s): %v", flowID, cerr)
						utils.WriteTargetLookupFailed(w, cerr)
						return
					}
				}
			}
			next.ServeHTTP(w, r)
			return
		}

		utils.WriteError(w, http.StatusForbidden, "unclassified_route", "Access denied")
	})
}

// allowWithoutTarget decides access to a record that exists but has no scope target. Nobody owns it, so
// only an admin may open or change it.
func allowWithoutTarget(w http.ResponseWriter, user *utils.AuthUser) bool {
	if user.IsAdmin() {
		return true
	}
	utils.WriteError(w, http.StatusForbidden, "target_access_denied", "Only an admin can open a run that has no scope target")
	return false
}

func unknownScanToolMessage(tool string, writeReq bool) string {
	msg := fmt.Sprintf("Unknown scan tool %q. Known tools: %s.", tool, strings.Join(utils.ScanKindKeys(), ", "))
	if !writeReq {
		msg += ` Use "any" to search every tool's runs.`
	}
	return msg
}

func enforceTargetAccess(ctx context.Context, w http.ResponseWriter, r *http.Request, user *utils.AuthUser, targetID string, requireWrite bool) bool {
	if strings.TrimSpace(targetID) == "" || dbPool == nil {
		return true
	}
	allowed, _, adminOverride, err := utils.CanAccessScopeTarget(ctx, user, targetID, requireWrite)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			// Let the downstream handler return its canonical 404 or empty result without leaking ACL existence.
			return true
		}
		log.Printf("[WARN] Target ACL check error for %s: %v", targetID, err)
		utils.WriteTargetLookupFailed(w, err)
		return false
	}
	if !allowed {
		utils.WriteError(w, http.StatusForbidden, "target_access_denied", "You do not have permission to access this scope target")
		return false
	}
	if adminOverride && requireWrite {
		utils.RecordSecurityAudit(ctx, user.ID, "admin_override_target_write", "scope_target", targetID, utils.ClientIPFromRequest(r), map[string]interface{}{
			"method": r.Method,
			"path":   r.URL.Path,
		})
	}
	return true
}
