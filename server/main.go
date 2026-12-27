package main

import (
	"context"
	"database/sql"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"math"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"ars0n-framework-v2-server/utils"

	"github.com/google/uuid"
	"github.com/gorilla/mux"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

var (
	dbPool       *pgxpool.Pool
	shuttingDown atomic.Bool
	// appVersion and appCommit may be overridden via -ldflags at build time.
	appVersion = "2.0.0-rc.1"
	appCommit  = "dev"
)

// The vendored bug bounty knowledge base, 27 markdown files and 1.4 MB, carried inside the binary so
// the api container needs no volume for it. The directive lives here rather than next to the
// handlers in utils/knowledgeBase.go because an embed pattern may not contain "..", so a package in
// server/utils can only embed what is underneath server/utils. Deleting or moving
// server/knowledge-base breaks this build, which is the point: the alternative failure is a corpus
// that quietly stops being served.
//
//go:embed knowledge-base
var knowledgeBaseFiles embed.FS

// Embedded in-app documentation (225+ pages, contents.json, _data/errors.json, images/).
//
//go:embed docs docs/_data/errors.json
var docsFiles embed.FS

func min(a, b int) int {
	return int(math.Min(float64(a), float64(b)))
}

func main() {
	if len(os.Args) > 1 {
		os.Exit(runCommand(os.Args[1:], os.Stdout, os.Stderr))
	}

	connStr := os.Getenv("DATABASE_URL")
	if connStr == "" {
		log.Fatal("Environment variable DATABASE_URL is not set")
	}

	// The auto-scan orchestrator lives in utils, which cannot import main, so the one step whose
	// handlers are in main is registered through a hook before anything can start a session.
	registerAutoScanHooks()

	// Size the shared pool explicitly. pgxpool's default MaxConns is max(4, NumCPU) (~8), far too small
	// once a fleet of agents drives the API: every MCP tool call hits the goal gate (an extra /goals
	// read), so a few dozen tight-looping agents can exhaust the pool and stall unrelated routes.
	// MCP_DB_MAX_CONNS overrides; default 50. Keep it below Postgres max_connections (raised in step in
	// docker-compose.yml) or widening the pool just moves the wall to "too many clients".
	poolCfg, cfgErr := pgxpool.ParseConfig(connStr)
	if cfgErr != nil {
		log.Fatalf("Invalid DATABASE_URL: %v", cfgErr)
	}
	maxConns := 50
	if v := os.Getenv("MCP_DB_MAX_CONNS"); v != "" {
		if n, perr := strconv.Atoi(v); perr == nil && n > 0 {
			maxConns = n
		}
	}
	poolCfg.MaxConns = int32(maxConns)
	poolCfg.MinConns = 4
	if poolCfg.MinConns > poolCfg.MaxConns {
		poolCfg.MinConns = poolCfg.MaxConns
	}
	poolCfg.MaxConnLifetime = 30 * time.Minute
	poolCfg.MaxConnIdleTime = 10 * time.Minute
	poolCfg.HealthCheckPeriod = 30 * time.Second
	poolCfg.ConnConfig.ConnectTimeout = 10 * time.Second
	if poolCfg.ConnConfig.RuntimeParams == nil {
		poolCfg.ConnConfig.RuntimeParams = map[string]string{}
	}
	poolCfg.ConnConfig.RuntimeParams["idle_in_transaction_session_timeout"] = "60000"
	log.Printf("Postgres pool configured: MaxConns=%d MinConns=%d (override MaxConns with MCP_DB_MAX_CONNS)", poolCfg.MaxConns, poolCfg.MinConns)

	var err error
	for i := 0; i < 10; i++ {
		dbPool, err = pgxpool.NewWithConfig(context.Background(), poolCfg)
		if err == nil {
			err = dbPool.Ping(context.Background())
		}
		if err == nil {
			fmt.Println("Connected to the database successfully!")
			break
		}
		log.Printf("Failed to connect to the database: %v. Retrying in 5 seconds...", err)
		time.Sleep(5 * time.Second)
	}
	if err != nil {
		log.Fatalf("Could not connect to the database: %v", err)
	}
	utils.InitDB(dbPool)
	defer dbPool.Close()

	createTables()

	if err := utils.InitMasterKEK(); err != nil {
		if utils.IsPublicMode() {
			log.Fatalf("[SECURITY] Master KEK initialization failed: %v", err)
		}
		// Everything but the saved secrets works without a key, and an admin reads in the app what to do.
		log.Printf("[SECURITY] Saved secrets cannot be read and new ones cannot be saved: %v", err)
	} else {
		utils.LogUnreadableSecrets(context.Background())
	}
	if err := utils.ValidatePublicModeSecurityPosture(connStr); err != nil {
		log.Fatalf("[SECURITY] Startup blocked by public-mode security posture check: %v", err)
	}
	if err := utils.InitAuthBootstrap(context.Background()); err != nil {
		log.Printf("[WARN] Auth bootstrap initialization warning: %v", err)
	}

	// Pick up any auto scan the previous process was running. Must come after createTables, whose
	// sweep clears the scan rows belonging to whichever step was mid-flight.
	utils.ResumeInterruptedAutoScans()

	// Finish the endpoint_key migration for anyone upgrading. Adding the column was not enough:
	// ON CONFLICT cannot match a NULL key, so the first Consolidate after the upgrade inserted a
	// second copy of the whole corpus and orphaned the first. Idempotent, soft-delete only, and it
	// merges operator-owned state onto the surviving row before retiring a duplicate.
	utils.BackfillEndpointKeys()

	// Root lifecycle context cancelled on SIGINT/SIGTERM so background loops and HTTP draining
	// shut down cleanly when the container stops.
	appCtx, stopSignals := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stopSignals()

	// Unattended session-token renewal. Ticks every minute but only ever acts on a token the operator
	// has opted in (auto_refresh) whose flow is a pure replay and which is near expiry, so with nothing
	// opted in it is a no-op. Started here, after the DB is up, because it queries session_tokens.
	utils.StartSessionAutoRefreshLoopWithContext(appCtx, time.Minute)

	// Durable headless session keepers. The sweep reconciles each enabled keeper's desired state onto
	// the shared temp_data volume, stores the bearers the keeper container harvests, and folds the
	// keeper's self-reported health back into the row. A no-op when no keeper rows exist. See
	// sessionKeeper.go.
	utils.StartSessionKeeperLoopWithContext(appCtx, 15*time.Second)

	// Periodic database retention & orphan blob GC (manual_crawl_body_blobs, aged triage_bodies,
	// terminal endpoint_validation_queue rows, and aged discovery tool stdout/stderr).
	utils.StartDatabaseRetentionLoop(appCtx, 10*time.Minute, 24*time.Hour)

	// Hand the embedded knowledge base to the handlers, rooted so their paths start at methodology/
	// rather than at knowledge-base/. Logged with a count because a zero means the embed stopped
	// matching and every /knowledge-base route is about to answer 503, which is worth one line here
	// rather than a mystery in the reader modal. Non-fatal: the corpus is reading material, and losing
	// it should not cost the API.
	if kbFS, err := fs.Sub(knowledgeBaseFiles, "knowledge-base"); err != nil {
		log.Printf("[KNOWLEDGE-BASE] Embedded corpus could not be rooted, reader routes will 503: %v", err)
	} else {
		log.Printf("[KNOWLEDGE-BASE] %d documents embedded", utils.SetKnowledgeBaseFS(kbFS))
	}
	if dFS, err := fs.Sub(docsFiles, "docs"); err != nil {
		log.Printf("[DOCS] Embedded docs could not be rooted, docs routes will 503: %v", err)
	} else {
		log.Printf("[DOCS] %d documentation pages embedded", utils.SetDocsFS(dFS, appVersion))
	}

	r := buildRouter()

	// Configured HTTP server with Slowloris protection (ReadHeaderTimeout + MaxHeaderBytes) and
	// idle connection bounds, without a short global WriteTimeout that would cut off large streaming
	// .rs0n exports.
	srv := &http.Server{
		Addr:              ":8443",
		Handler:           r,
		ReadHeaderTimeout: 15 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    1 << 20,
	}

	errCh := make(chan error, 1)
	go func() {
		log.Println("API server started on :8443")
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
		close(errCh)
	}()

	select {
	case err := <-errCh:
		if err != nil {
			log.Fatalf("API server listen error: %v", err)
		}
	case <-appCtx.Done():
		shuttingDown.Store(true)
		log.Println("Shutdown signal received; draining in-flight HTTP requests (15s timeout)...")
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		if err := srv.Shutdown(shutdownCtx); err != nil {
			log.Printf("[WARN] Graceful HTTP shutdown error: %v", err)
		}
		log.Println("API server stopped cleanly")
	}
}

func buildRouter() *mux.Router {
	r := mux.NewRouter()

	// Apply strict CORS first (handles OPTIONS preflight), then fail-closed Auth & RBAC on every route,
	// then ScanStartMiddleware to record who started each scan and its placement.
	r.Use(corsMiddleware)
	r.Use(authAndRBACMiddleware)
	r.Use(utils.ScanStartMiddleware)

	// --- Authentication, Passkeys, MFA, Invites, Scoped Tokens, Admin & Collaboration RBAC ---
	r.HandleFunc("/auth/status", utils.HandleAuthStatus).Methods("GET", "OPTIONS")
	r.HandleFunc("/auth/setup", utils.HandleAuthSetup).Methods("POST", "OPTIONS")
	r.HandleFunc("/auth/login", utils.HandleAuthLogin).Methods("POST", "OPTIONS")
	r.HandleFunc("/auth/logout", utils.HandleAuthLogout).Methods("POST", "OPTIONS")
	r.HandleFunc("/auth/accept-invite", utils.HandleAcceptInvite).Methods("POST", "OPTIONS")
	r.HandleFunc("/auth/sessions", utils.HandleListAuthSessions).Methods("GET", "OPTIONS")
	r.HandleFunc("/auth/sessions/{id}", utils.HandleRevokeAuthSession).Methods("DELETE", "OPTIONS")
	r.HandleFunc("/auth/password", utils.HandleChangePassword).Methods("POST", "OPTIONS")
	r.HandleFunc("/auth/mfa/enroll", utils.HandleMFAEnroll).Methods("POST", "OPTIONS")
	r.HandleFunc("/auth/mfa/verify", utils.HandleMFAVerify).Methods("POST", "OPTIONS")
	r.HandleFunc("/auth/mfa/recovery-codes", utils.HandleMFARegenerateRecovery).Methods("POST", "OPTIONS")
	r.HandleFunc("/auth/tokens", utils.HandleListAPITokens).Methods("GET", "OPTIONS")
	r.HandleFunc("/auth/tokens", utils.HandleCreateAPIToken).Methods("POST", "OPTIONS")
	r.HandleFunc("/auth/tokens/{id}", utils.HandleRevokeAPIToken).Methods("DELETE", "OPTIONS")
	r.HandleFunc("/auth/extension/pair-code", utils.HandleCreateExtensionPairCode).Methods("POST", "OPTIONS")
	r.HandleFunc("/auth/extension/exchange", utils.HandleExchangeExtensionPairCode).Methods("POST", "OPTIONS")
	r.HandleFunc("/auth/webauthn/register/begin", utils.HandleWebAuthnRegisterBegin).Methods("POST", "OPTIONS")
	r.HandleFunc("/auth/webauthn/register/finish", utils.HandleWebAuthnRegisterFinish).Methods("POST", "OPTIONS")
	r.HandleFunc("/auth/webauthn/login/begin", utils.HandleWebAuthnLoginBegin).Methods("POST", "OPTIONS")
	r.HandleFunc("/auth/webauthn/login/finish", utils.HandleWebAuthnLoginFinish).Methods("POST", "OPTIONS")
	r.HandleFunc("/auth/webauthn/credentials", utils.HandleListWebAuthnCredentials).Methods("GET", "OPTIONS")
	r.HandleFunc("/auth/webauthn/credentials/{id}", utils.HandleDeleteWebAuthnCredential).Methods("DELETE", "OPTIONS")
	r.HandleFunc("/user/preferences", utils.HandleGetUserPreferences).Methods("GET", "OPTIONS")
	r.HandleFunc("/user/preferences", utils.HandleUpdateUserPreferences).Methods("PUT", "OPTIONS")
	r.HandleFunc("/users/collaborators", utils.HandleListWorkspaceUsers).Methods("GET", "OPTIONS")
	r.HandleFunc("/admin/users", utils.HandleAdminListUsers).Methods("GET", "OPTIONS")
	r.HandleFunc("/admin/users/{id}", utils.HandleAdminUpdateUser).Methods("PATCH", "OPTIONS")
	r.HandleFunc("/admin/users/{id}/reset-password", utils.HandleAdminResetPassword).Methods("POST", "OPTIONS")
	r.HandleFunc("/admin/users/{id}/reset-two-factor", utils.HandleAdminResetTwoFactor).Methods("POST", "OPTIONS")
	r.HandleFunc("/admin/invites", utils.HandleAdminListInvites).Methods("GET", "OPTIONS")
	r.HandleFunc("/admin/invites", utils.HandleAdminCreateInvite).Methods("POST", "OPTIONS")
	r.HandleFunc("/admin/invites/{id}", utils.HandleAdminDeleteInvite).Methods("DELETE", "OPTIONS")
	r.HandleFunc("/admin/audit-log", utils.HandleAdminAuditLog).Methods("GET", "OPTIONS")

	// Define routes
	r.HandleFunc("/scopetarget/add", utils.CreateScopeTarget).Methods("POST", "OPTIONS")
	r.HandleFunc("/scopetarget/read", utils.ReadScopeTarget).Methods("GET", "OPTIONS")
	r.HandleFunc("/scopetarget/delete/{id}", utils.DeleteScopeTarget).Methods("DELETE", "OPTIONS")
	r.HandleFunc("/scopetarget/{id}/activate", utils.ActivateScopeTarget).Methods("POST", "OPTIONS")
	r.HandleFunc("/scopetarget/{id}/data", utils.HandleGetScopeTargetData).Methods("GET", "OPTIONS")
	r.HandleFunc("/scopetarget/{id}/children", utils.HandleGetScopeTargetChildren).Methods("GET", "OPTIONS")
	r.HandleFunc("/scopetarget/{id}/children", utils.HandleCreateScopeTargetChildren).Methods("POST", "OPTIONS")
	r.HandleFunc("/scopetarget/{id}/workflow", utils.HandleSetScopeTargetWorkflow).Methods("PUT", "OPTIONS")
	r.HandleFunc("/workflows", utils.HandleListCustomWorkflows).Methods("GET", "OPTIONS")
	r.HandleFunc("/workflows", utils.HandleCreateCustomWorkflow).Methods("POST", "OPTIONS")
	r.HandleFunc("/workflows/{id}", utils.HandleUpdateCustomWorkflow).Methods("PUT", "OPTIONS")
	r.HandleFunc("/workflows/{id}", utils.HandleDeleteCustomWorkflow).Methods("DELETE", "OPTIONS")
	r.HandleFunc("/scopetarget/{id}/access", utils.HandleGetScopeTargetAccess).Methods("GET", "OPTIONS")
	r.HandleFunc("/scopetarget/{id}/access", utils.HandleUpdateScopeTargetAccess).Methods("PUT", "OPTIONS")
	r.HandleFunc("/scopetarget/{id}/members", utils.HandleUpsertScopeTargetMember).Methods("POST", "OPTIONS")
	r.HandleFunc("/scopetarget/{id}/members/{user_id}", utils.HandleDeleteScopeTargetMember).Methods("DELETE", "OPTIONS")
	r.HandleFunc("/scopetarget/{id}/scans/amass", utils.GetAmassScansForScopeTarget).Methods("GET", "OPTIONS")
	r.HandleFunc("/amass/run", utils.RunAmassScan).Methods("POST", "OPTIONS")
	r.HandleFunc("/amass/{scanID}", utils.GetAmassScanStatus).Methods("GET", "OPTIONS")
	r.HandleFunc("/amass/{scan_id}/dns", utils.GetDNSRecords).Methods("GET", "OPTIONS")
	r.HandleFunc("/amass/{scan_id}/ip", utils.GetIPs).Methods("GET", "OPTIONS")
	r.HandleFunc("/amass/{scan_id}/subdomain", utils.GetSubdomains).Methods("GET", "OPTIONS")
	r.HandleFunc("/amass/{scan_id}/cloud", utils.GetCloudDomains).Methods("GET", "OPTIONS")
	r.HandleFunc("/amass/{scan_id}/sp", utils.GetServiceProviders).Methods("GET", "OPTIONS")
	r.HandleFunc("/amass/{scan_id}/asn", utils.GetASNs).Methods("GET", "OPTIONS")
	r.HandleFunc("/amass/{scan_id}/subnet", utils.GetSubnets).Methods("GET", "OPTIONS")
	r.HandleFunc("/amass-intel/run", utils.RunAmassIntelScan).Methods("POST", "OPTIONS")
	r.HandleFunc("/amass-intel/{scanID}", utils.GetAmassIntelScanStatus).Methods("GET", "OPTIONS")
	r.HandleFunc("/scopetarget/{id}/scans/amass-intel", utils.GetAmassIntelScansForScopeTarget).Methods("GET", "OPTIONS")
	r.HandleFunc("/amass-intel/{scan_id}/networks", utils.GetIntelNetworkRanges).Methods("GET", "OPTIONS")
	r.HandleFunc("/amass-intel/{scan_id}/asn", utils.GetIntelASNData).Methods("GET", "OPTIONS")
	r.HandleFunc("/amass-intel/network-range/{id}", utils.DeleteIntelNetworkRange).Methods("DELETE", "OPTIONS")
	r.HandleFunc("/amass-intel/scan/{scan_id}/network-ranges", utils.DeleteAllIntelNetworkRanges).Methods("DELETE", "OPTIONS")
	r.HandleFunc("/httpx/run", utils.RunHttpxScan).Methods("POST", "OPTIONS")
	r.HandleFunc("/httpx/{scanID}", utils.GetHttpxScanStatus).Methods("GET", "OPTIONS")
	r.HandleFunc("/scopetarget/{id}/scans/httpx", utils.GetHttpxScansForScopeTarget).Methods("GET", "OPTIONS")
	r.HandleFunc("/scopetarget/{id}/scans", utils.GetAllScansForScopeTarget).Methods("GET", "OPTIONS")
	r.HandleFunc("/gau/run", utils.RunGauScan).Methods("POST", "OPTIONS")
	r.HandleFunc("/gau/{scanID}", utils.GetGauScanStatus).Methods("GET", "OPTIONS")
	r.HandleFunc("/scopetarget/{id}/scans/gau", utils.GetGauScansForScopeTarget).Methods("GET", "OPTIONS")
	r.HandleFunc("/sublist3r/run", utils.RunSublist3rScan).Methods("POST", "OPTIONS")
	r.HandleFunc("/sublist3r/{scan_id}", utils.GetSublist3rScanStatus).Methods("GET", "OPTIONS")
	r.HandleFunc("/scopetarget/{id}/scans/sublist3r", utils.GetSublist3rScansForScopeTarget).Methods("GET", "OPTIONS")
	r.HandleFunc("/assetfinder/run", utils.RunAssetfinderScan).Methods("POST", "OPTIONS")
	r.HandleFunc("/assetfinder/{scan_id}", utils.GetAssetfinderScanStatus).Methods("GET", "OPTIONS")
	r.HandleFunc("/scopetarget/{id}/scans/assetfinder", utils.GetAssetfinderScansForScopeTarget).Methods("GET", "OPTIONS")
	r.HandleFunc("/ctl/run", utils.RunCTLScan).Methods("POST", "OPTIONS")
	r.HandleFunc("/ctl/{scan_id}", utils.GetCTLScanStatus).Methods("GET", "OPTIONS")
	r.HandleFunc("/scopetarget/{id}/scans/ctl", utils.GetCTLScansForScopeTarget).Methods("GET", "OPTIONS")
	r.HandleFunc("/ctl-company/run", utils.RunCTLCompanyScan).Methods("POST", "OPTIONS")
	r.HandleFunc("/ctl-company/{scan_id}", utils.GetCTLCompanyScanStatus).Methods("GET", "OPTIONS")
	r.HandleFunc("/scopetarget/{id}/scans/ctl-company", utils.GetCTLCompanyScansForScopeTarget).Methods("GET", "OPTIONS")
	r.HandleFunc("/cloud-enum/run", utils.RunCloudEnumScan).Methods("POST", "OPTIONS")
	r.HandleFunc("/cloud-enum/{scan_id}", utils.GetCloudEnumScanStatus).Methods("GET", "OPTIONS")
	r.HandleFunc("/scopetarget/{id}/scans/cloud-enum", utils.GetCloudEnumScansForScopeTarget).Methods("GET", "OPTIONS")
	r.HandleFunc("/metabigor-company/run", utils.RunMetabigorCompanyScan).Methods("POST", "OPTIONS")
	r.HandleFunc("/metabigor-company/{scan_id}", utils.GetMetabigorCompanyScanStatus).Methods("GET", "OPTIONS")
	r.HandleFunc("/scopetarget/{id}/scans/metabigor-company", utils.GetMetabigorCompanyScansForScopeTarget).Methods("GET", "OPTIONS")
	r.HandleFunc("/metabigor-company/{scan_id}/networks", utils.GetMetabigorNetworkRanges).Methods("GET", "OPTIONS")
	r.HandleFunc("/metabigor/network-range/{id}", utils.DeleteMetabigorNetworkRange).Methods("DELETE", "OPTIONS")
	r.HandleFunc("/metabigor/scan/{scan_id}/network-ranges", utils.DeleteAllMetabigorNetworkRanges).Methods("DELETE", "OPTIONS")
	r.HandleFunc("/metabigor-company/{scan_id}/asn", utils.GetMetabigorASNData).Methods("GET", "OPTIONS")
	r.HandleFunc("/metabigor-netd/run", utils.RunMetabigorNetdScan).Methods("POST", "OPTIONS")
	r.HandleFunc("/metabigor-asn/run", utils.RunMetabigorASNScan).Methods("POST", "OPTIONS")
	r.HandleFunc("/metabigor-ip/run", utils.RunMetabigorIPIntelligence).Methods("POST", "OPTIONS")
	r.HandleFunc("/metabigor-ip/{scan_id}/intelligence", utils.GetMetabigorIPIntelligence).Methods("GET", "OPTIONS")
	r.HandleFunc("/subfinder/run", utils.RunSubfinderScan).Methods("POST", "OPTIONS")
	r.HandleFunc("/subfinder/{scan_id}", utils.GetSubfinderScanStatus).Methods("GET", "OPTIONS")
	r.HandleFunc("/scopetarget/{id}/scans/subfinder", utils.GetSubfinderScansForScopeTarget).Methods("GET", "OPTIONS")
	r.HandleFunc("/consolidate-subdomains/{id}", utils.HandleConsolidateSubdomains).Methods("POST", "GET", "OPTIONS")
	r.HandleFunc("/consolidated-subdomains/{id}", utils.GetConsolidatedSubdomains).Methods("GET", "OPTIONS")
	// Stop any registered scan kind (POST /scans/{tool}/{scan_id}/cancel), read one run's Activity
	// state (GET /scans/{tool}/{scan_id}/state), or delete a finished discovery scan row.
	r.HandleFunc("/scans/{tool}/{scan_id}/cancel", utils.CancelScanHandler).Methods("POST", "OPTIONS")
	r.HandleFunc("/scans/{tool}/{scan_id}/state", utils.GetScanRunState).Methods("GET", "OPTIONS")
	r.HandleFunc("/scans/{tool}/{scan_id}", utils.DeleteDiscoveryScan).Methods("DELETE", "OPTIONS")
	// Cross-target running and recently finished jobs for the Activity drawer and toolbar count.
	r.HandleFunc("/activity", utils.GetActivity).Methods("GET", "OPTIONS")
	r.HandleFunc("/activity/history", utils.GetActivityHistory).Methods("GET", "OPTIONS")
	r.HandleFunc("/assistant/events", utils.GetAssistantEvents).Methods("GET", "OPTIONS")
	r.HandleFunc("/assistant/events", utils.RecordAssistantEvent).Methods("POST", "OPTIONS")
	// Every target's metrics in one response, with the per-type column definitions alongside them.
	r.HandleFunc("/scope-target-metrics", utils.GetScopeTargetMetrics).Methods("GET", "OPTIONS")
	// Per-target and global Turn off tool preferences (2.12).
	r.HandleFunc("/tool-preferences/{scope_target_id}", utils.GetToolPreferences).Methods("GET", "OPTIONS")
	r.HandleFunc("/tool-preferences/{scope_target_id}", utils.SetToolPreference).Methods("POST", "OPTIONS")

	// Attack vectors: one request carrying user-controlled input the application processes.
	r.HandleFunc("/attack-vectors/{scope_target_id}/consolidate", utils.ConsolidateAttackVectors).Methods("POST", "OPTIONS")
	// Does the payload come back? The step ADJACENT to Consolidate, never inside it: Consolidate
	// sends zero HTTP requests and stays that way, so the vector list can be built against a target
	// nobody has been cleared to touch yet. Same Consolidate -> Validate shape the endpoint workflow
	// uses. Registered here, above the bare /attack-vectors/{scope_target_id}, or the literal
	// reflection-probe segment is swallowed by the {scope_target_id} pattern.
	// StartInvestigateHandler and not StartReflectionProbeHandler: the button is three passes now.
	// Passive reflection, then active reflection, then the triage classifiers, chained so the two
	// runners never send to the same host at once. The reflection probe itself is unchanged and is
	// still what this route starts first, so the existing status and results routes below keep
	// describing exactly what they always described.
	r.HandleFunc("/attack-vectors/{scope_target_id}/reflection-probe", utils.StartInvestigateHandler).Methods("POST", "OPTIONS")
	r.HandleFunc("/attack-vectors/{scope_target_id}/reflection-probe/cancel", utils.CancelReflectionProbeHandler).Methods("POST", "OPTIONS")
	r.HandleFunc("/attack-vectors/{scope_target_id}/reflection-probe/status", utils.GetReflectionProbeStatus).Methods("GET", "OPTIONS")
	r.HandleFunc("/attack-vectors/{scope_target_id}/reflection-probe/results", utils.GetReflectionProbeResults).Methods("GET", "OPTIONS")
	// Which endpoints the Investigate run is aimed at. PER TARGET, unlike the per-tool
	// /{category}/{id}/{tool}/selection registered below, because Investigate is the triage layer
	// that decides where the per-tool scanners are later pointed rather than one more scanner.
	// Same store, same sparse contract, distinguished by the tool column; see the long comment in
	// utils/vectorSelection.go for how the two coexist. Registered above the bare
	// /attack-vectors/{scope_target_id} for the usual reason: otherwise the literal segment is
	// swallowed by the {scope_target_id} pattern and every call 404s.
	r.HandleFunc("/attack-vectors/{scope_target_id}/selection", utils.GetTargetVectorSelection).Methods("GET", "OPTIONS")
	r.HandleFunc("/attack-vectors/{scope_target_id}/selection", utils.SetTargetVectorSelection).Methods("POST", "OPTIONS")
	// Pointers: the evidence bus. Several sources in, one ranked "spend an hour here" list out,
	// always with the coverage that says how much was never examined. Same placement rule as the
	// reflection routes above, and the detail route is registered first so the literal segment is
	// not swallowed.
	r.HandleFunc("/attack-vectors/{scope_target_id}/pointers/{pointer_id}", utils.GetAttackVectorPointerDetail).Methods("GET", "OPTIONS")
	r.HandleFunc("/attack-vectors/{scope_target_id}/pointers", utils.GetAttackVectorPointers).Methods("GET", "OPTIONS")
	// The methodology an experienced hunter would bring, as data. Read by the client AND by the MCP
	// server, so an AI driving the framework gets the same ordering and the same warnings a human
	// gets from the Help Me Learn modals instead of only a list of tool names.
	r.HandleFunc("/methodology", utils.GetMethodology).Methods("GET", "OPTIONS")
	r.HandleFunc("/attack-vector-model", utils.GetAttackVectorModel).Methods("GET", "OPTIONS")
	r.HandleFunc("/tool-guidance", utils.GetToolGuidance).Methods("GET", "OPTIONS")
	r.HandleFunc("/methodology/{scope_target_id}/advice", utils.GetTargetAdvice).Methods("GET", "OPTIONS")
	r.HandleFunc("/methodology/{step}", utils.GetMethodology).Methods("GET", "OPTIONS")
	// The vendored knowledge base: hunting methodology, a checklist, and the accepted and rejected
	// report corpora, embedded in this binary. Same arrangement and the same reason as the routes
	// above, one source for the client reader and the MCP browse/read/search tools. /search and /file
	// are literal segments so they are registered before nothing else can swallow them, and reads are
	// capped at 20000 characters unless full=true, because one of these documents is 607 KB.
	r.HandleFunc("/knowledge-base", utils.GetKnowledgeBaseTree).Methods("GET", "OPTIONS")
	r.HandleFunc("/knowledge-base/search", utils.SearchKnowledgeBase).Methods("GET", "OPTIONS")
	r.HandleFunc("/knowledge-base/file", utils.GetKnowledgeFile).Methods("GET", "OPTIONS")
	r.HandleFunc("/docs", utils.GetDocsIndex).Methods("GET", "OPTIONS")
	r.HandleFunc("/docs/file", utils.GetDocsFile).Methods("GET", "OPTIONS")
	r.HandleFunc("/docs/search", utils.SearchDocs).Methods("GET", "OPTIONS")
	r.HandleFunc("/docs/image", utils.GetDocsImage).Methods("GET", "OPTIONS")
	r.HandleFunc("/attack-vectors/{scope_target_id}/summary", utils.GetAttackVectorSummary).Methods("GET", "OPTIONS")
	// Above the bare /attack-vectors/{scope_target_id} below, or the literal segment is swallowed by
	// the {scope_target_id} pattern, exactly as the comment on the category loop warns.
	r.HandleFunc("/attack-vectors/{scope_target_id}/coverage", utils.GetAttackVectorCoverage).Methods("GET", "OPTIONS")
	r.HandleFunc("/attack-vectors/{scope_target_id}/completeness", utils.GetFeatureCompleteness).Methods("GET", "OPTIONS")
	r.HandleFunc("/attack-vectors/item/{id}/request", utils.GetAttackVectorRequest).Methods("GET", "OPTIONS")
	r.HandleFunc("/attack-vectors/item/{id}/notes", utils.SetAttackVectorNotes).Methods("PUT", "OPTIONS")
	r.HandleFunc("/attack-vectors/item/{id}", utils.UpdateAttackVector).Methods("PUT", "OPTIONS")
	r.HandleFunc("/attack-vectors/item/{id}", utils.DeleteAttackVector).Methods("DELETE", "OPTIONS")
	r.HandleFunc("/attack-vectors/{scope_target_id}", utils.GetAttackVectors).Methods("GET", "OPTIONS")
	r.HandleFunc("/attack-vectors/{scope_target_id}", utils.CreateAttackVector).Methods("POST", "OPTIONS")

	// Investigate triage settings: which attack classes run, how hard, how fast, and the operator's
	// own payloads. One document per target, stored in vector_tool_settings like every other scanner
	// config, and PUT as a whole because the form that writes it has just shown every field.
	r.HandleFunc("/triage/{scope_target_id}/settings", utils.GetTriageSettings).Methods("GET", "OPTIONS")
	r.HandleFunc("/triage/{scope_target_id}/settings", utils.SaveTriageSettings).Methods("PUT", "OPTIONS")
	// The triage run itself. The Investigate button reaches it through the reflection-probe route
	// above; these four are for starting it on its own after a settings change, for watching it,
	// and for reading what it concluded. Registered longest-literal first so /run/cancel and
	// /run/status are not swallowed by /run.
	r.HandleFunc("/triage/{scope_target_id}/run/cancel", utils.CancelTriageRunHandler).Methods("POST", "OPTIONS")
	r.HandleFunc("/triage/{scope_target_id}/run/status", utils.GetTriageRunStatus).Methods("GET", "OPTIONS")
	r.HandleFunc("/triage/{scope_target_id}/run/verdicts", utils.GetTriageRunVerdicts).Methods("GET", "OPTIONS")
	// The response a verdict points into, and the span it cites resolved against those bytes. Both
	// are ordered before /run so the literal segments win, same rule as the settings routes above.
	// Without these two lines the bodies are stored and unreachable, which is the shape this whole
	// piece of work exists to end: evidence at an offset into something nobody can read.
	r.HandleFunc("/triage/{scope_target_id}/run/response", utils.GetTriageRunResponse).Methods("GET", "OPTIONS")
	r.HandleFunc("/triage/{scope_target_id}/run/evidence", utils.GetTriageRunEvidence).Methods("GET", "OPTIONS")
	r.HandleFunc("/triage/{scope_target_id}/run", utils.StartTriageRunHandler).Methods("POST", "OPTIONS")

	// The vector-testing sections: XSS, SQL injection, and the ten to come. One handler set,
	// registered once per section, so a new section is a prefix here rather than a second copy of the
	// settings store, the runner and the API.
	//
	// /{category}/tools and /{category}/finding/... go FIRST, or "tools" and "finding" are swallowed
	// by the {scope_target_id} pattern and every one of those calls 404s against a target that does
	// not exist.
	for _, category := range []string{"xss", "sqli", "cmdi", "redirect-ssrf", "lfi", "cache", "smuggling", "access-bypass", "graphql", "sensitive-leak", "exposed-git", "misc"} {
		prefix := "/" + category
		r.HandleFunc(prefix+"/tools", utils.GetVectorTools(category)).Methods("GET", "OPTIONS")
		r.HandleFunc(prefix+"/{scope_target_id}/section-settings", utils.GetVectorSectionSettings(category)).Methods("GET", "OPTIONS")
		r.HandleFunc(prefix+"/{scope_target_id}/section-settings", utils.SaveVectorSectionSettings(category)).Methods("POST", "OPTIONS")
		r.HandleFunc(prefix+"/finding/{id}/triage", utils.SetVectorFindingTriage).Methods("POST", "OPTIONS")
		r.HandleFunc(prefix+"/{scope_target_id}/{tool}/settings", utils.GetVectorSettings).Methods("GET", "OPTIONS")
		r.HandleFunc(prefix+"/{scope_target_id}/{tool}/settings", utils.SaveVectorSettings).Methods("POST", "OPTIONS")
		// Which vectors this tool runs against. Registered alongside settings because it is the same
		// kind of per-tool configuration, and it uses the same {tool} segment so a section gets it
		// for free rather than needing a route per scanner.
		r.HandleFunc(prefix+"/{scope_target_id}/{tool}/selection", utils.GetVectorSelection).Methods("GET", "OPTIONS")
		r.HandleFunc(prefix+"/{scope_target_id}/{tool}/selection", utils.SetVectorSelection).Methods("POST", "OPTIONS")
		r.HandleFunc(prefix+"/{scope_target_id}/{tool}/scan", utils.RunVectorScan).Methods("POST", "OPTIONS")
		r.HandleFunc(prefix+"/{scope_target_id}/{tool}/cancel", utils.CancelVectorScan).Methods("POST", "OPTIONS")
		r.HandleFunc(prefix+"/{scope_target_id}/{tool}/status", utils.GetVectorScanStatus).Methods("GET", "OPTIONS")
		r.HandleFunc(prefix+"/{scope_target_id}/{tool}/runs", utils.GetVectorScanRuns(category)).Methods("GET", "OPTIONS")
		r.HandleFunc(prefix+"/{scope_target_id}/{tool}/results", utils.GetVectorResults(category)).Methods("GET", "OPTIONS")
		// Full stdout for ONE exec, fetched on demand. The results payload carries only trace summaries
		// because a single sqlmap run can print megabytes, and pulling all of them on every poll of the
		// results modal would make the diagnostic feature the reason the UI is slow.
		r.HandleFunc(prefix+"/trace/{id}", utils.GetVectorTrace).Methods("GET", "OPTIONS")
	}

	// Discovery scan output. The vector scanners already have this at /{category}/trace/{id}; these are
	// the same read for the 37 discovery scan tables, which store command, stdout, stderr and error per
	// run and had no route that returned any of them. LinkFinder failed four times against a live
	// target with the usage message and the wrong argv both already in its row, and neither was
	// reachable. See server/utils/toolOutputAPI.go. Read-only: nothing here runs or re-runs a tool.
	// The Wildcard workflow's tool configuration. ONE store and ONE option vocabulary, served here
	// and rendered by both the Settings screen and the MCP wildcard tool, so neither carries its own
	// copy and neither can drift from the other. See server/utils/wildcardOptions.go.
	r.HandleFunc("/wildcard-tools", utils.GetWildcardTools).Methods("GET", "OPTIONS")
	r.HandleFunc("/wildcard-tools/{scope_target_id}/settings", utils.GetAllWildcardSettings).Methods("GET", "OPTIONS")
	r.HandleFunc("/wildcard-tools/{scope_target_id}/{tool}/settings", utils.GetWildcardSettings).Methods("GET", "OPTIONS")
	r.HandleFunc("/wildcard-tools/{scope_target_id}/{tool}/settings", utils.SaveWildcardSettings).Methods("POST", "OPTIONS")

	// The Company workflow's tool configuration. Same shape and same design as /wildcard-tools above:
	// ONE store and ONE option vocabulary, rendered by both the Settings screen and the MCP company
	// tool, so neither carries its own copy and neither can drift.
	//
	// nuclei is IN this registry but its settings live in wildcard_tool_settings, because one nuclei
	// runner serves both workflows and loads by scope_target_id alone without reading the target's
	// type. The handlers route it there automatically; there is no separate endpoint and there must
	// not be one, or the two workflows would disagree about the same runner.
	r.HandleFunc("/company-tools", utils.GetCompanyTools).Methods("GET", "OPTIONS")
	r.HandleFunc("/company-tools/{scope_target_id}/settings", utils.GetAllCompanySettings).Methods("GET", "OPTIONS")
	r.HandleFunc("/company-tools/{scope_target_id}/{tool}/settings", utils.GetCompanySettings).Methods("GET", "OPTIONS")
	r.HandleFunc("/company-tools/{scope_target_id}/{tool}/settings", utils.SaveCompanySettings).Methods("POST", "OPTIONS")

	r.HandleFunc("/tool-output/tools", utils.ListDiscoveryToolOutputSources).Methods("GET", "OPTIONS")
	r.HandleFunc("/tool-output/runs/{scope_target_id}", utils.ListDiscoveryToolRuns).Methods("GET", "OPTIONS")
	r.HandleFunc("/tool-output/run/{tool}/{scan_id}", utils.GetDiscoveryToolOutput).Methods("GET", "OPTIONS")

	// Four sections take a hand-picked endpoint list rather than the attack vector table, and they all
	// share one picker component. That picker asks for /{category}/{id}/candidate-endpoints, so the
	// route has to exist under EVERY category it is mounted on: registered under one of them, the
	// other three answer 404 and the picker renders "could not load targets" with no way to choose
	// anything, which reads as a target that has no endpoints rather than a missing route.
	for _, category := range []string{"graphql", "sensitive-leak", "exposed-git", "access-bypass"} {
		r.HandleFunc("/"+category+"/{scope_target_id}/candidate-endpoints",
			utils.GraphQLCandidateEndpoints).Methods("GET", "OPTIONS")
	}

	// The endpoints that ALREADY answered 401 or 403, which are the interesting ones for a bypass.
	r.HandleFunc("/access-bypass/{scope_target_id}/denied-endpoints", utils.DeniedEndpoints).Methods("GET", "OPTIONS")
	// Endpoints marked as GraphQL on one tool but not this one, so an operator can see what a tool is
	// about to skip, plus the detection button that offers a candidate without committing it.
	r.HandleFunc("/graphql/{scope_target_id}/known-endpoints", utils.GraphQLKnownEndpoints).Methods("GET", "OPTIONS")
	r.HandleFunc("/graphql/detect-endpoints", utils.DetectGraphQLEndpoints).Methods("POST", "OPTIONS")
	// The handover from discovery to exploitation: where snallygaster already found a .git.
	r.HandleFunc("/exposed-git/{scope_target_id}/git-endpoints", utils.GitCandidateEndpoints).Methods("GET", "OPTIONS")

	// The Miscellaneous tools each take a different kind of target, so each needs its own list.
	// Upload_Bypass is given the requests an operator marked as file uploads, because only a person
	// can say which request uploads a file. jwt_tool needs no picking at all: a token is recognisable
	// on sight, so the framework finds them and this endpoint explains what it found.
	r.HandleFunc("/misc/{scope_target_id}/upload-candidates", utils.GetUploadCandidates).Methods("GET", "OPTIONS")
	r.HandleFunc("/misc/{scope_target_id}/found-jwts", utils.GetFoundJWTs).Methods("GET", "OPTIONS")

	r.HandleFunc("/consolidate-company-domains/{id}", utils.HandleConsolidateCompanyDomains).Methods("POST", "GET", "OPTIONS")
	r.HandleFunc("/consolidated-company-domains/{id}", utils.GetConsolidatedCompanyDomains).Methods("GET", "OPTIONS")
	r.HandleFunc("/consolidate-network-ranges/{id}", utils.HandleConsolidateNetworkRanges).Methods("POST", "GET", "OPTIONS")
	r.HandleFunc("/consolidated-network-ranges/{id}", utils.GetConsolidatedNetworkRanges).Methods("GET", "OPTIONS")
	r.HandleFunc("/consolidate-attack-surface/{scope_target_id}", utils.ConsolidateAttackSurface).Methods("POST", "OPTIONS")
	r.HandleFunc("/investigate-fqdns/{scope_target_id}", utils.InvestigateFQDNs).Methods("POST", "OPTIONS")
	r.HandleFunc("/investigate-fqdns/{scope_target_id}", utils.GetFQDNInvestigation).Methods("GET", "OPTIONS")
	r.HandleFunc("/attack-surface-asset-counts/{scope_target_id}", utils.GetAttackSurfaceAssetCounts).Methods("GET", "OPTIONS")
	r.HandleFunc("/attack-surface-assets/{scope_target_id}", utils.GetAttackSurfaceAssets).Methods("GET", "OPTIONS")
	r.HandleFunc("/attack-surface-assets/add", utils.AddAttackSurfaceAsset).Methods("POST", "OPTIONS")
	r.HandleFunc("/attack-surface-assets/{asset_id}", utils.DeleteAttackSurfaceAsset).Methods("DELETE", "OPTIONS")
	r.HandleFunc("/shuffledns/run", utils.RunShuffleDNSScan).Methods("POST", "OPTIONS")
	r.HandleFunc("/shuffledns/{scan_id}", utils.GetShuffleDNSScanStatus).Methods("GET", "OPTIONS")
	r.HandleFunc("/scopetarget/{id}/scans/shuffledns", utils.GetShuffleDNSScansForScopeTarget).Methods("GET", "OPTIONS")
	r.HandleFunc("/cewl/run", utils.RunCeWLScan).Methods("POST", "OPTIONS")
	r.HandleFunc("/cewl/{scan_id}", utils.GetCeWLScanStatus).Methods("GET", "OPTIONS")
	r.HandleFunc("/scopetarget/{id}/scans/cewl", utils.GetCeWLScansForScopeTarget).Methods("GET", "OPTIONS")
	r.HandleFunc("/cewl-urls/run", utils.RunCeWLScansForUrls).Methods("POST", "OPTIONS")
	r.HandleFunc("/cewl-wordlist/run", utils.RunShuffleDNSWithWordlist).Methods("POST", "OPTIONS")
	r.HandleFunc("/cewl-wordlist/{scan_id}", utils.GetShuffleDNSScanStatus).Methods("GET", "OPTIONS")
	r.HandleFunc("/api/scope-targets/{id}/shufflednscustom-scans", utils.GetShuffleDNSCustomScansForScopeTarget).Methods("GET", "OPTIONS")
	r.HandleFunc("/gospider/run", utils.RunGoSpiderScan).Methods("POST", "OPTIONS")
	r.HandleFunc("/gospider/{scan_id}", utils.GetGoSpiderScanStatus).Methods("GET", "OPTIONS")
	r.HandleFunc("/scopetarget/{id}/scans/gospider", utils.GetGoSpiderScansForScopeTarget).Methods("GET", "OPTIONS")
	r.HandleFunc("/subdomainizer/run", utils.RunSubdomainizerScan).Methods("POST", "OPTIONS")
	r.HandleFunc("/subdomainizer/{scan_id}", utils.GetSubdomainizerScanStatus).Methods("GET", "OPTIONS")
	r.HandleFunc("/scopetarget/{id}/scans/subdomainizer", utils.GetSubdomainizerScansForScopeTarget).Methods("GET", "OPTIONS")
	r.HandleFunc("/scopetarget/{id}/nuclei-screenshot/run", utils.RunNucleiScreenshotScan).Methods("POST", "OPTIONS")
	r.HandleFunc("/scopetarget/{id}/scans/nuclei-screenshot", utils.GetNucleiScreenshotScansForScopeTarget).Methods("GET", "OPTIONS")
	r.HandleFunc("/nuclei-screenshot/run", utils.RunNucleiScreenshotScan).Methods("POST", "OPTIONS")
	r.HandleFunc("/nuclei-screenshot/{scan_id}", utils.GetNucleiScreenshotScanStatus).Methods("GET", "OPTIONS")
	r.HandleFunc("/api/scope-targets/{id}/target-urls", utils.GetTargetURLsForScopeTarget).Methods("GET", "OPTIONS")
	r.HandleFunc("/metadata/run", utils.RunMetaDataScan).Methods("POST", "OPTIONS")
	r.HandleFunc("/metadata/{scan_id}", utils.GetMetaDataScanStatus).Methods("GET", "OPTIONS")
	r.HandleFunc("/metadata/{scan_id}/cancel", utils.CancelMetaDataScan).Methods("POST", "OPTIONS")
	r.HandleFunc("/scopetarget/{id}/scans/metadata", utils.GetMetaDataScansForScopeTarget).Methods("GET", "OPTIONS")
	r.HandleFunc("/metadata/run-company", utils.RunCompanyMetaDataScan).Methods("POST", "OPTIONS")
	r.HandleFunc("/ip-port-scan/{scan_id}/metadata-scans", utils.GetCompanyMetaDataScansForIPPortScan).Methods("GET", "OPTIONS")
	r.HandleFunc("/ip-port-scan/{scan_id}/metadata-results", utils.GetCompanyMetaDataResults).Methods("GET", "OPTIONS")
	r.HandleFunc("/investigate/run", utils.RunInvestigateScan).Methods("POST", "OPTIONS")
	r.HandleFunc("/investigate/{scan_id}", utils.GetInvestigateScanStatus).Methods("GET", "OPTIONS")
	r.HandleFunc("/scopetarget/{id}/scans/investigate", utils.GetInvestigateScansForScopeTarget).Methods("GET", "OPTIONS")
	r.HandleFunc("/api/target-urls/{id}/roi-score", utils.UpdateTargetURLROIScore).Methods("PUT", "OPTIONS")
	r.HandleFunc("/api/target-urls/{id}", utils.DeleteTargetURL).Methods("DELETE", "OPTIONS")
	r.HandleFunc("/api/target-urls/{id}/screenshot", utils.GetTargetURLScreenshot).Methods("GET", "OPTIONS")
	r.HandleFunc("/api/target-urls/{id}", utils.GetTargetURLByID).Methods("GET", "OPTIONS")
	r.HandleFunc("/user/settings", getUserSettings).Methods("GET", "OPTIONS")
	r.HandleFunc("/user/settings", updateUserSettings).Methods("POST", "OPTIONS")
	r.HandleFunc("/api/export-data", utils.HandleExportData).Methods("POST", "OPTIONS")
	r.HandleFunc("/api/database-export", utils.HandleDatabaseExport).Methods("POST", "OPTIONS")
	r.HandleFunc("/api/database-import", utils.HandleDatabaseImport).Methods("POST", "OPTIONS")
	r.HandleFunc("/api/database-import-url", utils.HandleDatabaseImportURL).Methods("POST", "OPTIONS")
	r.HandleFunc("/api/database-import-base64", utils.HandleDatabaseImportBase64).Methods("POST", "OPTIONS")
	r.HandleFunc("/api/debug-export-file", utils.DebugExportFile).Methods("POST", "OPTIONS")
	r.HandleFunc("/api/scope-targets-for-export", utils.GetScopeTargetsForExport).Methods("GET", "OPTIONS")
	r.HandleFunc("/api/auto-scan-state/{target_id}", getAutoScanState).Methods("GET", "OPTIONS")
	r.HandleFunc("/api/auto-scan-state/{target_id}", updateAutoScanState).Methods("POST", "OPTIONS")
	r.HandleFunc("/api/auto-scan-config", getAutoScanConfig).Methods("GET", "OPTIONS")
	r.HandleFunc("/api/auto-scan-config", updateAutoScanConfig).Methods("POST", "OPTIONS")
	r.HandleFunc("/api/auto-scan/session/start", startAutoScanSession).Methods("POST", "OPTIONS")
	r.HandleFunc("/api/auto-scan/session/{id}", getAutoScanSession).Methods("GET", "OPTIONS")
	r.HandleFunc("/api/auto-scan/sessions", listAutoScanSessions).Methods("GET", "OPTIONS")
	r.HandleFunc("/api/auto-scan/session/{id}/cancel", cancelAutoScanSession).Methods("POST", "OPTIONS")
	r.HandleFunc("/api/auto-scan/session/{id}/final-stats", updateAutoScanSessionFinalStats).Methods("POST", "OPTIONS")
	r.HandleFunc("/api/google-dorking-domains", createGoogleDorkingDomain).Methods("POST", "OPTIONS")
	r.HandleFunc("/api/google-dorking-domains/{target_id}", getGoogleDorkingDomains).Methods("GET", "OPTIONS")
	r.HandleFunc("/api/google-dorking-domains/{domain_id}", deleteGoogleDorkingDomain).Methods("DELETE", "OPTIONS")
	r.HandleFunc("/api/reverse-whois-domains", createReverseWhoisDomain).Methods("POST", "OPTIONS")
	r.HandleFunc("/api/reverse-whois-domains/{target_id}", getReverseWhoisDomains).Methods("GET", "OPTIONS")
	r.HandleFunc("/api/reverse-whois-domains/{domain_id}", deleteReverseWhoisDomain).Methods("DELETE", "OPTIONS")
	r.HandleFunc("/api/api-keys", getAPIKeys).Methods("GET", "OPTIONS")
	r.HandleFunc("/api/api-keys", createAPIKey).Methods("POST", "OPTIONS")
	r.HandleFunc("/api/api-keys/status", utils.GetAPIKeyStatus).Methods("GET", "OPTIONS")
	r.HandleFunc("/api/api-keys/{id}", updateAPIKey).Methods("PUT", "OPTIONS")
	r.HandleFunc("/api/api-keys/{id}", deleteAPIKey).Methods("DELETE", "OPTIONS")
	r.HandleFunc("/api/api-keys/{id}/select", utils.SelectAPIKey).Methods("PUT", "OPTIONS")
	r.HandleFunc("/api/hackerone/test-key", utils.TestHackerOneAPIKey).Methods("POST", "OPTIONS")
	r.HandleFunc("/api/hackerone/program", utils.GetHackerOneProgram).Methods("GET", "OPTIONS")
	r.HandleFunc("/api/hackerone/programs", utils.ListHackerOnePrograms).Methods("GET", "OPTIONS")

	// MCP Server config & health routes (browser calls /api/mcp-config* which nginx strips to /mcp-config*)
	r.HandleFunc("/mcp-config", getMcpConfig).Methods("GET", "OPTIONS")
	r.HandleFunc("/mcp-config", updateMcpConfig).Methods("POST", "OPTIONS")
	r.HandleFunc("/mcp-config/health", getMcpHealth).Methods("GET", "OPTIONS")
	r.HandleFunc("/api/mcp-config", getMcpConfig).Methods("GET", "OPTIONS")
	r.HandleFunc("/api/mcp-config", updateMcpConfig).Methods("POST", "OPTIONS")
	r.HandleFunc("/api/mcp-config/health", getMcpHealth).Methods("GET", "OPTIONS")

	// Global Out-of-Band (OOB) & Webhook config routes (rs0n.io, Webhook.site, Interactsh, Custom).
	// Browser reaches these via nginx /api/oob-webhook* (nginx strips /api); MCP reaches /oob-webhook* directly.
	r.HandleFunc("/oob-webhook", utils.GetOOBWebhookSettings).Methods("GET", "OPTIONS")
	r.HandleFunc("/oob-webhook", utils.SaveOOBWebhookSettings).Methods("POST", "OPTIONS")
	r.HandleFunc("/oob-webhook/test", utils.TestOOBWebhook).Methods("POST", "OPTIONS")
	r.HandleFunc("/oob-webhook/rs0n/sync", utils.SyncRs0nWebhookCollector).Methods("POST", "OPTIONS")
	r.HandleFunc("/oob-webhook/rs0n/create", utils.CreateRs0nWebhookCollector).Methods("POST", "OPTIONS")

	// AI API Keys routes
	r.HandleFunc("/encryption-status", utils.HandleEncryptionStatus).Methods("GET", "OPTIONS")
	r.HandleFunc("/api/ai-api-keys", getAiAPIKeys).Methods("GET", "OPTIONS")
	r.HandleFunc("/api/ai-api-keys", createAiAPIKey).Methods("POST", "OPTIONS")
	r.HandleFunc("/api/ai-api-keys/{id}", updateAiAPIKey).Methods("PUT", "OPTIONS")
	r.HandleFunc("/api/ai-api-keys/{id}", deleteAiAPIKey).Methods("DELETE", "OPTIONS")
	r.HandleFunc("/securitytrails-company/run", utils.RunSecurityTrailsCompanyScan).Methods("POST", "OPTIONS")
	r.HandleFunc("/securitytrails-company/status/{scan_id}", utils.GetSecurityTrailsCompanyScanStatus).Methods("GET", "OPTIONS")
	r.HandleFunc("/scopetarget/{id}/scans/securitytrails-company", utils.GetSecurityTrailsCompanyScansForScopeTarget).Methods("GET", "OPTIONS")
	r.HandleFunc("/censys-company/run", utils.RunCensysCompanyScan).Methods("POST", "OPTIONS")
	r.HandleFunc("/censys-company/status/{scan_id}", utils.GetCensysCompanyScanStatus).Methods("GET", "OPTIONS")
	r.HandleFunc("/scopetarget/{id}/scans/censys-company", utils.GetCensysCompanyScansForScopeTarget).Methods("GET", "OPTIONS")
	r.HandleFunc("/shodan-company/run", utils.RunShodanCompanyScan).Methods("POST", "OPTIONS")
	r.HandleFunc("/shodan-company/status/{scan_id}", utils.GetShodanCompanyScanStatus).Methods("GET", "OPTIONS")
	r.HandleFunc("/scopetarget/{id}/scans/shodan-company", utils.GetShodanCompanyScansForScopeTarget).Methods("GET", "OPTIONS")

	// GitHub Recon routes
	r.HandleFunc("/github-recon/run", utils.RunGitHubReconScan).Methods("POST", "OPTIONS")
	r.HandleFunc("/github-recon/status/{scan_id}", utils.GetGitHubReconScanStatus).Methods("GET", "OPTIONS")
	r.HandleFunc("/scopetarget/{id}/scans/github-recon", utils.GetGitHubReconScansForScopeTarget).Methods("GET", "OPTIONS")

	// IP/Port scan routes
	r.HandleFunc("/ip-port-scan/run", utils.RunIPPortScan).Methods("POST", "OPTIONS")
	r.HandleFunc("/ip-port-scan/status/{scan_id}", utils.GetIPPortScanStatus).Methods("GET", "OPTIONS")
	r.HandleFunc("/scopetarget/{id}/scans/ip-port", utils.GetIPPortScansForScopeTarget).Methods("GET", "OPTIONS")
	r.HandleFunc("/ip-port-scan/{scan_id}/live-web-servers", utils.GetLiveWebServers).Methods("GET", "OPTIONS")
	r.HandleFunc("/ip-port-scan/{scan_id}/discovered-ips", utils.GetDiscoveredIPs).Methods("GET", "OPTIONS")

	// Company domain management routes
	r.HandleFunc("/api/company-domains/{scope_target_id}/{tool}", getCompanyDomainsByTool).Methods("GET", "OPTIONS")
	r.HandleFunc("/api/company-domains/{scope_target_id}/{tool}/all", deleteAllCompanyDomainsFromTool).Methods("DELETE", "OPTIONS")
	r.HandleFunc("/api/company-domains/{scope_target_id}/{tool}/{domain}", deleteCompanyDomainFromTool).Methods("DELETE", "OPTIONS")

	// Amass Enum configuration routes
	r.HandleFunc("/amass-enum-config/{scope_target_id}", getAmassEnumConfig).Methods("GET", "OPTIONS")
	r.HandleFunc("/amass-enum-config/{scope_target_id}", saveAmassEnumConfig).Methods("POST", "OPTIONS")

	// Amass Enum Company scan routes
	r.HandleFunc("/amass-enum-company/run/{scope_target_id}", utils.RunAmassEnumCompanyScan).Methods("POST", "OPTIONS")
	r.HandleFunc("/amass-enum-company/status/{scan_id}", utils.GetAmassEnumCompanyScanStatus).Methods("GET", "OPTIONS")
	r.HandleFunc("/scopetarget/{id}/scans/amass-enum-company", utils.GetAmassEnumCompanyScansForScopeTarget).Methods("GET", "OPTIONS")
	r.HandleFunc("/amass-enum-company/{scan_id}/cloud-domains", utils.GetAmassEnumCloudDomains).Methods("GET", "OPTIONS")
	r.HandleFunc("/amass-enum-company/{scan_id}/raw-results", utils.GetAmassEnumRawResults).Methods("GET", "OPTIONS")

	// Amass Intel configuration routes
	r.HandleFunc("/amass-intel-config/{scope_target_id}", getAmassIntelConfig).Methods("GET", "OPTIONS")
	r.HandleFunc("/amass-intel-config/{scope_target_id}", saveAmassIntelConfig).Methods("POST", "OPTIONS")

	// DNSx configuration routes
	r.HandleFunc("/dnsx-config/{scope_target_id}", getDNSxConfig).Methods("GET", "OPTIONS")
	r.HandleFunc("/dnsx-config/{scope_target_id}", saveDNSxConfig).Methods("POST", "OPTIONS")

	// Cloud Enum configuration routes
	r.HandleFunc("/cloud-enum-config/{scope_target_id}", getCloudEnumConfig).Methods("GET", "OPTIONS")
	r.HandleFunc("/cloud-enum-config/{scope_target_id}", saveCloudEnumConfig).Methods("POST", "OPTIONS")
	r.HandleFunc("/api/build-wordlist/{scope_target_id}/{type}", buildWordlistFromDomains).Methods("POST", "OPTIONS")

	// DNSx Company scan routes
	r.HandleFunc("/dnsx-company/run/{scope_target_id}", utils.RunDNSxCompanyScan).Methods("POST", "OPTIONS")
	r.HandleFunc("/dnsx-company/status/{scan_id}", utils.GetDNSxCompanyScanStatus).Methods("GET", "OPTIONS")
	r.HandleFunc("/scopetarget/{id}/scans/dnsx-company", utils.GetDNSxCompanyScansForScopeTarget).Methods("GET", "OPTIONS")
	r.HandleFunc("/dnsx-company/{scan_id}/dns-records", utils.GetDNSxDNSRecords).Methods("GET", "OPTIONS")
	r.HandleFunc("/dnsx-company/{scan_id}/raw-results", utils.GetDNSxRawResults).Methods("GET", "OPTIONS")

	// Katana Company configuration routes
	r.HandleFunc("/katana-company-config/{scope_target_id}", getKatanaCompanyConfig).Methods("GET", "OPTIONS")
	r.HandleFunc("/katana-company-config/{scope_target_id}", saveKatanaCompanyConfig).Methods("POST", "OPTIONS")
	r.HandleFunc("/httpx-config/{scope_target_id}", getHttpxConfig).Methods("GET", "OPTIONS")
	r.HandleFunc("/httpx-config/{scope_target_id}", saveHttpxConfig).Methods("POST", "OPTIONS")
	r.HandleFunc("/nuclei-config/{scope_target_id}", getNucleiConfig).Methods("GET", "OPTIONS")
	r.HandleFunc("/nuclei-config/{scope_target_id}", saveNucleiConfig).Methods("POST", "OPTIONS")
	r.HandleFunc("/scopetarget/{id}/scans/nuclei", getNucleiScansForScopeTarget).Methods("GET", "OPTIONS")
	r.HandleFunc("/scopetarget/{id}/scans/nuclei/start", startNucleiScan).Methods("POST", "OPTIONS")
	r.HandleFunc("/nuclei-scan/{scan_id}/status", getNucleiScanStatus).Methods("GET", "OPTIONS")
	r.HandleFunc("/nuclei-templates", listNucleiTemplates).Methods("GET", "OPTIONS")
	r.HandleFunc("/scopetarget/{id}/wildcard-nuclei-targets", getWildcardNucleiTargets).Methods("GET", "OPTIONS")

	// Katana Company scan routes
	r.HandleFunc("/katana-company/run/{scope_target_id}", utils.RunKatanaCompanyScan).Methods("POST", "OPTIONS")
	r.HandleFunc("/katana-company/status/{scan_id}", utils.GetKatanaCompanyScanStatus).Methods("GET", "OPTIONS")
	r.HandleFunc("/scopetarget/{id}/scans/katana-company", utils.GetKatanaCompanyScansForScopeTarget).Methods("GET", "OPTIONS")

	// Katana Company scope target-based routes (all scans)
	r.HandleFunc("/katana-company/target/{scope_target_id}/cloud-assets", utils.GetKatanaCompanyCloudAssetsByTarget).Methods("GET", "OPTIONS")

	// Live web servers count route
	r.HandleFunc("/scope-target/{scope_target_id}/live-web-servers-count", getLiveWebServersCount).Methods("GET", "OPTIONS")

	// Burpsuite populate route
	r.HandleFunc("/burpsuite/populate", populateBurpsuite).Methods("POST", "OPTIONS")

	// API Populator route
	r.HandleFunc("/api-populator/process", processApiEndpoint).Methods("POST", "OPTIONS")

	// URL Workflow scan routes
	r.HandleFunc("/katana-url/run", utils.RunKatanaURLScan).Methods("POST", "OPTIONS")
	r.HandleFunc("/katana-url/status/{scan_id}", utils.GetKatanaURLScanStatus).Methods("GET", "OPTIONS")
	r.HandleFunc("/scopetarget/{id}/scans/katana-url", utils.GetKatanaURLScansForScopeTarget).Methods("GET", "OPTIONS")

	r.HandleFunc("/linkfinder-url/run", utils.RunLinkFinderURLScan).Methods("POST", "OPTIONS")
	r.HandleFunc("/linkfinder-url/status/{scan_id}", utils.GetLinkFinderURLScanStatus).Methods("GET", "OPTIONS")
	r.HandleFunc("/scopetarget/{id}/scans/linkfinder-url", utils.GetLinkFinderURLScansForScopeTarget).Methods("GET", "OPTIONS")

	r.HandleFunc("/waybackurls/run", utils.RunWaybackURLsScan).Methods("POST", "OPTIONS")
	r.HandleFunc("/waybackurls/status/{scan_id}", utils.GetWaybackURLsScanStatus).Methods("GET", "OPTIONS")
	r.HandleFunc("/scopetarget/{id}/scans/waybackurls", utils.GetWaybackURLsScansForScopeTarget).Methods("GET", "OPTIONS")

	r.HandleFunc("/gau-url/run", utils.RunGAUURLScan).Methods("POST", "OPTIONS")
	r.HandleFunc("/gau-url/status/{scan_id}", utils.GetGAUURLScanStatus).Methods("GET", "OPTIONS")
	r.HandleFunc("/scopetarget/{id}/scans/gau-url", utils.GetGAUURLScansForScopeTarget).Methods("GET", "OPTIONS")

	r.HandleFunc("/gospider-url/run", utils.RunGoSpiderURLScan).Methods("POST", "OPTIONS")
	r.HandleFunc("/gospider-url/status/{scan_id}", utils.GetGoSpiderURLScanStatus).Methods("GET", "OPTIONS")
	r.HandleFunc("/scopetarget/{id}/scans/gospider-url", utils.GetGoSpiderURLScansForScopeTarget).Methods("GET", "OPTIONS")

	r.HandleFunc("/discovered-endpoints/{scan_id}", utils.GetDiscoveredEndpoints).Methods("GET", "OPTIONS")
	// Cumulative per-tool endpoints, which is the quantity Consolidate ingests. The card metric
	// and the Results modal both read these so they cannot disagree with each other.
	r.HandleFunc("/tool-endpoint-counts/{scope_target_id}", utils.GetToolEndpointCounts).Methods("GET", "OPTIONS")
	r.HandleFunc("/tool-endpoints/{scope_target_id}/{tool}", utils.GetToolEndpoints).Methods("GET", "OPTIONS")

	r.HandleFunc("/ffuf-url/run", utils.RunFFUFURLScan).Methods("POST", "OPTIONS")
	r.HandleFunc("/ffuf-url/status/{scan_id}", utils.GetFFUFURLScanStatus).Methods("GET", "OPTIONS")
	r.HandleFunc("/scopetarget/{id}/scans/ffuf-url", utils.GetFFUFURLScansForScopeTarget).Methods("GET", "OPTIONS")

	r.HandleFunc("/waf-probe/run", utils.RunWAFProbeScan).Methods("POST", "OPTIONS")
	r.HandleFunc("/waf-probe/status/{scan_id}", utils.GetWAFProbeScanStatus).Methods("GET", "OPTIONS")
	r.HandleFunc("/scopetarget/{id}/scans/waf-probe", utils.GetWAFProbeScansForScopeTarget).Methods("GET", "OPTIONS")
	// Static paths must be registered before the {scope_target_id} pattern or they are shadowed.
	r.HandleFunc("/waf-probe/config-schema", utils.GetWAFProbeSchema).Methods("GET", "OPTIONS")
	r.HandleFunc("/waf-probe/trip-ledger", utils.GetWAFProbeTripLedger).Methods("GET", "OPTIONS")
	r.HandleFunc("/waf-probe/config/{scope_target_id}", utils.GetWAFProbeConfig).Methods("GET", "OPTIONS")
	r.HandleFunc("/waf-probe/config/{scope_target_id}", utils.SaveWAFProbeConfig).Methods("POST", "OPTIONS")
	r.HandleFunc("/waf-probe/dry-run/{scope_target_id}", utils.DryRunWAFProbe).Methods("POST", "OPTIONS")
	r.HandleFunc("/waf-probe/abort/{scan_id}", utils.AbortWAFProbeScan).Methods("POST", "OPTIONS")
	// Recommendations are read only. The probe measures, the operator decides. An earlier version
	// wrote these numbers into the tool configs automatically, and when a translation was wrong the
	// failure was invisible: the journal said applied, the tool ran unpaced.
	r.HandleFunc("/waf-probe/recommendations/{scope_target_id}", utils.GetWAFProbeRecommendations).Methods("GET", "OPTIONS")
	r.HandleFunc("/waf-probe/recommendations/{scope_target_id}/{scan_id}", utils.GetWAFProbeRecommendations).Methods("GET", "OPTIONS")

	r.HandleFunc("/ffuf-config/{scope_target_id}", utils.SaveFFUFConfig).Methods("POST", "OPTIONS")
	r.HandleFunc("/ffuf-config/{scope_target_id}", utils.GetFFUFConfig).Methods("GET", "OPTIONS")
	r.HandleFunc("/ffuf-wordlists/upload", utils.UploadFFUFWordlist).Methods("POST", "OPTIONS")
	r.HandleFunc("/ffuf-wordlists", utils.GetFFUFWordlists).Methods("GET", "OPTIONS")
	r.HandleFunc("/ffuf-wordlists/{wordlist_id}", utils.DeleteFFUFWordlist).Methods("DELETE", "OPTIONS")

	r.HandleFunc("/arjun/run", utils.RunArjunScan).Methods("POST", "OPTIONS")
	r.HandleFunc("/arjun/status/{scan_id}", utils.GetArjunScanStatus).Methods("GET", "OPTIONS")
	r.HandleFunc("/scopetarget/{id}/scans/arjun", utils.GetArjunScansForScopeTarget).Methods("GET", "OPTIONS")
	r.HandleFunc("/arjun/results/{scan_id}", utils.GetArjunScanResults).Methods("GET", "OPTIONS")
	r.HandleFunc("/arjun-config/{scope_target_id}", utils.SaveArjunConfig).Methods("POST", "OPTIONS")
	r.HandleFunc("/arjun-config/{scope_target_id}", utils.GetArjunConfig).Methods("GET", "OPTIONS")

	// URL-workflow crawler configs. These are what let the Target Behaviour Probe's measured rate
	// actually reach katana and gospider, which previously ran on hardcoded flags.
	r.HandleFunc("/katana-url-config/{scope_target_id}", utils.SaveKatanaURLConfig).Methods("POST", "OPTIONS")
	r.HandleFunc("/katana-url-config/{scope_target_id}", utils.GetKatanaURLConfig).Methods("GET", "OPTIONS")
	r.HandleFunc("/gospider-url-config/{scope_target_id}", utils.SaveGoSpiderURLConfig).Methods("POST", "OPTIONS")
	r.HandleFunc("/gospider-url-config/{scope_target_id}", utils.GetGoSpiderURLConfig).Methods("GET", "OPTIONS")
	r.HandleFunc("/waybackurls-url-config/{scope_target_id}", utils.SaveWaybackURLsURLConfig).Methods("POST", "OPTIONS")
	r.HandleFunc("/waybackurls-url-config/{scope_target_id}", utils.GetWaybackURLsURLConfig).Methods("GET", "OPTIONS")
	r.HandleFunc("/gau-url-config/{scope_target_id}", utils.SaveGAUURLConfig).Methods("POST", "OPTIONS")
	r.HandleFunc("/gau-url-config/{scope_target_id}", utils.GetGAUURLConfig).Methods("GET", "OPTIONS")
	// Backs the host picker in every Configure modal that has one: the two archive tools and the
	// two live crawlers. The /archive-hosts spelling is kept so an older client mid-deploy does
	// not 404 against a route that only changed name.
	r.HandleFunc("/scan-hosts/{tool}/{scope_target_id}", utils.GetScanHostCandidates).Methods("GET", "OPTIONS")
	r.HandleFunc("/archive-hosts/{tool}/{scope_target_id}", utils.GetScanHostCandidates).Methods("GET", "OPTIONS")
	// How much JavaScript LinkFinder will read versus how much exists, for the JS Files metric.
	r.HandleFunc("/linkfinder-js-files/{scope_target_id}", utils.GetLinkFinderJSFiles).Methods("GET", "OPTIONS")
	r.HandleFunc("/linkfinder-url-config/{scope_target_id}", utils.SaveLinkFinderURLConfig).Methods("POST", "OPTIONS")
	r.HandleFunc("/linkfinder-url-config/{scope_target_id}", utils.GetLinkFinderURLConfig).Methods("GET", "OPTIONS")

	r.HandleFunc("/x8/run", utils.RunX8Scan).Methods("POST", "OPTIONS")
	r.HandleFunc("/x8/status/{scan_id}", utils.GetX8ScanStatus).Methods("GET", "OPTIONS")
	r.HandleFunc("/scopetarget/{id}/scans/x8", utils.GetX8ScansForScopeTarget).Methods("GET", "OPTIONS")
	r.HandleFunc("/x8/results/{scan_id}", utils.GetX8ScanResults).Methods("GET", "OPTIONS")
	r.HandleFunc("/x8-config/{scope_target_id}", utils.SaveX8Config).Methods("POST", "OPTIONS")
	r.HandleFunc("/x8-config/{scope_target_id}", utils.GetX8Config).Methods("GET", "OPTIONS")

	r.HandleFunc("/application-questions/{scope_target_id}/answers", utils.GetApplicationQuestionsAnswers).Methods("GET", "OPTIONS")
	r.HandleFunc("/application-questions/{scope_target_id}/answers", utils.CreateApplicationQuestionAnswer).Methods("POST", "OPTIONS")
	r.HandleFunc("/application-questions/answers/{answer_id}", utils.UpdateApplicationQuestionAnswer).Methods("PUT", "OPTIONS")
	r.HandleFunc("/application-questions/answers/{answer_id}", utils.DeleteApplicationQuestionAnswer).Methods("DELETE", "OPTIONS")

	r.HandleFunc("/mechanisms/{scope_target_id}/examples", utils.GetMechanismsExamples).Methods("GET", "OPTIONS")
	r.HandleFunc("/mechanisms/{scope_target_id}/examples", utils.CreateMechanismExample).Methods("POST", "OPTIONS")
	r.HandleFunc("/mechanisms/examples/{example_id}", utils.UpdateMechanismExample).Methods("PUT", "OPTIONS")
	r.HandleFunc("/mechanisms/examples/{example_id}", utils.DeleteMechanismExample).Methods("DELETE", "OPTIONS")

	r.HandleFunc("/notable-objects/{scope_target_id}", utils.GetNotableObjects).Methods("GET", "OPTIONS")
	r.HandleFunc("/notable-objects/{scope_target_id}", utils.CreateNotableObject).Methods("POST", "OPTIONS")
	r.HandleFunc("/notable-objects/{object_id}", utils.UpdateNotableObject).Methods("PUT", "OPTIONS")
	r.HandleFunc("/notable-objects/{object_id}", utils.DeleteNotableObject).Methods("DELETE", "OPTIONS")

	r.HandleFunc("/security-controls/{scope_target_id}/notes", utils.GetSecurityControlsNotes).Methods("GET", "OPTIONS")
	r.HandleFunc("/security-controls/{scope_target_id}/notes", utils.CreateSecurityControlNote).Methods("POST", "OPTIONS")
	r.HandleFunc("/security-controls/notes/{note_id}", utils.UpdateSecurityControlNote).Methods("PUT", "OPTIONS")
	r.HandleFunc("/security-controls/notes/{note_id}", utils.DeleteSecurityControlNote).Methods("DELETE", "OPTIONS")

	// Auth Flows - document & replay register/login/mfa_otp/reset HTTP request/response flows.
	// Auth flow recording, driven by the browser extension.
	//
	// The literal paths are registered before the {recording_id} patterns because gorilla/mux
	// matches in declaration order: "/auth-recording/start" would otherwise be swallowed by
	// "/auth-recording/{recording_id}" and every start would look like a missing recording.
	r.HandleFunc("/auth-recording/start", utils.StartAuthRecording).Methods("POST", "OPTIONS")
	r.HandleFunc("/auth-recording/capture", utils.CaptureAuthRecordingRequests).Methods("POST", "OPTIONS")
	r.HandleFunc("/auth-recording/heartbeat", utils.HeartbeatAuthRecording).Methods("POST", "OPTIONS")
	r.HandleFunc("/auth-recording/stop", utils.StopAuthRecording).Methods("POST", "OPTIONS")
	r.HandleFunc("/auth-recording/target/{scope_target_id}", utils.GetAuthRecordingsForTarget).Methods("GET", "OPTIONS")
	r.HandleFunc("/auth-recording/active/{scope_target_id}", utils.GetActiveAuthRecording).Methods("GET", "OPTIONS")
	r.HandleFunc("/auth-recording/{recording_id}/requests", utils.GetAuthRecordingRequests).Methods("GET", "OPTIONS")
	r.HandleFunc("/auth-recording/{recording_id}/requests", utils.UpdateAuthRecordedRequests).Methods("PATCH", "OPTIONS")
	r.HandleFunc("/auth-recording/{recording_id}/import", utils.ImportAuthRecording).Methods("POST", "OPTIONS")
	r.HandleFunc("/auth-recording/{recording_id}", utils.DeleteAuthRecording).Methods("DELETE", "OPTIONS")

	// Session tokens. Same ordering rule: /session-tokens/target/... is a literal segment and has
	// to beat /session-tokens/{id}.
	r.HandleFunc("/session-tokens/target/{scope_target_id}", utils.GetSessionTokens).Methods("GET", "OPTIONS")
	r.HandleFunc("/session-tokens/target/{scope_target_id}", utils.CreateSessionToken).Methods("POST", "OPTIONS")
	r.HandleFunc("/session-tokens/target/{scope_target_id}/parse", utils.ParseSessionTokens).Methods("POST", "OPTIONS")
	// Promote the freshest OAuth token endpoint response in the corpus into durable access + refresh
	// rows (docs/OAUTH_REFRESH_DESIGN.md, Phase 2). A no-op on a BFF target that never exposes a token.
	r.HandleFunc("/session-tokens/target/{scope_target_id}/capture-oauth", utils.CaptureOAuthTokens).Methods("POST", "OPTIONS")
	// The characterisation of every credential this target has: kind, lifetime, the PROVENANCE of
	// that lifetime, expiry and whether refresh is proven. GET reads the stored measurement and
	// measures anything never measured; POST re-measures everything. Deliberately not a field on
	// the token list: the list serialises token_value and this endpoint has no field for a
	// credential value at all.
	r.HandleFunc("/session-tokens/target/{scope_target_id}/investigate", utils.InvestigateSessionTokens).Methods("GET", "POST", "OPTIONS")
	r.HandleFunc("/session-tokens/{id}/activate", utils.ActivateSessionToken).Methods("POST", "OPTIONS")
	r.HandleFunc("/session-tokens/{id}/validate", utils.ValidateSessionToken).Methods("POST", "OPTIONS")
	r.HandleFunc("/session-tokens/{id}/refresh", utils.RefreshSessionToken).Methods("POST", "OPTIONS")
	r.HandleFunc("/session-tokens/{id}/refresh-recapture", utils.RecaptureSessionToken).Methods("POST", "OPTIONS")
	// PROVE the refresh, which is a different act from performing one. /refresh replays whatever
	// flow is linked, with no scope check, and stores whatever comes back without asking the
	// target about it; its event is kind=refresh status=refreshed, which is not a proof and never
	// arms automatic renewal. This one refuses an out-of-scope mint before sending, validates the
	// minted credential before storing it, and writes the kind=refresh status=success row the
	// renewal gate reads. It was unroutable until now, so the only way to reach it was the
	// prove_refresh sidecar on the Investigate settings save.
	r.HandleFunc("/session-tokens/{id}/prove-refresh", utils.ProveSessionRefreshHandler).Methods("POST", "OPTIONS")
	r.HandleFunc("/session-tokens/{id}/events", utils.GetSessionTokenEvents).Methods("GET", "OPTIONS")
	r.HandleFunc("/session-tokens/{id}", utils.UpdateSessionToken).Methods("PUT", "OPTIONS")
	r.HandleFunc("/session-tokens/{id}", utils.DeleteSessionToken).Methods("DELETE", "OPTIONS")

	// Interactive refresh runs: a refresh that paused for an MFA/OTP code is answered, polled and
	// cancelled here. See sessionRefreshInteractive.go.
	r.HandleFunc("/session-refresh-runs/{run_id}/input", utils.ProvideSessionRefreshInput).Methods("POST", "OPTIONS")
	r.HandleFunc("/session-refresh-runs/{run_id}/cancel", utils.CancelSessionRefreshRun).Methods("POST", "OPTIONS")
	r.HandleFunc("/session-refresh-runs/{run_id}", utils.GetSessionRefreshRun).Methods("GET", "OPTIONS")

	// Durable session keepers. /session-keepers/target/... is a literal segment and has to beat
	// /session-keepers/{id}, same ordering rule as the session-tokens routes above.
	r.HandleFunc("/session-keepers/target/{scope_target_id}", utils.GetSessionKeepersHandler).Methods("GET", "OPTIONS")
	r.HandleFunc("/session-keepers/target/{scope_target_id}", utils.CreateSessionKeeperHandler).Methods("POST", "OPTIONS")
	r.HandleFunc("/session-keepers/{id}/adopt-cookies", utils.AdoptKeeperCookiesHandler).Methods("POST", "OPTIONS")
	r.HandleFunc("/session-keepers/{id}/login-config", utils.SetSessionKeeperLoginConfigHandler).Methods("PUT", "OPTIONS")
	r.HandleFunc("/session-keepers/{id}/credentials", utils.SetSessionKeeperCredentialsHandler).Methods("PUT", "OPTIONS")
	r.HandleFunc("/session-keepers/{id}/start", utils.SetSessionKeeperEnabledHandler(true)).Methods("POST", "OPTIONS")
	r.HandleFunc("/session-keepers/{id}/stop", utils.SetSessionKeeperEnabledHandler(false)).Methods("POST", "OPTIONS")
	r.HandleFunc("/session-keepers/{id}", utils.UpdateSessionKeeperHandler).Methods("PUT", "OPTIONS")
	r.HandleFunc("/session-keepers/{id}", utils.DeleteSessionKeeperHandler).Methods("DELETE", "OPTIONS")

	r.HandleFunc("/auth-flows/{scope_target_id}", utils.GetAuthFlows).Methods("GET", "OPTIONS")
	r.HandleFunc("/auth-flows/{scope_target_id}", utils.CreateAuthFlow).Methods("POST", "OPTIONS")
	r.HandleFunc("/auth-flows/flow/{flow_id}", utils.UpdateAuthFlow).Methods("PUT", "OPTIONS")
	r.HandleFunc("/auth-flows/flow/{flow_id}", utils.DeleteAuthFlow).Methods("DELETE", "OPTIONS")
	r.HandleFunc("/auth-flows/flow/{flow_id}/steps", utils.GetAuthFlowSteps).Methods("GET", "OPTIONS")
	r.HandleFunc("/auth-flows/flow/{flow_id}/steps", utils.AddAuthFlowStep).Methods("POST", "OPTIONS")
	r.HandleFunc("/auth-flows/flow/{flow_id}/refresh-classification", utils.GetFlowRefreshClassification).Methods("GET", "OPTIONS")
	r.HandleFunc("/auth-flows/flow/{flow_id}/replay", utils.ReplayAuthFlow).Methods("POST", "OPTIONS")
	r.HandleFunc("/auth-flows/steps/{step_id}", utils.UpdateAuthFlowStep).Methods("PUT", "OPTIONS")
	r.HandleFunc("/auth-flows/steps/{step_id}", utils.DeleteAuthFlowStep).Methods("DELETE", "OPTIONS")
	r.HandleFunc("/auth-flows/steps/{step_id}/replay", utils.ReplayAuthFlowStep).Methods("POST", "OPTIONS")
	r.HandleFunc("/auth-flows/{scope_target_id}/from-captures", utils.CreateAuthFlowFromCaptures).Methods("POST", "OPTIONS")
	// Adopt a detected/captured refresh request as a headless refresh flow (docs/OAUTH_REFRESH_DESIGN.md
	// Phase 4): seeds {{token:refresh_token}}, sets flow_purpose='refresh', and links the anchor token.
	r.HandleFunc("/auth-flows/{scope_target_id}/refresh-from-captures", utils.BuildRefreshFlowFromCaptures).Methods("POST", "OPTIONS")

	// Authorization > Client Identity - unique identifiers (IDOR targets) pulled from endpoint requests.
	r.HandleFunc("/authz/client-identifiers/{scope_target_id}", utils.GetClientIdentifiers).Methods("GET", "OPTIONS")
	r.HandleFunc("/authz/client-identifiers/{scope_target_id}", utils.CreateClientIdentifier).Methods("POST", "OPTIONS")
	r.HandleFunc("/authz/client-identifiers/id/{id}", utils.DeleteClientIdentifier).Methods("DELETE", "OPTIONS")
	r.HandleFunc("/authz/client-identifiers/{scope_target_id}/auto-detect", utils.AutoDetectClientIdentifiers).Methods("POST", "OPTIONS")

	// Authorization modelling. Four sections, each recording the rules the application claims to
	// enforce so later testing knows what should have been refused.
	//
	// Literal path segments are registered before the {id} patterns throughout, because gorilla/mux
	// matches in declaration order and "/authz/policy/entity/..." would otherwise be swallowed by
	// "/authz/policy/{scope_target_id}".
	r.HandleFunc("/authz/summary/{scope_target_id}", utils.GetAuthzSummary).Methods("GET", "OPTIONS")

	r.HandleFunc("/authz/identity-patterns/id/{id}/replay", utils.ReplayAuthzIdentityPattern).Methods("POST", "OPTIONS")
	r.HandleFunc("/authz/identity-patterns/id/{id}", utils.UpdateAuthzIdentityPattern).Methods("PUT", "OPTIONS")
	r.HandleFunc("/authz/identity-patterns/id/{id}", utils.DeleteAuthzIdentityPattern).Methods("DELETE", "OPTIONS")
	r.HandleFunc("/authz/identity-patterns/{scope_target_id}", utils.GetAuthzIdentityPatterns).Methods("GET", "OPTIONS")
	r.HandleFunc("/authz/identity-patterns/{scope_target_id}", utils.CreateAuthzIdentityPattern).Methods("POST", "OPTIONS")

	r.HandleFunc("/authz/policy/entity/{id}/permissions", utils.CreateAuthzPolicyPermission).Methods("POST", "OPTIONS")
	r.HandleFunc("/authz/policy/entity/{id}/instances", utils.CreateAuthzPolicyInstance).Methods("POST", "OPTIONS")
	r.HandleFunc("/authz/policy/entity/{id}", utils.UpdateAuthzPolicyEntity).Methods("PUT", "OPTIONS")
	r.HandleFunc("/authz/policy/entity/{id}", utils.DeleteAuthzPolicyEntity).Methods("DELETE", "OPTIONS")
	r.HandleFunc("/authz/policy/permission/{id}", utils.UpdateAuthzPolicyPermission).Methods("PUT", "OPTIONS")
	r.HandleFunc("/authz/policy/permission/{id}", utils.DeleteAuthzPolicyPermission).Methods("DELETE", "OPTIONS")
	r.HandleFunc("/authz/policy/instance/{id}/settings", utils.SetAuthzPolicyInstanceSettings).Methods("PUT", "OPTIONS")
	r.HandleFunc("/authz/policy/instance/{id}", utils.UpdateAuthzPolicyInstance).Methods("PUT", "OPTIONS")
	r.HandleFunc("/authz/policy/instance/{id}", utils.DeleteAuthzPolicyInstance).Methods("DELETE", "OPTIONS")
	r.HandleFunc("/authz/policy/{scope_target_id}", utils.GetAuthzPolicy).Methods("GET", "OPTIONS")
	r.HandleFunc("/authz/policy/{scope_target_id}", utils.CreateAuthzPolicyEntity).Methods("POST", "OPTIONS")

	r.HandleFunc("/authz/rbac/role/{id}", utils.UpdateAuthzRole).Methods("PUT", "OPTIONS")
	r.HandleFunc("/authz/rbac/role/{id}", utils.DeleteAuthzRole).Methods("DELETE", "OPTIONS")
	r.HandleFunc("/authz/rbac/action/{id}", utils.UpdateAuthzAction).Methods("PUT", "OPTIONS")
	r.HandleFunc("/authz/rbac/action/{id}", utils.DeleteAuthzAction).Methods("DELETE", "OPTIONS")
	r.HandleFunc("/authz/rbac/{scope_target_id}/roles", utils.CreateAuthzRole).Methods("POST", "OPTIONS")
	r.HandleFunc("/authz/rbac/{scope_target_id}/actions", utils.CreateAuthzAction).Methods("POST", "OPTIONS")
	r.HandleFunc("/authz/rbac/{scope_target_id}/matrix", utils.UpdateAuthzMatrix).Methods("PUT", "OPTIONS")
	r.HandleFunc("/authz/rbac/{scope_target_id}", utils.GetAuthzRBAC).Methods("GET", "OPTIONS")

	r.HandleFunc("/authz/dac/object/{id}/levels", utils.CreateAuthzDACLevel).Methods("POST", "OPTIONS")
	r.HandleFunc("/authz/dac/object/{id}", utils.UpdateAuthzDACObject).Methods("PUT", "OPTIONS")
	r.HandleFunc("/authz/dac/object/{id}", utils.DeleteAuthzDACObject).Methods("DELETE", "OPTIONS")
	r.HandleFunc("/authz/dac/level/{id}", utils.UpdateAuthzDACLevel).Methods("PUT", "OPTIONS")
	r.HandleFunc("/authz/dac/level/{id}", utils.DeleteAuthzDACLevel).Methods("DELETE", "OPTIONS")
	r.HandleFunc("/authz/dac/{scope_target_id}", utils.GetAuthzDAC).Methods("GET", "OPTIONS")
	r.HandleFunc("/authz/dac/{scope_target_id}", utils.CreateAuthzDACObject).Methods("POST", "OPTIONS")

	r.HandleFunc("/threat-model/{scope_target_id}", utils.GetThreatModel).Methods("GET", "OPTIONS")
	r.HandleFunc("/threat-model/{scope_target_id}", utils.CreateThreatModel).Methods("POST", "OPTIONS")
	r.HandleFunc("/threat-model/{threat_id}", utils.UpdateThreatModel).Methods("PUT", "OPTIONS")
	r.HandleFunc("/threat-model/{threat_id}", utils.DeleteThreatModel).Methods("DELETE", "OPTIONS")
	// Registered before the {threat_id} routes above would ever match it, because the more specific
	// path has its own trailing segment. Marking a threat tested is a one-field change and does not
	// go through the full-replace PUT.
	r.HandleFunc("/threat-model/{threat_id}/test-status", utils.SetThreatModelTestStatus).Methods("PATCH", "OPTIONS")

	r.HandleFunc("/health", utils.HealthCheck).Methods("GET", "OPTIONS")
	r.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(map[string]string{"status": "ok"})
	}).Methods("GET", "OPTIONS")
	r.HandleFunc("/readyz", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if shuttingDown.Load() {
			w.WriteHeader(http.StatusServiceUnavailable)
			_ = json.NewEncoder(w).Encode(map[string]string{"status": "draining"})
			return
		}
		pingCtx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
		defer cancel()
		if dbPool == nil || dbPool.Ping(pingCtx) != nil {
			w.WriteHeader(http.StatusServiceUnavailable)
			_ = json.NewEncoder(w).Encode(map[string]string{"status": "db_unavailable"})
			return
		}
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(map[string]string{"status": "ready"})
	}).Methods("GET", "OPTIONS")
	r.HandleFunc("/version", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]string{
			"version":    appVersion,
			"commit":     appCommit,
			"go_version": runtime.Version(),
		})
	}).Methods("GET", "OPTIONS")
	r.HandleFunc("/api/maintenance/prune", utils.HandleRunMaintenancePrune).Methods("POST", "OPTIONS")
	r.HandleFunc("/manual-crawl/start", utils.StartManualCrawl).Methods("POST", "OPTIONS")
	r.HandleFunc("/manual-crawl/capture", utils.CaptureManualCrawlRequest).Methods("POST", "OPTIONS")
	r.HandleFunc("/manual-crawl/capture/batch", utils.CaptureManualCrawlBatch).Methods("POST", "OPTIONS")
	r.HandleFunc("/manual-crawl/heartbeat", utils.HeartbeatManualCrawl).Methods("POST", "OPTIONS")
	r.HandleFunc("/manual-crawl/stop", utils.StopManualCrawl).Methods("POST", "OPTIONS")
	r.HandleFunc("/manual-crawl/cleanup", utils.CleanupStaleSessions).Methods("POST", "OPTIONS")
	r.HandleFunc("/manual-crawl/sessions/all", utils.GetAllManualCrawlSessions).Methods("GET", "OPTIONS")
	r.HandleFunc("/manual-crawl/sessions/{scope_target_id}", utils.GetManualCrawlSessions).Methods("GET", "OPTIONS")
	r.HandleFunc("/manual-crawl/captures/target/{scope_target_id}/auth-candidates", utils.GetAuthFlowCandidates).Methods("GET", "OPTIONS")
	r.HandleFunc("/manual-crawl/captures/target/{scope_target_id}", utils.GetManualCrawlCapturesForTarget).Methods("GET", "OPTIONS")
	r.HandleFunc("/manual-crawl/captures/{session_id}", utils.GetManualCrawlCaptures).Methods("GET", "OPTIONS")
	r.HandleFunc("/manual-crawl/endpoints/{scope_target_id}", utils.GetManualCrawlEndpoints).Methods("GET", "OPTIONS")
	// The endpoints the Routing & WAF Probe may be pointed at: crawl-observed, HTTP 200 only,
	// adjacent hosts included, explicitly-excluded hosts dropped.
	r.HandleFunc("/manual-crawl/probe-candidates/{scope_target_id}", utils.GetProbeCandidateEndpoints).Methods("GET", "OPTIONS")

	// Replay Request: the repeater over recorded traffic. Reads manual_crawl_captures, so it lives
	// next to the routes that fill that table.
	//
	// /replay-request/capture/... and /replay-request/send are registered first out of the same
	// habit as everything above: a literal segment before a {variable} one, because gorilla/mux
	// matches in declaration order.
	r.HandleFunc("/replay-request/capture/{id}/raw", utils.GetReplayRequestCaptureRaw).Methods("GET", "OPTIONS")
	// The flow graph shares the capture corpus and the search language with the repeater above.
	// /flow/{flow_id} goes here, with the other literal-prefixed routes, because it is the same
	// shape as /{scope_target_id}/flows and gorilla matches in declaration order: registered after
	// it, a request for /replay-request/flow/flows would be handed to the list handler with
	// scope_target_id="flow".
	//
	// Running a detected flow. A detected flow is derived from manual_crawl_captures on the fly and
	// has no step rows, so it runs LINEARLY in captured order and its runs live in an in-process
	// registry rather than a table. /run and /run/{run_id}/... are longer paths than /flow/{flow_id}
	// so gorilla cannot confuse them, but they are declared before it anyway to keep the
	// literal-before-variable habit this whole block is built on.
	r.HandleFunc("/replay-request/flow/{flow_id}/run/{run_id}/cancel", utils.CancelDetectedFlowRun).Methods("POST", "OPTIONS")
	r.HandleFunc("/replay-request/flow/{flow_id}/run/{run_id}", utils.GetDetectedFlowRun).Methods("GET", "OPTIONS")
	r.HandleFunc("/replay-request/flow/{flow_id}/run", utils.RunDetectedFlow).Methods("POST", "OPTIONS")
	// Naming a detected flow. Same reasoning as /run above: a longer path than /flow/{flow_id}, so
	// gorilla could not confuse them, but declared first to keep the literal-before-variable habit.
	// The name and description are stored in detected_flow_names and are the only persisted thing
	// about a flow that is otherwise derived on every request.
	r.HandleFunc("/replay-request/flow/{flow_id}/name", utils.SetDetectedFlowName).Methods("PUT", "OPTIONS")
	r.HandleFunc("/replay-request/flow/{flow_id}/name", utils.DeleteDetectedFlowName).Methods("DELETE", "OPTIONS")

	// Which flow demonstrates which STRIDE threat. Registered here rather than under /threat-model
	// because a link is read far more often from the flow side ("what does this sequence prove?")
	// than from the threat side, and both directions come out of the same handler.
	r.HandleFunc("/flow-threat-links/{scope_target_id}", utils.GetFlowThreatLinks).Methods("GET", "OPTIONS")
	r.HandleFunc("/flow-threat-links/{scope_target_id}", utils.SetFlowThreatLink).Methods("POST", "OPTIONS")
	r.HandleFunc("/replay-request/flow/{flow_id}", utils.GetReplayRequestFlow).Methods("GET", "OPTIONS")
	r.HandleFunc("/replay-request/send", utils.SendReplayRequest).Methods("POST", "OPTIONS")
	// Version history for edited requests. /versions/{id} is the literal-prefixed pair of
	// /{scope_target_id}/versions below and goes first for the reason given above: the two are the
	// same shape with the literal in opposite positions, so declaration order is what separates them.
	r.HandleFunc("/replay-request/versions/{id}/send", utils.SendReplayRequestVersion).Methods("POST", "OPTIONS")
	r.HandleFunc("/replay-request/versions/{id}/response", utils.GetReplayRequestVersionResponse).Methods("GET", "OPTIONS")
	r.HandleFunc("/replay-request/versions/{id}", utils.UpdateReplayRequestVersion).Methods("PUT", "OPTIONS")
	r.HandleFunc("/replay-request/versions/{id}", utils.DeleteReplayRequestVersion).Methods("DELETE", "OPTIONS")
	r.HandleFunc("/replay-request/{scope_target_id}/captures", utils.GetReplayRequestCaptures).Methods("GET", "OPTIONS")
	r.HandleFunc("/replay-request/{scope_target_id}/flows", utils.GetReplayRequestFlows).Methods("GET", "OPTIONS")
	r.HandleFunc("/replay-request/{scope_target_id}/versions", utils.ListReplayRequestVersions).Methods("GET", "OPTIONS")
	r.HandleFunc("/replay-request/{scope_target_id}/versions", utils.CreateReplayRequestVersion).Methods("POST", "OPTIONS")
	// Variant overlay: a name and the one primary per endpoint. variant-meta is the sparse store the UI
	// reads and writes; variants is the grouped read the MCP uses so it need not regroup captures.
	r.HandleFunc("/replay-request/{scope_target_id}/variant-meta", utils.GetReplayVariantMeta).Methods("GET", "OPTIONS")
	r.HandleFunc("/replay-request/{scope_target_id}/variant-meta", utils.UpsertReplayVariantMeta).Methods("POST", "OPTIONS")
	r.HandleFunc("/replay-request/{scope_target_id}/variants", utils.GetReplayVariants).Methods("GET", "OPTIONS")

	// Active flow detection: the scanner that SENDS requests to find routing the operator never
	// clicked, and the exclusion list without which it must not exist.
	//
	// /flow-detection/exclusions/{id} is registered FIRST, before the {scope_target_id} routes, for
	// the same reason /replay-request/flow/{flow_id} is above: gorilla matches in declaration order
	// and /flow-detection/exclusions/{id} is the same shape as /flow-detection/{scope_target_id}/...
	// with the literal in the other position.
	//
	// dry-run and run are separate endpoints on purpose. The dry run sends nothing and reports every
	// endpoint it would skip WITH the rule and reason that excluded it; sending is a second,
	// deliberate action against a different URL, so there is no config value that turns a preview
	// into live traffic by accident.
	r.HandleFunc("/flow-detection/exclusions/{id}", utils.DeleteFlowDetectionExclusion).Methods("DELETE", "OPTIONS")
	r.HandleFunc("/flow-detection/{scope_target_id}/exclusions", utils.GetFlowDetectionExclusions).Methods("GET", "OPTIONS")
	r.HandleFunc("/flow-detection/{scope_target_id}/exclusions", utils.CreateFlowDetectionExclusion).Methods("POST", "OPTIONS")
	r.HandleFunc("/flow-detection/{scope_target_id}/dry-run", utils.DryRunFlowDetection).Methods("POST", "OPTIONS")
	r.HandleFunc("/flow-detection/{scope_target_id}/run", utils.StartFlowDetection).Methods("POST", "OPTIONS")
	r.HandleFunc("/flow-detection/{scope_target_id}/status", utils.GetFlowDetectionStatus).Methods("GET", "OPTIONS")
	r.HandleFunc("/flow-detection/{scope_target_id}/cancel", utils.CancelFlowDetection).Methods("POST", "OPTIONS")

	// Flow configuration: what active detection is ALLOWED to touch, and what every request it sends
	// must carry. Read by the planner before it builds a plan, so a decision made here is a decision
	// about traffic, not a display preference.
	//
	// The endpoint selection is per scope target and stored as DESELECTIONS, so an endpoint the crawl
	// has not discovered yet is selected by default rather than silently omitted.
	//
	// The engagement config is the fix for one global custom header across every programme. Each
	// column is nullable and NULL means inherit from user_settings, which is what lets the UI say
	// where a value came from instead of showing a number with no provenance.
	//
	// No registration-order hazard in this block, unlike the /flow-detection/exclusions/{id} case
	// above: gorilla matches on segment count as well as position, so .../endpoints/summary cannot be
	// swallowed by .../endpoints and .../engagement/{field} cannot be swallowed by .../engagement.
	// The literal segments are ordered before their {param} siblings anyway, so the rule holds if a
	// route with a different shape is ever added here.
	r.HandleFunc("/flow-config/{scope_target_id}/endpoints/summary", utils.GetFlowEndpointSummary).Methods("GET", "OPTIONS")
	r.HandleFunc("/flow-config/{scope_target_id}/endpoints/selection", utils.SetFlowEndpointSelectionHandler).Methods("POST", "OPTIONS")
	r.HandleFunc("/flow-config/{scope_target_id}/endpoints", utils.GetFlowEndpoints).Methods("GET", "OPTIONS")
	r.HandleFunc("/flow-config/{scope_target_id}/engagement", utils.GetEngagementConfig).Methods("GET", "OPTIONS")
	r.HandleFunc("/flow-config/{scope_target_id}/engagement", utils.PutEngagementConfig).Methods("PUT", "OPTIONS")
	r.HandleFunc("/flow-config/{scope_target_id}/engagement/{field}", utils.DeleteEngagementConfigField).Methods("DELETE", "OPTIONS")
	// The saved Detect Flows run config, so the Configure modal owns it and the card's button just runs.
	r.HandleFunc("/flow-config/{scope_target_id}/detection", utils.GetFlowDetectionConfigHandler).Methods("GET", "OPTIONS")
	r.HandleFunc("/flow-config/{scope_target_id}/detection", utils.PutFlowDetectionConfigHandler).Methods("PUT", "OPTIONS")

	// The four numbers above the Request Flow Replay card's buttons. Read-only, four concurrent
	// counts, sends nothing. Unregistered until now, which the client rendered as four permanent
	// n/a: the handler and its tests existed, the route did not, and the "unavailable is not zero"
	// design meant the card degraded silently instead of showing wrong numbers.
	r.HandleFunc("/flow-metrics/{scope_target_id}", utils.GetFlowCardMetrics).Methods("GET", "OPTIONS")

	// Request Flow Builder: flows assembled by hand out of captures, detected flows, or nothing at
	// all. Built on the auth-flow machinery above, so a step is an ordered raw request with variable
	// extraction and substitution and a flow replays through one shared cookie jar.
	//
	// The /flow/... and /steps/... routes are registered BEFORE /{scope_target_id}/..., the same
	// ordering rule the replay-request block documents: /request-flow-builder/flow/{flow_id} and
	// /request-flow-builder/{scope_target_id}/flows are the same shape with the literal in different
	// positions, so registered the other way round a GET of /request-flow-builder/flow/flows would be
	// handed to ListRequestFlows with scope_target_id="flow".
	r.HandleFunc("/request-flow-builder/flow/{flow_id}/steps/order", utils.ReorderRequestFlowSteps).Methods("PUT", "OPTIONS")
	r.HandleFunc("/request-flow-builder/flow/{flow_id}/steps", utils.AddRequestFlowStep).Methods("POST", "OPTIONS")
	r.HandleFunc("/request-flow-builder/flow/{flow_id}/preview", utils.PreviewRequestFlow).Methods("GET", "OPTIONS")
	r.HandleFunc("/request-flow-builder/flow/{flow_id}/replay", utils.ReplayRequestFlow).Methods("POST", "OPTIONS")
	// The stored traces. A built flow the list calls "stale" HAS run and its map is already recorded;
	// without a route to read it the only ways to draw that map are to re-send the flow at the
	// engagement or to pretend there is no map. Both are worse than reading the row that exists.
	r.HandleFunc("/request-flow-builder/flow/{flow_id}/runs", utils.GetRequestFlowRuns).Methods("GET", "OPTIONS")
	r.HandleFunc("/request-flow-builder/flow/{flow_id}", utils.GetRequestFlow).Methods("GET", "OPTIONS")
	r.HandleFunc("/request-flow-builder/flow/{flow_id}", utils.UpdateRequestFlow).Methods("PUT", "OPTIONS")
	r.HandleFunc("/request-flow-builder/flow/{flow_id}", utils.DeleteRequestFlow).Methods("DELETE", "OPTIONS")
	r.HandleFunc("/request-flow-builder/steps/{step_id}/move", utils.MoveRequestFlowStep).Methods("POST", "OPTIONS")
	r.HandleFunc("/request-flow-builder/steps/{step_id}/replay", utils.ReplayRequestFlowStep).Methods("POST", "OPTIONS")
	r.HandleFunc("/request-flow-builder/steps/{step_id}", utils.UpdateRequestFlowStep).Methods("PUT", "OPTIONS")
	r.HandleFunc("/request-flow-builder/steps/{step_id}", utils.DeleteRequestFlowStep).Methods("DELETE", "OPTIONS")
	r.HandleFunc("/request-flow-builder/{scope_target_id}/flows", utils.ListRequestFlows).Methods("GET", "OPTIONS")
	r.HandleFunc("/request-flow-builder/{scope_target_id}/flows", utils.CreateRequestFlow).Methods("POST", "OPTIONS")
	r.HandleFunc("/request-flow-builder/{scope_target_id}/from-flow", utils.CreateRequestFlowFromDetectedFlow).Methods("POST", "OPTIONS")
	r.HandleFunc("/request-flow-builder/{scope_target_id}/from-captures", utils.CreateRequestFlowFromCaptures).Methods("POST", "OPTIONS")

	// Scope rules: the pattern-capable boundary. Preview is separate from create on purpose, so a
	// rule can be rendered as a sentence and checked against already-recorded hosts before it is
	// allowed to affect anything.
	r.HandleFunc("/scope-rules/{scope_target_id}", utils.GetScopeRules).Methods("GET", "OPTIONS")
	r.HandleFunc("/scope-rules/preview", utils.PreviewScopeRule).Methods("POST", "OPTIONS")
	r.HandleFunc("/scope-rules", utils.CreateScopeRule).Methods("POST", "OPTIONS")
	r.HandleFunc("/scope-rules/{rule_id}", utils.DeleteScopeRule).Methods("DELETE", "OPTIONS")
	r.HandleFunc("/scope-rules/{rule_id}", utils.SetScopeRuleEnabled).Methods("PATCH", "OPTIONS")

	// Notes on a scope target. The path variable is named for what it holds on each route, because
	// gorilla matches on shape alone and /notes/{x} is the same shape whether x is a target or a note.
	r.HandleFunc("/notes/{scope_target_id}", utils.GetNotes).Methods("GET", "OPTIONS")
	r.HandleFunc("/notes", utils.CreateNote).Methods("POST", "OPTIONS")
	r.HandleFunc("/notes/{note_id}", utils.UpdateNote).Methods("PUT", "OPTIONS")
	r.HandleFunc("/notes/{note_id}", utils.DeleteNote).Methods("DELETE", "OPTIONS")

	// Engagement goals on a scope target. Same shape-collision note as notes: GET keys on the target,
	// PUT/DELETE on the goal id, disambiguated by method. /activate is its own shape.
	r.HandleFunc("/goals/{scope_target_id}", utils.GetGoals).Methods("GET", "OPTIONS")
	r.HandleFunc("/goals", utils.CreateGoal).Methods("POST", "OPTIONS")
	r.HandleFunc("/goals/{goal_id}", utils.UpdateGoal).Methods("PUT", "OPTIONS")
	r.HandleFunc("/goals/{goal_id}", utils.DeleteGoal).Methods("DELETE", "OPTIONS")
	r.HandleFunc("/goals/{goal_id}/activate", utils.ActivateGoal).Methods("PATCH", "OPTIONS")
	r.HandleFunc("/goals/{scope_target_id}/coverage", utils.GetHuntCoverage).Methods("GET", "OPTIONS")
	r.HandleFunc("/hunt-coverage/{scope_target_id}", utils.GetHuntCoverage).Methods("GET", "OPTIONS")
	r.HandleFunc("/scope-targets/{scope_target_id}/hunt-coverage", utils.GetHuntCoverage).Methods("GET", "OPTIONS")

	// Agent ROLE BOARD on a scope target: cross-agent, backend-backed role claims. The in-memory
	// manage_agent_roles assign is session-local; this makes a claim visible and coordinated across
	// agents on one target. Same shape-collision note as goals: GET keys on the target, POST creates,
	// PATCH/DELETE key on the assignment id, disambiguated by method. The atomic-claim guard is the
	// partial unique index idx_role_assignments_one_active. Advisory only; never gates a tool.
	r.HandleFunc("/roles/{scope_target_id}", utils.GetRoleBoard).Methods("GET", "OPTIONS")
	r.HandleFunc("/roles", utils.ClaimRole).Methods("POST", "OPTIONS")
	r.HandleFunc("/roles/{id}", utils.UpdateRoleAssignment).Methods("PATCH", "OPTIONS")
	r.HandleFunc("/roles/{id}", utils.ReleaseRoleAssignment).Methods("DELETE", "OPTIONS")

	// Notes on a single threat, which are a different thing from the scope target notes above and are
	// stored in their own table. Same shape ambiguity, same reason: the path variable is named for what
	// it holds on each route, because gorilla matches on shape alone and /threat-notes/{x} is the same
	// route whether x is a threat or a note. The methods are what tell them apart, so do not "fix" this
	// into /threat-notes/threat/{id}.
	r.HandleFunc("/threat-notes/{threat_id}", utils.GetThreatNotes).Methods("GET", "OPTIONS")
	r.HandleFunc("/threat-notes", utils.CreateThreatNote).Methods("POST", "OPTIONS")
	r.HandleFunc("/threat-notes/{note_id}", utils.UpdateThreatNote).Methods("PUT", "OPTIONS")
	r.HandleFunc("/threat-notes/{note_id}", utils.DeleteThreatNote).Methods("DELETE", "OPTIONS")

	// Multi-endpoint probe run: one scan per selected endpoint, grouped by run_id, executed one at a
	// time because concurrent probes against the same host corrupt each other's measurements.
	r.HandleFunc("/waf-probe/run-multi", utils.RunWAFProbeMultiScan).Methods("POST", "OPTIONS")
	r.HandleFunc("/waf-probe/run/{run_id}/results", utils.GetWAFProbeRunResults).Methods("GET", "OPTIONS")
	// Promote before the bare host route: gorilla matches in registration order, and the wildcard
	// would otherwise swallow /promote.
	// The valid-endpoint corpus behind the parameter tools, and which of them each tool runs.
	r.HandleFunc("/param-enum/{scope_target_id}/targets", utils.GetParamEnumTargets).Methods("GET", "OPTIONS")
	r.HandleFunc("/param-enum/{scope_target_id}/preview", utils.GetParamEnumPreview).Methods("GET", "OPTIONS")

	// The fuzz composer. Seeding turns a discovered endpoint into the raw HTTP request text that is
	// the composer's authoritative artifact.
	// Literal segments before the {step_id} wildcard, or gorilla matches the wildcard first.
	// Named fuzz flows. Several per target, because ffuf is used for several unrelated jobs and
	// they want different wordlists, insertion points, filters and pacing. Registered above the
	// generic /fuzz/{scope_target_id}/... patterns so the literal segment is not swallowed.
	r.HandleFunc("/fuzz/{scope_target_id}/flows", utils.ListFuzzFlows).Methods("GET", "OPTIONS")
	r.HandleFunc("/fuzz/{scope_target_id}/flows", utils.CreateFuzzFlow).Methods("POST", "OPTIONS")
	r.HandleFunc("/fuzz/flow/{flow_id}", utils.UpdateFuzzFlow).Methods("PUT", "OPTIONS")
	r.HandleFunc("/fuzz/flow/{flow_id}", utils.DeleteFuzzFlow).Methods("DELETE", "OPTIONS")
	r.HandleFunc("/fuzz/{scope_target_id}/endpoints", utils.ListFuzzSeedEndpoints).Methods("GET", "OPTIONS")
	r.HandleFunc("/fuzz/{scope_target_id}/flow", utils.GetFuzzFlow).Methods("GET", "OPTIONS")
	r.HandleFunc("/fuzz/{scope_target_id}/steps", utils.CreateFuzzStep).Methods("POST", "OPTIONS")
	r.HandleFunc("/fuzz/{scope_target_id}/steps/reorder", utils.ReorderFuzzSteps).Methods("POST", "OPTIONS")
	r.HandleFunc("/fuzz/seed/{endpoint_id}", utils.GetFuzzSeed).Methods("GET", "OPTIONS")
	r.HandleFunc("/fuzz/steps/{step_id}/preview", utils.PreviewFuzzStep).Methods("GET", "OPTIONS")
	// The option contract, served so the UI and the MCP tool cannot drift from what the composer reads.
	r.HandleFunc("/fuzz/option-reference", utils.GetFuzzOptionReference).Methods("GET", "OPTIONS")
	// Flow-wide ffuf settings, the same store the Settings modal and manage_fuzz both read and write.
	r.HandleFunc("/fuzz/{scope_target_id}/settings", utils.GetFuzzSettings).Methods("GET", "OPTIONS")
	r.HandleFunc("/fuzz/{scope_target_id}/settings", utils.SaveFuzzSettings).Methods("POST", "OPTIONS")
	r.HandleFunc("/fuzz/{scope_target_id}/run", utils.RunFuzzFlow).Methods("POST", "OPTIONS")
	// What the flow is doing right now, so a card can show progress it did not start itself.
	r.HandleFunc("/fuzz/{scope_target_id}/latest-run", utils.GetLatestFuzzRun).Methods("GET", "OPTIONS")
	r.HandleFunc("/fuzz/{scope_target_id}/findings", utils.GetFuzzFindings).Methods("GET", "OPTIONS")
	// One finding expanded: the request that produced it, with the payload's position marked, plus a
	// curl to replay it. A table row cannot show where in a request a payload landed.
	// Triage takes a list, because dismissing a page of noise one row at a time is a workflow nobody
	// completes. The states route serves the closed vocabulary so no caller invents a fourth.
	//
	// Registered BEFORE /fuzz/findings/{finding_id}: mux matches in order, and the wildcard route
	// also accepts OPTIONS, so it would otherwise shadow the preflight for this literal path.
	r.HandleFunc("/fuzz/findings/triage", utils.SetFuzzTriage).Methods("POST", "OPTIONS")
	r.HandleFunc("/fuzz/triage-states", utils.GetFuzzTriageStates).Methods("GET", "OPTIONS")
	r.HandleFunc("/fuzz/findings/{finding_id}", utils.GetFuzzFindingDetail).Methods("GET", "OPTIONS")
	r.HandleFunc("/fuzz/runs/{run_id}/cancel", utils.CancelFuzzRun).Methods("POST", "OPTIONS")
	r.HandleFunc("/fuzz/runs/{run_id}", utils.GetFuzzRunStatus).Methods("GET", "OPTIONS")
	r.HandleFunc("/fuzz/steps/{step_id}", utils.UpdateFuzzStep).Methods("PUT", "OPTIONS")
	r.HandleFunc("/fuzz/steps/{step_id}", utils.DeleteFuzzStep).Methods("DELETE", "OPTIONS")
	r.HandleFunc("/param-enum/{scope_target_id}/selection", utils.SetParamEnumSelection).Methods("POST", "OPTIONS")

	r.HandleFunc("/manual-crawl/hosts/{scope_target_id}/promote", utils.PromoteManualCrawlHosts).Methods("POST", "OPTIONS")
	r.HandleFunc("/manual-crawl/hosts/{scope_target_id}/purge-out-of-scope", utils.PurgeOutOfScopeCaptures).Methods("POST", "OPTIONS")
	r.HandleFunc("/manual-crawl/hosts/{scope_target_id}", utils.GetManualCrawlHosts).Methods("GET", "OPTIONS")
	r.HandleFunc("/manual-crawl/hosts/{scope_target_id}", utils.SetManualCrawlHostScope).Methods("POST", "OPTIONS")

	// Consolidate is asynchronous now: folding tens of thousands of archive rows inside an HTTP
	// handler ties up the connection until the client gives up.
	r.HandleFunc("/consolidated-endpoints/{scope_target_id}/consolidate", utils.RunConsolidation).Methods("POST", "OPTIONS")
	r.HandleFunc("/consolidated-endpoints/{scope_target_id}/status/{scan_id}", utils.GetConsolidationStatus).Methods("GET", "OPTIONS")
	r.HandleFunc("/consolidated-endpoints/{scope_target_id}/count", utils.CountConsolidatedURLEndpoints).Methods("GET", "OPTIONS")
	r.HandleFunc("/consolidated-endpoints/{scope_target_id}", utils.GetConsolidatedURLEndpoints).Methods("GET", "OPTIONS")

	// Validate: confirm which consolidated endpoints address a distinct resource that exists.
	r.HandleFunc("/endpoint-validation/{scope_target_id}", utils.RunEndpointValidation).Methods("POST", "OPTIONS")
	r.HandleFunc("/endpoint-validation/{scope_target_id}/status/{scan_id}", utils.GetValidationStatus).Methods("GET", "OPTIONS")
	r.HandleFunc("/endpoint-validation/{scope_target_id}/latest", utils.GetLatestValidation).Methods("GET", "OPTIONS")

	// Manage Endpoints mutations.
	r.HandleFunc("/consolidated-endpoints/{scope_target_id}/add", utils.AddManualEndpoint).Methods("POST", "OPTIONS")
	r.HandleFunc("/consolidated-endpoints/{scope_target_id}/delete", utils.DeleteEndpoints).Methods("POST", "OPTIONS")
	r.HandleFunc("/consolidated-endpoints/{scope_target_id}/restore", utils.RestoreEndpoints).Methods("POST", "OPTIONS")
	r.HandleFunc("/consolidated-endpoints/{scope_target_id}/override", utils.OverrideEndpointVerdict).Methods("POST", "OPTIONS")
	// Re-runnable repair for corpora that predate endpoint_key. Also runs once at startup.
	r.HandleFunc("/consolidated-endpoints/{scope_target_id}/repair-keys", utils.RepairEndpointKeysHandler).Methods("POST", "OPTIONS")
	r.HandleFunc("/endpoint-investigation/{scope_target_id}", utils.RunEndpointInvestigation).Methods("POST", "OPTIONS")
	r.HandleFunc("/endpoint-investigation/{scope_target_id}/status/{scan_id}", utils.GetEndpointInvestigationStatus).Methods("GET", "OPTIONS")
	r.HandleFunc("/endpoint-investigation/{scope_target_id}/results", utils.GetEndpointInvestigationResults).Methods("GET", "OPTIONS")

	// The combined run the Investigate button drives: validate, then investigate whatever validation
	// did not rule out. The two routes above stay for API callers that want one phase on its own.
	r.HandleFunc("/endpoint-scan/{scope_target_id}", utils.RunEndpointScan).Methods("POST", "OPTIONS")
	r.HandleFunc("/endpoint-scan/{scope_target_id}/status/{run_id}", utils.GetEndpointScanStatus).Methods("GET", "OPTIONS")
	r.HandleFunc("/endpoint-scan/{scope_target_id}/latest", utils.GetEndpointScanLatest).Methods("GET", "OPTIONS")
	r.HandleFunc("/endpoint-scan/{scope_target_id}/cancel/{run_id}", utils.CancelEndpointScan).Methods("POST", "OPTIONS")
	r.HandleFunc("/endpoint-scan/{scope_target_id}/results", utils.GetEndpointScanResults).Methods("GET", "OPTIONS")

	return r
}

func isAllowedExtensionOrigin(origin string) bool {
	low := strings.ToLower(strings.TrimSpace(origin))
	if !strings.HasPrefix(low, "chrome-extension://") {
		return false
	}
	allowList := strings.TrimSpace(os.Getenv("ARS0N_EXTENSION_IDS"))
	if allowList == "" {
		return true
	}
	extID := strings.TrimPrefix(low, "chrome-extension://")
	extID = strings.TrimSuffix(extID, "/")
	for _, item := range strings.Split(allowList, ",") {
		if strings.EqualFold(strings.TrimSpace(item), extID) {
			return true
		}
	}
	return false
}

func corsMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Add("Vary", "Origin")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")

		origin := strings.TrimSpace(r.Header.Get("Origin"))
		if origin != "" {
			if utils.IsAllowedRequestOrigin(r, origin) {
				w.Header().Set("Access-Control-Allow-Origin", origin)
				w.Header().Set("Access-Control-Allow-Credentials", "true")
				w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PUT, PATCH, DELETE, OPTIONS")
				w.Header().Set("Access-Control-Allow-Headers", "Accept, Content-Type, Content-Length, Accept-Encoding, X-CSRF-Token, Authorization, X-HackerOne-API-Key")
			} else if isAllowedExtensionOrigin(origin) {
				// Extension origins authenticate exclusively via scoped Authorization: Bearer tokens, never cookies.
				w.Header().Set("Access-Control-Allow-Origin", origin)
				w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PUT, PATCH, DELETE, OPTIONS")
				w.Header().Set("Access-Control-Allow-Headers", "Accept, Content-Type, Content-Length, Accept-Encoding, Authorization")
			}
		}

		if r.Method == http.MethodOptions {
			if origin != "" && w.Header().Get("Access-Control-Allow-Origin") == "" {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			w.WriteHeader(http.StatusNoContent)
			return
		}

		next.ServeHTTP(w, r)
	})
}

func getUserSettings(w http.ResponseWriter, r *http.Request) {
	// Get settings from the database
	var settings map[string]interface{} = make(map[string]interface{})

	row := dbPool.QueryRow(context.Background(), `
		SELECT 
			amass_rate_limit,
			httpx_rate_limit,
			subfinder_rate_limit,
			gau_rate_limit,
			sublist3r_rate_limit,
			ctl_rate_limit,
			shuffledns_rate_limit,
			cewl_rate_limit,
			gospider_rate_limit,
			subdomainizer_rate_limit,
			nuclei_screenshot_rate_limit,
			custom_user_agent,
			custom_header,
			burp_proxy_ip,
			burp_proxy_port,
			burp_api_ip,
			burp_api_port,
			burp_api_key
		FROM user_settings
		LIMIT 1
	`)

	var amassRateLimit, httpxRateLimit, subfinderRateLimit, gauRateLimit,
		sublist3rRateLimit, ctlRateLimit, shufflednsRateLimit,
		cewlRateLimit, gospiderRateLimit, subdomainizerRateLimit, nucleiScreenshotRateLimit,
		burpProxyPort, burpApiPort int
	var customUserAgent, customHeader, burpProxyIP, burpApiIP, burpApiKey sql.NullString

	err := row.Scan(
		&amassRateLimit,
		&httpxRateLimit,
		&subfinderRateLimit,
		&gauRateLimit,
		&sublist3rRateLimit,
		&ctlRateLimit,
		&shufflednsRateLimit,
		&cewlRateLimit,
		&gospiderRateLimit,
		&subdomainizerRateLimit,
		&nucleiScreenshotRateLimit,
		&customUserAgent,
		&customHeader,
		&burpProxyIP,
		&burpProxyPort,
		&burpApiIP,
		&burpApiPort,
		&burpApiKey,
	)

	if err != nil {
		log.Printf("Error fetching settings: %v", err)
		// Return default settings if there's an error
		settings = map[string]interface{}{
			"amass_rate_limit":             10,
			"httpx_rate_limit":             150,
			"subfinder_rate_limit":         20,
			"gau_rate_limit":               10,
			"sublist3r_rate_limit":         10,
			"ctl_rate_limit":               10,
			"shuffledns_rate_limit":        10000,
			"cewl_rate_limit":              10,
			"gospider_rate_limit":          5,
			"subdomainizer_rate_limit":     5,
			"nuclei_screenshot_rate_limit": 20,
			"custom_user_agent":            "",
			"custom_header":                "",
			"burp_proxy_ip":                "127.0.0.1",
			"burp_proxy_port":              8080,
			"burp_api_ip":                  "127.0.0.1",
			"burp_api_port":                1337,
			"burp_api_key":                 "",
			"has_burp_api_key":             false,
		}
	} else {
		hasBurpKey := burpApiKey.Valid && burpApiKey.String != ""
		maskedBurpKey := ""
		if hasBurpKey {
			maskedBurpKey = maskedSecretPlaceholder
		}
		settings = map[string]interface{}{
			"amass_rate_limit":             amassRateLimit,
			"httpx_rate_limit":             httpxRateLimit,
			"subfinder_rate_limit":         subfinderRateLimit,
			"gau_rate_limit":               gauRateLimit,
			"sublist3r_rate_limit":         sublist3rRateLimit,
			"ctl_rate_limit":               ctlRateLimit,
			"shuffledns_rate_limit":        shufflednsRateLimit,
			"cewl_rate_limit":              cewlRateLimit,
			"gospider_rate_limit":          gospiderRateLimit,
			"subdomainizer_rate_limit":     subdomainizerRateLimit,
			"nuclei_screenshot_rate_limit": nucleiScreenshotRateLimit,
			"custom_user_agent":            customUserAgent.String,
			"custom_header":                customHeader.String,
			"burp_proxy_ip":                burpProxyIP.String,
			"burp_proxy_port":              burpProxyPort,
			"burp_api_ip":                  burpApiIP.String,
			"burp_api_port":                burpApiPort,
			"burp_api_key":                 maskedBurpKey,
			"has_burp_api_key":             hasBurpKey,
		}
	}

	// Return settings as JSON
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(settings)
}

const maskedSecretPlaceholder = "********"

// customHeaderRe is a header name, a colon, and a value with something in it and no line break or
// other control character. Anything else is dropped or refused by the tools, without a word.
var customHeaderRe = regexp.MustCompile("^[!#$%&'*+.^_`|~0-9A-Za-z-]+:[^\\x00-\\x08\\x0A-\\x1F\\x7F]*[^\\s\\x00-\\x1F\\x7F][^\\x00-\\x08\\x0A-\\x1F\\x7F]*$")

func validCustomHeader(header string) bool {
	return header == "" || customHeaderRe.MatchString(header)
}

func updateUserSettings(w http.ResponseWriter, r *http.Request) {
	// Read the request body
	var settings map[string]interface{}
	err := json.NewDecoder(r.Body).Decode(&settings)
	if err != nil {
		http.Error(w, "Invalid request body", http.StatusBadRequest)
		return
	}

	// Never log raw settings payloads: they may include burp_api_key or auth custom_header values.
	log.Println("[SETTINGS] Updating user settings")

	// Checked only when it changes, so an old bad value cannot block saving the other settings.
	if header, ok := settings["custom_header"].(string); ok {
		trimmed := strings.TrimSpace(header)
		if !validCustomHeader(trimmed) {
			stored := ""
			_ = dbPool.QueryRow(r.Context(), `SELECT COALESCE(custom_header, '') FROM user_settings LIMIT 1`).Scan(&stored)
			if header != stored {
				utils.WriteError(w, http.StatusBadRequest, "invalid_custom_header",
					"The custom header needs a name, a colon and a value on one line, such as X-Bug-Bounty: your-handle.")
				return
			}
		}
		settings["custom_header"] = trimmed
	}

	// Preserve the stored burp_api_key when the field is omitted or still holds the masked sentinel.
	burpKeyParam := maskedSecretPlaceholder
	if _, provided := settings["burp_api_key"]; provided {
		rawKey := getStringSetting(settings, "burp_api_key", "")
		if rawKey != "" && rawKey != maskedSecretPlaceholder {
			encKey, encErr := utils.EncryptSecretString("user_settings", "global", "burp_api_key", rawKey)
			if encErr != nil {
				utils.WriteSecretNotSaved(w, encErr)
				return
			}
			burpKeyParam = encKey
		} else {
			burpKeyParam = rawKey
		}
	}

	// Update settings in the database
	_, err = dbPool.Exec(context.Background(), `
		UPDATE user_settings
		SET 
			amass_rate_limit = $1,
			httpx_rate_limit = $2,
			subfinder_rate_limit = $3,
			gau_rate_limit = $4,
			sublist3r_rate_limit = $5,
			ctl_rate_limit = $6,
			shuffledns_rate_limit = $7,
			cewl_rate_limit = $8,
			gospider_rate_limit = $9,
			subdomainizer_rate_limit = $10,
			nuclei_screenshot_rate_limit = $11,
			custom_user_agent = $12,
			custom_header = $13,
			burp_proxy_ip = $14,
			burp_proxy_port = $15,
			burp_api_ip = $16,
			burp_api_port = $17,
			burp_api_key = CASE WHEN $18 = $19 THEN burp_api_key ELSE $18 END,
			updated_at = NOW()
	`,
		getIntSetting(settings, "amass_rate_limit", 10),
		getIntSetting(settings, "httpx_rate_limit", 150),
		getIntSetting(settings, "subfinder_rate_limit", 20),
		getIntSetting(settings, "gau_rate_limit", 10),
		getIntSetting(settings, "sublist3r_rate_limit", 10),
		getIntSetting(settings, "ctl_rate_limit", 10),
		getIntSetting(settings, "shuffledns_rate_limit", 10000),
		getIntSetting(settings, "cewl_rate_limit", 10),
		getIntSetting(settings, "gospider_rate_limit", 5),
		getIntSetting(settings, "subdomainizer_rate_limit", 5),
		getIntSetting(settings, "nuclei_screenshot_rate_limit", 20),
		settings["custom_user_agent"],
		settings["custom_header"],
		getStringSetting(settings, "burp_proxy_ip", "127.0.0.1"),
		getIntSetting(settings, "burp_proxy_port", 8080),
		getStringSetting(settings, "burp_api_ip", "127.0.0.1"),
		getIntSetting(settings, "burp_api_port", 1337),
		burpKeyParam,
		maskedSecretPlaceholder,
	)

	if err != nil {
		log.Printf("Error updating settings: %v", err)
		http.Error(w, "Failed to update settings", http.StatusInternalServerError)
		return
	}

	// Return success response
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	w.Write([]byte(`{"success": true}`))
}

// Helper function to get integer settings with default values
func getIntSetting(settings map[string]interface{}, key string, defaultValue int) int {
	if val, ok := settings[key]; ok {
		switch v := val.(type) {
		case float64:
			return int(v)
		case int:
			return v
		case string:
			if intVal, err := strconv.Atoi(v); err == nil {
				return intVal
			}
		}
	}
	return defaultValue
}

// Helper function to get string settings with default values
func getStringSetting(settings map[string]interface{}, key string, defaultValue string) string {
	if val, ok := settings[key]; ok {
		if strVal, ok := val.(string); ok {
			return strVal
		}
	}
	return defaultValue
}

// getMcpConfig retrieves the MCP server configuration
func getMcpConfig(w http.ResponseWriter, r *http.Request) {
	var config map[string]interface{} = make(map[string]interface{})

	row := dbPool.QueryRow(context.Background(), `
		SELECT enabled, port, max_results, result_truncation_length
		FROM mcp_server_config
		LIMIT 1
	`)

	var enabled bool
	var port, maxResults, resultTruncationLength int

	err := row.Scan(&enabled, &port, &maxResults, &resultTruncationLength)

	if err != nil {
		log.Printf("Error fetching MCP config: %v", err)
		config = map[string]interface{}{
			"enabled":                  true,
			"port":                     3001,
			"max_results":              50,
			"result_truncation_length": 3000,
		}
	} else {
		config = map[string]interface{}{
			"enabled":                  enabled,
			"port":                     port,
			"max_results":              maxResults,
			"result_truncation_length": resultTruncationLength,
		}
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(config)
}

// updateMcpConfig updates the MCP server configuration
func updateMcpConfig(w http.ResponseWriter, r *http.Request) {
	var config map[string]interface{}
	err := json.NewDecoder(r.Body).Decode(&config)
	if err != nil {
		http.Error(w, "Invalid request body", http.StatusBadRequest)
		return
	}

	log.Printf("[MCP Config] POST: %+v", config)

	enabled := true
	if val, ok := config["enabled"]; ok {
		if bVal, ok := val.(bool); ok {
			enabled = bVal
		}
	}

	port := getIntSetting(config, "port", 3001)
	if port < 1024 || port > 65535 {
		http.Error(w, "port must be between 1024 and 65535", http.StatusBadRequest)
		return
	}
	maxResults := getIntSetting(config, "max_results", 50)
	if maxResults < 1 || maxResults > 500 {
		http.Error(w, "max_results must be between 1 and 500", http.StatusBadRequest)
		return
	}
	truncLen := getIntSetting(config, "result_truncation_length", 3000)
	if truncLen < 500 || truncLen > 100000 {
		http.Error(w, "result_truncation_length must be between 500 and 100000", http.StatusBadRequest)
		return
	}

	_, err = dbPool.Exec(context.Background(), `
		UPDATE mcp_server_config SET
			enabled = $1,
			port = $2,
			max_results = $3,
			result_truncation_length = $4,
			updated_at = NOW()
		WHERE id = (SELECT id FROM mcp_server_config LIMIT 1)
	`,
		enabled,
		port,
		maxResults,
		truncLen,
	)

	if err != nil {
		log.Printf("Error updating MCP config: %v", err)
		http.Error(w, "Failed to update MCP config", http.StatusInternalServerError)
		return
	}
	if u := utils.AuthUserFromContext(r.Context()); u != nil {
		utils.RecordSecurityAudit(r.Context(), u.ID, "mcp_config_updated", "mcp_server_config", "global", utils.ClientIPFromRequest(r), map[string]interface{}{
			"enabled": enabled, "port": port, "max_results": maxResults, "result_truncation_length": truncLen,
		})
	}

	getMcpConfig(w, r)
}

// getMcpHealth probes the internal mcp-server container over control-net so the browser Settings UI
// can check MCP availability on both localhost and remote HTTPS VPS deployments without CORS issues.
func getMcpHealth(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	mcpHealthURL := strings.TrimSpace(os.Getenv("MCP_INTERNAL_HEALTH_URL"))
	if mcpHealthURL == "" {
		mcpHealthURL = "http://mcp-server:3001/health"
	}
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, mcpHealthURL, nil)
	if err != nil {
		json.NewEncoder(w).Encode(map[string]interface{}{"online": false})
		return
	}
	client := &http.Client{Timeout: 3 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		json.NewEncoder(w).Encode(map[string]interface{}{"online": false})
		return
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		json.NewEncoder(w).Encode(map[string]interface{}{"online": false})
		return
	}
	var payload map[string]interface{}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&payload); err != nil {
		json.NewEncoder(w).Encode(map[string]interface{}{"online": false})
		return
	}
	payload["online"] = true
	json.NewEncoder(w).Encode(payload)
}

// getAutoScanState retrieves the current auto scan state for a target
func getAutoScanState(w http.ResponseWriter, r *http.Request) {
	vars := mux.Vars(r)
	targetID := vars["target_id"]

	// First try with new columns
	var state struct {
		ID            string    `json:"id"`
		ScopeTargetID string    `json:"scope_target_id"`
		CurrentStep   string    `json:"current_step"`
		IsPaused      bool      `json:"is_paused"`
		IsCancelled   bool      `json:"is_cancelled"`
		CreatedAt     time.Time `json:"created_at"`
		UpdatedAt     time.Time `json:"updated_at"`
	}

	err := dbPool.QueryRow(context.Background(), `
		SELECT id, scope_target_id, current_step, 
		COALESCE((SELECT column_name FROM information_schema.columns WHERE table_name='auto_scan_state' AND column_name='is_paused') IS NOT NULL AND is_paused, false) as is_paused,
		COALESCE((SELECT column_name FROM information_schema.columns WHERE table_name='auto_scan_state' AND column_name='is_cancelled') IS NOT NULL AND is_cancelled, false) as is_cancelled,
		created_at, updated_at
		FROM auto_scan_state
		WHERE scope_target_id = $1
	`, targetID).Scan(&state.ID, &state.ScopeTargetID, &state.CurrentStep, &state.IsPaused, &state.IsCancelled, &state.CreatedAt, &state.UpdatedAt)

	if err != nil {
		if err == pgx.ErrNoRows {
			// No state found, return empty object with IDLE state
			w.Header().Set("Content-Type", "application/json")
			json.NewEncoder(w).Encode(map[string]interface{}{
				"scope_target_id": targetID,
				"current_step":    "idle",
				"is_paused":       false,
				"is_cancelled":    false,
			})
			return
		}

		// If the error is about missing columns, try the fallback query
		if strings.Contains(err.Error(), "column") && (strings.Contains(err.Error(), "is_paused") || strings.Contains(err.Error(), "is_cancelled")) {
			var basicState struct {
				ID            string    `json:"id"`
				ScopeTargetID string    `json:"scope_target_id"`
				CurrentStep   string    `json:"current_step"`
				CreatedAt     time.Time `json:"created_at"`
				UpdatedAt     time.Time `json:"updated_at"`
			}

			fallbackErr := dbPool.QueryRow(context.Background(), `
				SELECT id, scope_target_id, current_step, created_at, updated_at
				FROM auto_scan_state
				WHERE scope_target_id = $1
			`, targetID).Scan(&basicState.ID, &basicState.ScopeTargetID, &basicState.CurrentStep, &basicState.CreatedAt, &basicState.UpdatedAt)

			if fallbackErr == nil {
				// Successfully got basic state, return it with default pause/cancel values
				w.Header().Set("Content-Type", "application/json")
				json.NewEncoder(w).Encode(map[string]interface{}{
					"id":              basicState.ID,
					"scope_target_id": basicState.ScopeTargetID,
					"current_step":    basicState.CurrentStep,
					"is_paused":       false,
					"is_cancelled":    false,
					"created_at":      basicState.CreatedAt,
					"updated_at":      basicState.UpdatedAt,
				})
				return
			}

			// If even the fallback failed with no rows, return idle state
			if fallbackErr == pgx.ErrNoRows {
				w.Header().Set("Content-Type", "application/json")
				json.NewEncoder(w).Encode(map[string]interface{}{
					"scope_target_id": targetID,
					"current_step":    "idle",
					"is_paused":       false,
					"is_cancelled":    false,
				})
				return
			}
		}

		log.Printf("Error fetching auto scan state: %v", err)
		http.Error(w, "Failed to fetch auto scan state", http.StatusInternalServerError)
		return
	}

	// Flags left behind by a run that ended without clearing them do not mean a scan is paused.
	if live, err := utils.AutoScanIsLive(r.Context(), targetID); err == nil && !live && state.CurrentStep != "idle" {
		state.CurrentStep, state.IsPaused, state.IsCancelled = "completed", false, false
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(state)
}

// updateAutoScanState pauses, resumes or cancels the Auto scan running on a target
func updateAutoScanState(w http.ResponseWriter, r *http.Request) {
	targetID := mux.Vars(r)["target_id"]

	// A caller may still send current_step. It is ignored: only the sequencer knows the step.
	var requestData struct {
		IsPaused    bool `json:"is_paused"`
		IsCancelled bool `json:"is_cancelled"`
	}
	if err := json.NewDecoder(r.Body).Decode(&requestData); err != nil {
		http.Error(w, "Invalid request body", http.StatusBadRequest)
		return
	}

	flags, running, err := utils.SetAutoScanFlags(r.Context(), targetID, requestData.IsPaused, requestData.IsCancelled)
	if err != nil {
		log.Printf("Error updating auto scan state: %v", err)
		http.Error(w, "Failed to update auto scan state", http.StatusInternalServerError)
		return
	}
	if !running {
		http.Error(w, "No Auto scan is running on this target, so there is nothing to pause, resume or cancel.", http.StatusConflict)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]interface{}{
		"success":         true,
		"scope_target_id": targetID,
		"current_step":    flags.CurrentStep,
		"is_paused":       flags.IsPaused,
		"is_cancelled":    flags.IsCancelled,
	})
}

func getAutoScanConfig(w http.ResponseWriter, r *http.Request) {
	row := dbPool.QueryRow(context.Background(), `
		SELECT amass, sublist3r, assetfinder, gau, ctl, subfinder, consolidate_httpx_round1, shuffledns, cewl, consolidate_httpx_round2, gospider, subdomainizer, consolidate_httpx_round3, nuclei_screenshot, metadata, COALESCE(nuclei, true), max_consolidated_subdomains, max_live_web_servers
		FROM auto_scan_config
		LIMIT 1
	`)
	var config struct {
		Amass                     bool `json:"amass"`
		Sublist3r                 bool `json:"sublist3r"`
		Assetfinder               bool `json:"assetfinder"`
		Gau                       bool `json:"gau"`
		Ctl                       bool `json:"ctl"`
		Subfinder                 bool `json:"subfinder"`
		ConsolidateHttpxRound1    bool `json:"consolidate_httpx_round1"`
		Shuffledns                bool `json:"shuffledns"`
		Cewl                      bool `json:"cewl"`
		ConsolidateHttpxRound2    bool `json:"consolidate_httpx_round2"`
		Gospider                  bool `json:"gospider"`
		Subdomainizer             bool `json:"subdomainizer"`
		ConsolidateHttpxRound3    bool `json:"consolidate_httpx_round3"`
		NucleiScreenshot          bool `json:"nuclei_screenshot"`
		Metadata                  bool `json:"metadata"`
		Nuclei                    bool `json:"nuclei"`
		MaxConsolidatedSubdomains int  `json:"maxConsolidatedSubdomains"`
		MaxLiveWebServers         int  `json:"maxLiveWebServers"`
	}
	err := row.Scan(
		&config.Amass,
		&config.Sublist3r,
		&config.Assetfinder,
		&config.Gau,
		&config.Ctl,
		&config.Subfinder,
		&config.ConsolidateHttpxRound1,
		&config.Shuffledns,
		&config.Cewl,
		&config.ConsolidateHttpxRound2,
		&config.Gospider,
		&config.Subdomainizer,
		&config.ConsolidateHttpxRound3,
		&config.NucleiScreenshot,
		&config.Metadata,
		&config.Nuclei,
		&config.MaxConsolidatedSubdomains,
		&config.MaxLiveWebServers,
	)
	if err != nil {
		config = struct {
			Amass                     bool `json:"amass"`
			Sublist3r                 bool `json:"sublist3r"`
			Assetfinder               bool `json:"assetfinder"`
			Gau                       bool `json:"gau"`
			Ctl                       bool `json:"ctl"`
			Subfinder                 bool `json:"subfinder"`
			ConsolidateHttpxRound1    bool `json:"consolidate_httpx_round1"`
			Shuffledns                bool `json:"shuffledns"`
			Cewl                      bool `json:"cewl"`
			ConsolidateHttpxRound2    bool `json:"consolidate_httpx_round2"`
			Gospider                  bool `json:"gospider"`
			Subdomainizer             bool `json:"subdomainizer"`
			ConsolidateHttpxRound3    bool `json:"consolidate_httpx_round3"`
			NucleiScreenshot          bool `json:"nuclei_screenshot"`
			Metadata                  bool `json:"metadata"`
			Nuclei                    bool `json:"nuclei"`
			MaxConsolidatedSubdomains int  `json:"maxConsolidatedSubdomains"`
			MaxLiveWebServers         int  `json:"maxLiveWebServers"`
		}{
			Amass: true, Sublist3r: true, Assetfinder: true, Gau: true, Ctl: true, Subfinder: true, ConsolidateHttpxRound1: true, Shuffledns: true, Cewl: true, ConsolidateHttpxRound2: true, Gospider: true, Subdomainizer: true, ConsolidateHttpxRound3: true, NucleiScreenshot: true, Metadata: true, Nuclei: true, MaxConsolidatedSubdomains: 2500, MaxLiveWebServers: 500,
		}
	}
	log.Printf("[AutoScanConfig] GET: %+v", config)
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(config)
}

func updateAutoScanConfig(w http.ResponseWriter, r *http.Request) {
	var config struct {
		Amass                     bool `json:"amass"`
		Sublist3r                 bool `json:"sublist3r"`
		Assetfinder               bool `json:"assetfinder"`
		Gau                       bool `json:"gau"`
		Ctl                       bool `json:"ctl"`
		Subfinder                 bool `json:"subfinder"`
		ConsolidateHttpxRound1    bool `json:"consolidate_httpx_round1"`
		Shuffledns                bool `json:"shuffledns"`
		Cewl                      bool `json:"cewl"`
		ConsolidateHttpxRound2    bool `json:"consolidate_httpx_round2"`
		Gospider                  bool `json:"gospider"`
		Subdomainizer             bool `json:"subdomainizer"`
		ConsolidateHttpxRound3    bool `json:"consolidate_httpx_round3"`
		NucleiScreenshot          bool `json:"nuclei_screenshot"`
		Metadata                  bool `json:"metadata"`
		Nuclei                    bool `json:"nuclei"`
		MaxConsolidatedSubdomains int  `json:"maxConsolidatedSubdomains"`
		MaxLiveWebServers         int  `json:"maxLiveWebServers"`
	}
	if err := json.NewDecoder(r.Body).Decode(&config); err != nil {
		http.Error(w, "Invalid request body", http.StatusBadRequest)
		return
	}
	log.Printf("[AutoScanConfig] POST: %+v", config)
	_, err := dbPool.Exec(context.Background(), `
		UPDATE auto_scan_config SET
			amass = $1,
			sublist3r = $2,
			assetfinder = $3,
			gau = $4,
			ctl = $5,
			subfinder = $6,
			consolidate_httpx_round1 = $7,
			shuffledns = $8,
			cewl = $9,
			consolidate_httpx_round2 = $10,
			gospider = $11,
			subdomainizer = $12,
			consolidate_httpx_round3 = $13,
			nuclei_screenshot = $14,
			metadata = $15,
			nuclei = $16,
			max_consolidated_subdomains = $17,
			max_live_web_servers = $18,
			updated_at = NOW()
		WHERE id = (SELECT id FROM auto_scan_config LIMIT 1)
	`,
		config.Amass,
		config.Sublist3r,
		config.Assetfinder,
		config.Gau,
		config.Ctl,
		config.Subfinder,
		config.ConsolidateHttpxRound1,
		config.Shuffledns,
		config.Cewl,
		config.ConsolidateHttpxRound2,
		config.Gospider,
		config.Subdomainizer,
		config.ConsolidateHttpxRound3,
		config.NucleiScreenshot,
		config.Metadata,
		config.Nuclei,
		config.MaxConsolidatedSubdomains,
		config.MaxLiveWebServers,
	)
	if err != nil {
		http.Error(w, "Failed to update config", http.StatusInternalServerError)
		return
	}
	getAutoScanConfig(w, r)
}

func startAutoScanSession(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ScopeTargetID  string      `json:"scope_target_id"`
		ConfigSnapshot interface{} `json:"config_snapshot"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "Invalid request body", http.StatusBadRequest)
		return
	}
	if strings.TrimSpace(req.ScopeTargetID) == "" {
		http.Error(w, "scope_target_id is required", http.StatusBadRequest)
		return
	}
	var targetType string
	err := dbPool.QueryRow(r.Context(), `SELECT type FROM scope_targets WHERE id::text = $1`, req.ScopeTargetID).Scan(&targetType)
	if err == pgx.ErrNoRows {
		http.Error(w, "This target does not exist. It may have been deleted.", http.StatusNotFound)
		return
	}
	if err != nil {
		log.Printf("[AUTO-SCAN] Could not read target %s: %v", req.ScopeTargetID, err)
		http.Error(w, "Could not read this target. Try again.", http.StatusInternalServerError)
		return
	}
	// Every step works on the subdomains of a domain, so on another target the whole run would fail.
	if targetType != "Wildcard" {
		http.Error(w, "Auto scan works on Wildcard targets only. This is a "+targetType+" target.", http.StatusBadRequest)
		return
	}

	// A caller that sends no snapshot (the assistant does) still gets one, so the history can say
	// which steps were on.
	if snapshot, isObject := req.ConfigSnapshot.(map[string]interface{}); req.ConfigSnapshot == nil || (isObject && len(snapshot) == 0) {
		req.ConfigSnapshot = map[string]interface{}{}
		if config, cfgErr := utils.CurrentAutoScanConfig(); cfgErr == nil {
			req.ConfigSnapshot = config
		}
	}

	// Refuse a second live session rather than racing one, the same way RunFuzzFlow does. The
	// database index is the real guard; this check exists to return an explanation instead of a
	// constraint violation.
	var liveSessionID string
	err = dbPool.QueryRow(context.Background(), `
		SELECT id::text FROM auto_scan_sessions
		WHERE scope_target_id = $1 AND status IN ('pending','running')
		LIMIT 1`, req.ScopeTargetID).Scan(&liveSessionID)
	if err == nil && liveSessionID != "" {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusConflict)
		json.NewEncoder(w).Encode(map[string]interface{}{
			"error":      "auto_scan_already_running",
			"message":    "An auto scan is already running on this target. Cancel it before starting another.",
			"session_id": liveSessionID,
		})
		return
	}

	// Clear the control flags as the run begins. The end of a run clears them too, but a flag left by
	// a run that died would stop this one at its first step.
	if _, err := dbPool.Exec(context.Background(), `
		UPDATE auto_scan_state SET is_paused = false, is_cancelled = false, updated_at = NOW()
		WHERE scope_target_id = $1`, req.ScopeTargetID); err != nil {
		log.Printf("[AUTO-SCAN] Could not clear control flags for %s: %v", req.ScopeTargetID, err)
	}

	var sessionID string
	err = dbPool.QueryRow(context.Background(), `
		INSERT INTO auto_scan_sessions (scope_target_id, config_snapshot, status, started_at, steps_run)
		VALUES ($1, $2, 'running', NOW(), '[]'::jsonb)
		RETURNING id
	`, req.ScopeTargetID, req.ConfigSnapshot).Scan(&sessionID)
	if err != nil {
		// The partial unique index is the authority, so a loser in a genuine race lands here.
		if strings.Contains(err.Error(), "auto_scan_sessions_one_live_per_target") {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusConflict)
			json.NewEncoder(w).Encode(map[string]interface{}{
				"error":   "auto_scan_already_running",
				"message": "An auto scan is already running on this target.",
			})
			return
		}
		log.Printf("[AUTO-SCAN] Failed to create session for %s: %v", req.ScopeTargetID, err)
		http.Error(w, "Failed to create session", http.StatusInternalServerError)
		return
	}
	// The scan now runs here rather than in the browser. This is the whole point of the change: the
	// tab can close, the page can refresh, and the sequence carries on.
	utils.StartAutoScanOrchestrator(sessionID, req.ScopeTargetID)

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]interface{}{"session_id": sessionID})
}

func getAutoScanSession(w http.ResponseWriter, r *http.Request) {
	vars := mux.Vars(r)
	sessionID := vars["id"]
	row := dbPool.QueryRow(context.Background(), `
		SELECT id, scope_target_id, config_snapshot, status, started_at, ended_at, steps_run, COALESCE(skipped_steps, '[]'::jsonb), COALESCE(failed_steps, '{}'::jsonb), error_message, final_consolidated_subdomains, final_live_web_servers
		FROM auto_scan_sessions WHERE id = $1
	`, sessionID)
	var session struct {
		ID                          string      `json:"id"`
		ScopeTargetID               string      `json:"scope_target_id"`
		ConfigSnapshot              interface{} `json:"config_snapshot"`
		Status                      string      `json:"status"`
		StartedAt                   time.Time   `json:"started_at"`
		EndedAt                     *time.Time  `json:"ended_at"`
		StepsRun                    interface{} `json:"steps_run"`
		SkippedSteps                interface{} `json:"skipped_steps"`
		FailedSteps                 interface{} `json:"failed_steps"`
		ErrorMessage                *string     `json:"error_message"`
		FinalConsolidatedSubdomains *int        `json:"final_consolidated_subdomains"`
		FinalLiveWebServers         *int        `json:"final_live_web_servers"`
	}
	err := row.Scan(&session.ID, &session.ScopeTargetID, &session.ConfigSnapshot, &session.Status, &session.StartedAt, &session.EndedAt, &session.StepsRun, &session.SkippedSteps, &session.FailedSteps, &session.ErrorMessage, &session.FinalConsolidatedSubdomains, &session.FinalLiveWebServers)
	if err != nil {
		http.Error(w, "Session not found", http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(session)
}

func listAutoScanSessions(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	u := utils.AuthUserFromContext(ctx)
	targetID := strings.TrimSpace(r.URL.Query().Get("target_id"))

	var (
		rows pgx.Rows
		err  error
	)
	if targetID != "" {
		if u != nil && !u.IsAdmin() {
			allowed, _, _, aerr := utils.CanAccessScopeTarget(ctx, u, targetID, false)
			if aerr != nil || !allowed {
				utils.WriteError(w, http.StatusForbidden, "target_access_denied", "You do not have permission to access this scope target")
				return
			}
		}
		rows, err = dbPool.Query(ctx, `
			SELECT id, scope_target_id, config_snapshot, status, started_at, ended_at, steps_run, COALESCE(skipped_steps, '[]'::jsonb), COALESCE(failed_steps, '{}'::jsonb), error_message, final_consolidated_subdomains, final_live_web_servers
			FROM auto_scan_sessions WHERE scope_target_id = $1 ORDER BY started_at DESC
		`, targetID)
	} else if u != nil && !u.IsAdmin() {
		rows, err = dbPool.Query(ctx, `
			SELECT a.id, a.scope_target_id, a.config_snapshot, a.status, a.started_at, a.ended_at, a.steps_run, COALESCE(a.skipped_steps, '[]'::jsonb), COALESCE(a.failed_steps, '{}'::jsonb), a.error_message, a.final_consolidated_subdomains, a.final_live_web_servers
			FROM auto_scan_sessions a
			JOIN scope_targets st ON st.id = a.scope_target_id
			WHERE COALESCE(st.visibility, 'workspace') = 'workspace'
			   OR st.created_by = $1::uuid
			   OR EXISTS (SELECT 1 FROM scope_target_members m WHERE m.scope_target_id = st.id AND m.user_id = $1::uuid)
			ORDER BY a.started_at DESC
			LIMIT 100
		`, u.ID)
	} else {
		rows, err = dbPool.Query(ctx, `
			SELECT id, scope_target_id, config_snapshot, status, started_at, ended_at, steps_run, COALESCE(skipped_steps, '[]'::jsonb), COALESCE(failed_steps, '{}'::jsonb), error_message, final_consolidated_subdomains, final_live_web_servers
			FROM auto_scan_sessions ORDER BY started_at DESC LIMIT 100
		`)
	}
	if err != nil {
		http.Error(w, "Failed to list sessions", http.StatusInternalServerError)
		return
	}
	defer rows.Close()
	var sessions []interface{}
	for rows.Next() {
		var session struct {
			ID                          string      `json:"id"`
			ScopeTargetID               string      `json:"scope_target_id"`
			ConfigSnapshot              interface{} `json:"config_snapshot"`
			Status                      string      `json:"status"`
			StartedAt                   time.Time   `json:"started_at"`
			EndedAt                     *time.Time  `json:"ended_at"`
			StepsRun                    interface{} `json:"steps_run"`
			SkippedSteps                interface{} `json:"skipped_steps"`
			FailedSteps                 interface{} `json:"failed_steps"`
			ErrorMessage                *string     `json:"error_message"`
			FinalConsolidatedSubdomains *int        `json:"final_consolidated_subdomains"`
			FinalLiveWebServers         *int        `json:"final_live_web_servers"`
		}
		err := rows.Scan(&session.ID, &session.ScopeTargetID, &session.ConfigSnapshot, &session.Status, &session.StartedAt, &session.EndedAt, &session.StepsRun, &session.SkippedSteps, &session.FailedSteps, &session.ErrorMessage, &session.FinalConsolidatedSubdomains, &session.FinalLiveWebServers)
		if err == nil {
			sessions = append(sessions, session)
		}
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(sessions)
}

func cancelAutoScanSession(w http.ResponseWriter, r *http.Request) {
	vars := mux.Vars(r)
	sessionID := vars["id"]
	log.Printf("Cancelling session %s", sessionID)

	res, statusCode, err := utils.CancelScan(
		r.Context(),
		utils.AuthUserFromContext(r.Context()),
		"auto_scan",
		sessionID,
		utils.ClientIPFromRequest(r),
		utils.CancelOptions{},
	)
	if err != nil {
		log.Printf("Error cancelling session %s: %v", sessionID, err)
		http.Error(w, err.Error(), statusCode)
		return
	}
	if res.AlreadyFinished && res.Status == "completed" {
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(`{"success": true, "status": "completed", "message": "Session already completed"}`))
		return
	}
	w.WriteHeader(http.StatusOK)
	w.Write([]byte(fmt.Sprintf(`{"success": true, "status": "%s"}`, res.Status)))
}

func updateAutoScanSessionFinalStats(w http.ResponseWriter, r *http.Request) {
	vars := mux.Vars(r)
	sessionID := vars["id"]
	log.Printf("Updating final stats for session %s", sessionID)

	var payload struct {
		FinalConsolidatedSubdomains *int   `json:"final_consolidated_subdomains"`
		FinalLiveWebServers         *int   `json:"final_live_web_servers"`
		ScopeTargetID               string `json:"scope_target_id"`
	}
	if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
		log.Printf("Error decoding request body: %v", err)
		http.Error(w, "Invalid request body", http.StatusBadRequest)
		return
	}

	log.Printf("Final stats: subdomains=%v, webservers=%v, scope_target_id=%s",
		payload.FinalConsolidatedSubdomains, payload.FinalLiveWebServers, payload.ScopeTargetID)

	// First, verify this session belongs to this scope target to prevent cross-target modification
	var scopeTargetID string
	err := dbPool.QueryRow(context.Background(), `
		SELECT scope_target_id FROM auto_scan_sessions WHERE id = $1
	`, sessionID).Scan(&scopeTargetID)

	if err != nil {
		log.Printf("Error fetching session: %v", err)
		http.Error(w, "Session not found", http.StatusNotFound)
		return
	}

	// Ensure the scope_target_id in the request matches the one in the database
	if payload.ScopeTargetID != "" && scopeTargetID != payload.ScopeTargetID {
		log.Printf("Scope target ID mismatch: %s (request) vs %s (database)", payload.ScopeTargetID, scopeTargetID)
		http.Error(w, "Scope target ID mismatch", http.StatusBadRequest)
		return
	}

	_, err = dbPool.Exec(context.Background(), `
		UPDATE auto_scan_sessions
		SET final_consolidated_subdomains = $1, 
		    final_live_web_servers = $2, 
		    ended_at = COALESCE(ended_at, NOW()),
		    status = CASE WHEN status IN ('pending','running') THEN 'completed' ELSE status END
		WHERE id = $3
	`, payload.FinalConsolidatedSubdomains, payload.FinalLiveWebServers, sessionID)

	if err != nil {
		log.Printf("Error updating session stats: %v", err)
		http.Error(w, "Failed to update session stats", http.StatusInternalServerError)
		return
	}

	// Verify the update was successful
	var status string
	err = dbPool.QueryRow(context.Background(), `SELECT status FROM auto_scan_sessions WHERE id = $1`, sessionID).Scan(&status)
	if err != nil {
		log.Printf("Error verifying session update: %v", err)
	} else {
		log.Printf("Session %s status after update: %s", sessionID, status)
	}

	w.Header().Set("Content-Type", "application/json")
	w.Write([]byte(`{"success": true, "status": "completed"}`))
}

func createGoogleDorkingDomain(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ScopeTargetID string `json:"scope_target_id"`
		Domain        string `json:"domain"`
	}

	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "Invalid request body", http.StatusBadRequest)
		return
	}

	if req.ScopeTargetID == "" || req.Domain == "" {
		http.Error(w, "scope_target_id and domain are required", http.StatusBadRequest)
		return
	}

	domain, err := utils.NormalizeCompanyDomain(req.Domain)
	if err != nil {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		json.NewEncoder(w).Encode(map[string]string{"message": err.Error()})
		return
	}
	req.Domain = domain

	// Check if domain already exists for this scope target
	var existingCount int
	err = dbPool.QueryRow(context.Background(), `
		SELECT COUNT(*) FROM google_dorking_domains
		WHERE scope_target_id = $1 AND LOWER(domain) = LOWER($2)
	`, req.ScopeTargetID, req.Domain).Scan(&existingCount)

	if err != nil {
		log.Printf("Error checking existing domain: %v", err)
		http.Error(w, "Database error", http.StatusInternalServerError)
		return
	}

	if existingCount > 0 {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusConflict)
		json.NewEncoder(w).Encode(map[string]string{
			"message": fmt.Sprintf("Domain \"%s\" already exists for this target", req.Domain),
		})
		return
	}

	// Insert the domain
	var domainID string
	err = dbPool.QueryRow(context.Background(), `
		INSERT INTO google_dorking_domains (scope_target_id, domain, created_at)
		VALUES ($1, $2, NOW())
		RETURNING id
	`, req.ScopeTargetID, req.Domain).Scan(&domainID)

	if err != nil {
		log.Printf("Error creating Google dorking domain: %v", err)
		http.Error(w, "Failed to create domain", http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	json.NewEncoder(w).Encode(map[string]interface{}{
		"id":              domainID,
		"scope_target_id": req.ScopeTargetID,
		"domain":          req.Domain,
		"success":         true,
	})
}

func getGoogleDorkingDomains(w http.ResponseWriter, r *http.Request) {
	vars := mux.Vars(r)
	targetID := vars["target_id"]

	if targetID == "" {
		http.Error(w, "target_id is required", http.StatusBadRequest)
		return
	}

	rows, err := dbPool.Query(context.Background(), `
		SELECT id, scope_target_id, domain, created_at
		FROM google_dorking_domains
		WHERE scope_target_id = $1
		ORDER BY created_at DESC
	`, targetID)

	if err != nil {
		log.Printf("Error fetching Google dorking domains: %v", err)
		http.Error(w, "Failed to fetch domains", http.StatusInternalServerError)
		return
	}
	defer rows.Close()

	var domains []map[string]interface{}
	for rows.Next() {
		var domain struct {
			ID            string    `json:"id"`
			ScopeTargetID string    `json:"scope_target_id"`
			Domain        string    `json:"domain"`
			CreatedAt     time.Time `json:"created_at"`
		}

		err := rows.Scan(&domain.ID, &domain.ScopeTargetID, &domain.Domain, &domain.CreatedAt)
		if err != nil {
			log.Printf("Error scanning Google dorking domain: %v", err)
			continue
		}

		domains = append(domains, map[string]interface{}{
			"id":              domain.ID,
			"scope_target_id": domain.ScopeTargetID,
			"domain":          domain.Domain,
			"created_at":      domain.CreatedAt,
		})
	}

	if domains == nil {
		domains = []map[string]interface{}{}
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(domains)
}

// deleteManualCompanyDomain deletes one row of a hand-made domain list, and the domain from the
// consolidated list when nothing else holds it.
func deleteManualCompanyDomain(table, domainID string) (int64, error) {
	ctx := context.Background()
	var scopeTargetID string
	err := dbPool.QueryRow(ctx, `SELECT scope_target_id::text FROM `+table+` WHERE id = $1`, domainID).Scan(&scopeTargetID)
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	var deleted int64
	err = utils.TrimCompanyDomains(ctx, scopeTargetID, func() error {
		result, err := dbPool.Exec(ctx, `DELETE FROM `+table+` WHERE id = $1`, domainID)
		deleted = result.RowsAffected()
		return err
	})
	return deleted, err
}

func deleteGoogleDorkingDomain(w http.ResponseWriter, r *http.Request) {
	vars := mux.Vars(r)
	domainID := vars["domain_id"]

	if domainID == "" {
		http.Error(w, "domain_id is required", http.StatusBadRequest)
		return
	}

	rowsAffected, err := deleteManualCompanyDomain("google_dorking_domains", domainID)
	if err != nil {
		log.Printf("Error deleting Google dorking domain: %v", err)
		http.Error(w, "Failed to delete domain", http.StatusInternalServerError)
		return
	}

	if rowsAffected == 0 {
		http.Error(w, "Domain not found", http.StatusNotFound)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	json.NewEncoder(w).Encode(map[string]interface{}{
		"success": true,
		"message": "Domain deleted successfully",
	})
}

func createReverseWhoisDomain(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ScopeTargetID string `json:"scope_target_id"`
		Domain        string `json:"domain"`
	}

	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "Invalid request body", http.StatusBadRequest)
		return
	}

	if req.ScopeTargetID == "" || req.Domain == "" {
		http.Error(w, "scope_target_id and domain are required", http.StatusBadRequest)
		return
	}

	domain, err := utils.NormalizeCompanyDomain(req.Domain)
	if err != nil {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		json.NewEncoder(w).Encode(map[string]string{"message": err.Error()})
		return
	}
	req.Domain = domain

	// Check if domain already exists for this scope target
	var existingCount int
	err = dbPool.QueryRow(context.Background(), `
		SELECT COUNT(*) FROM reverse_whois_domains
		WHERE scope_target_id = $1 AND LOWER(domain) = LOWER($2)
	`, req.ScopeTargetID, req.Domain).Scan(&existingCount)

	if err != nil {
		log.Printf("Error checking existing reverse whois domain: %v", err)
		http.Error(w, "Database error", http.StatusInternalServerError)
		return
	}

	if existingCount > 0 {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusConflict)
		json.NewEncoder(w).Encode(map[string]string{
			"message": fmt.Sprintf("Domain \"%s\" already exists for this target", req.Domain),
		})
		return
	}

	// Insert the domain
	var domainID string
	err = dbPool.QueryRow(context.Background(), `
		INSERT INTO reverse_whois_domains (scope_target_id, domain, created_at)
		VALUES ($1, $2, NOW())
		RETURNING id
	`, req.ScopeTargetID, req.Domain).Scan(&domainID)

	if err != nil {
		log.Printf("Error creating reverse whois domain: %v", err)
		http.Error(w, "Failed to create domain", http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	json.NewEncoder(w).Encode(map[string]interface{}{
		"id":              domainID,
		"scope_target_id": req.ScopeTargetID,
		"domain":          req.Domain,
		"success":         true,
	})
}

func getReverseWhoisDomains(w http.ResponseWriter, r *http.Request) {
	vars := mux.Vars(r)
	targetID := vars["target_id"]

	if targetID == "" {
		http.Error(w, "target_id is required", http.StatusBadRequest)
		return
	}

	rows, err := dbPool.Query(context.Background(), `
		SELECT id, scope_target_id, domain, created_at
		FROM reverse_whois_domains
		WHERE scope_target_id = $1
		ORDER BY created_at DESC
	`, targetID)

	if err != nil {
		log.Printf("Error fetching reverse whois domains: %v", err)
		http.Error(w, "Failed to fetch domains", http.StatusInternalServerError)
		return
	}
	defer rows.Close()

	var domains []map[string]interface{}
	for rows.Next() {
		var domain struct {
			ID            string    `json:"id"`
			ScopeTargetID string    `json:"scope_target_id"`
			Domain        string    `json:"domain"`
			CreatedAt     time.Time `json:"created_at"`
		}

		err := rows.Scan(&domain.ID, &domain.ScopeTargetID, &domain.Domain, &domain.CreatedAt)
		if err != nil {
			log.Printf("Error scanning reverse whois domain: %v", err)
			continue
		}

		domains = append(domains, map[string]interface{}{
			"id":              domain.ID,
			"scope_target_id": domain.ScopeTargetID,
			"domain":          domain.Domain,
			"created_at":      domain.CreatedAt,
		})
	}

	if domains == nil {
		domains = []map[string]interface{}{}
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(domains)
}

func deleteReverseWhoisDomain(w http.ResponseWriter, r *http.Request) {
	vars := mux.Vars(r)
	domainID := vars["domain_id"]

	if domainID == "" {
		http.Error(w, "domain_id is required", http.StatusBadRequest)
		return
	}

	rowsAffected, err := deleteManualCompanyDomain("reverse_whois_domains", domainID)
	if err != nil {
		log.Printf("Error deleting reverse whois domain: %v", err)
		http.Error(w, "Failed to delete domain", http.StatusInternalServerError)
		return
	}

	if rowsAffected == 0 {
		http.Error(w, "Domain not found", http.StatusNotFound)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	json.NewEncoder(w).Encode(map[string]interface{}{
		"success": true,
		"message": "Domain deleted successfully",
	})
}

func getAPIKeys(w http.ResponseWriter, r *http.Request) {
	rows, err := dbPool.Query(context.Background(), `
		SELECT id, tool_name, api_key_name, api_key_value, is_selected, created_at, updated_at
		FROM api_keys
		ORDER BY tool_name, api_key_name
	`)
	if err != nil {
		log.Printf("Error fetching API keys: %v", err)
		http.Error(w, "Failed to fetch API keys", http.StatusInternalServerError)
		return
	}
	defer rows.Close()

	var apiKeys []map[string]interface{}
	for rows.Next() {
		var id, toolName, apiKeyName, apiKeyValue string
		var isSelected bool
		var createdAt, updatedAt time.Time

		err := rows.Scan(&id, &toolName, &apiKeyName, &apiKeyValue, &isSelected, &createdAt, &updatedAt)
		if err != nil {
			log.Printf("Error scanning API key row: %v", err)
			continue
		}

		var keyValues struct {
			APIKey    string `json:"api_key"`
			AppID     string `json:"app_id"`
			AppSecret string `json:"app_secret"`
		}
		// A key that cannot be read is listed too, without its values. It is still there, and its name is taken.
		unreadable := false
		decKeyValue, derr := utils.DecryptSecretString("api_keys", id, "api_key_value", apiKeyValue)
		if derr == nil {
			derr = json.Unmarshal([]byte(decKeyValue), &keyValues)
		}
		if derr != nil {
			log.Printf("Error reading API key row %s: %v", id, derr)
			unreadable = true
		}

		// Mask sensitive values
		if keyValues.APIKey != "" {
			if len(keyValues.APIKey) > 4 {
				keyValues.APIKey = strings.Repeat("*", len(keyValues.APIKey)-4) + keyValues.APIKey[len(keyValues.APIKey)-4:]
			} else {
				keyValues.APIKey = strings.Repeat("*", len(keyValues.APIKey))
			}
		}
		if keyValues.AppID != "" {
			if len(keyValues.AppID) > 4 {
				keyValues.AppID = strings.Repeat("*", len(keyValues.AppID)-4) + keyValues.AppID[len(keyValues.AppID)-4:]
			} else {
				keyValues.AppID = strings.Repeat("*", len(keyValues.AppID))
			}
		}
		if keyValues.AppSecret != "" {
			if len(keyValues.AppSecret) > 4 {
				keyValues.AppSecret = strings.Repeat("*", len(keyValues.AppSecret)-4) + keyValues.AppSecret[len(keyValues.AppSecret)-4:]
			} else {
				keyValues.AppSecret = strings.Repeat("*", len(keyValues.AppSecret))
			}
		}

		apiKeys = append(apiKeys, map[string]interface{}{
			"id":           id,
			"tool_name":    toolName,
			"api_key_name": apiKeyName,
			"key_values":   keyValues,
			"unreadable":   unreadable,
			"is_selected":  isSelected,
			"created_at":   createdAt,
			"updated_at":   updatedAt,
		})
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(apiKeys)
}

func keyNameTakenMessage(provider, name string) string {
	return fmt.Sprintf("There is already a key named %q for %s. Use another name, or replace that key in Settings, API keys.", name, provider)
}

func createAPIKey(w http.ResponseWriter, r *http.Request) {
	var request struct {
		ToolName  string `json:"tool_name"`
		KeyName   string `json:"api_key_name"`
		KeyValues struct {
			APIKey    string `json:"api_key"`
			AppID     string `json:"app_id"`
			AppSecret string `json:"app_secret"`
		} `json:"key_values"`
	}

	if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
		log.Printf("[ERROR] Failed to decode API key request: %v", err)
		http.Error(w, "Invalid request body", http.StatusBadRequest)
		return
	}

	// Log metadata only (never log raw API keys or secrets).
	log.Printf("[DEBUG] Incoming API key request: tool=%s key_name=%s", request.ToolName, request.KeyName)

	// Validate required fields
	if request.ToolName == "" || request.KeyName == "" {
		log.Printf("[ERROR] Missing required fields - Tool Name: %v, Key Name: %v", request.ToolName == "", request.KeyName == "")
		http.Error(w, "Missing required fields", http.StatusBadRequest)
		return
	}

	// Validate key values based on tool type
	if request.ToolName == "Censys" {
		if request.KeyValues.AppID == "" || request.KeyValues.AppSecret == "" {
			log.Printf("[ERROR] Missing Censys credentials - App ID: %v, App Secret: %v", request.KeyValues.AppID == "", request.KeyValues.AppSecret == "")
			http.Error(w, "Missing Censys credentials", http.StatusBadRequest)
			return
		}
	} else {
		if request.KeyValues.APIKey == "" {
			log.Printf("[ERROR] Missing API key for tool: %s", request.ToolName)
			http.Error(w, "Missing API key", http.StatusBadRequest)
			return
		}
	}

	// Convert key_values to JSON string and encrypt at rest with row-bound AAD
	keyValuesJSON, err := json.Marshal(request.KeyValues)
	if err != nil {
		log.Printf("[ERROR] Failed to marshal key values: %v", err)
		http.Error(w, "Failed to process key values", http.StatusInternalServerError)
		return
	}

	rowID := uuid.New().String()
	encKeyValue, encErr := utils.EncryptSecretString("api_keys", rowID, "api_key_value", string(keyValuesJSON))
	if encErr != nil {
		utils.WriteSecretNotSaved(w, encErr)
		return
	}

	log.Printf("[DEBUG] Storing API key in database: tool=%s key_name=%s", request.ToolName, request.KeyName)

	// The first key of a tool is chosen at once, so adding a second one later does not switch the scans to it.
	_, err = dbPool.Exec(context.Background(), `
		INSERT INTO api_keys (id, tool_name, api_key_name, api_key_value, is_selected)
		VALUES ($1, $2::text, $3, $4, NOT EXISTS (SELECT 1 FROM api_keys WHERE tool_name = $2::text))
	`, rowID, request.ToolName, request.KeyName, encKeyValue)

	if err != nil {
		// Check if this is a unique constraint violation
		if strings.Contains(err.Error(), "unique constraint") {
			log.Printf("[ERROR] API key with name '%s' already exists for tool '%s'", request.KeyName, request.ToolName)
			utils.WriteError(w, http.StatusConflict, "key_name_taken", keyNameTakenMessage(request.ToolName, request.KeyName))
			return
		}
		// Any other database error
		log.Printf("[ERROR] Failed to store API key: %v", err)
		http.Error(w, "Failed to store API key", http.StatusInternalServerError)
		return
	}

	log.Printf("[DEBUG] API key stored successfully")
	w.WriteHeader(http.StatusCreated)
}

func updateAPIKey(w http.ResponseWriter, r *http.Request) {
	vars := mux.Vars(r)
	id := vars["id"]

	var request struct {
		APIKeyName  string `json:"api_key_name"`
		APIKeyValue string `json:"api_key_value"`
	}

	err := json.NewDecoder(r.Body).Decode(&request)
	if err != nil {
		http.Error(w, "Invalid request body", http.StatusBadRequest)
		return
	}

	if request.APIKeyName == "" || request.APIKeyValue == "" {
		http.Error(w, "api_key_name and api_key_value are required", http.StatusBadRequest)
		return
	}

	encKeyValue, encErr := utils.EncryptSecretString("api_keys", id, "api_key_value", request.APIKeyValue)
	if encErr != nil {
		utils.WriteSecretNotSaved(w, encErr)
		return
	}

	result, err := dbPool.Exec(context.Background(), `
		UPDATE api_keys 
		SET api_key_name = $1, api_key_value = $2, updated_at = NOW()
		WHERE id = $3
	`, request.APIKeyName, encKeyValue, id)

	if err != nil {
		log.Printf("Error updating API key: %v", err)
		http.Error(w, "Failed to update API key", http.StatusInternalServerError)
		return
	}

	rowsAffected := result.RowsAffected()
	if rowsAffected == 0 {
		http.Error(w, "API key not found", http.StatusNotFound)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]string{"message": "API key updated successfully"})
}

func deleteAPIKey(w http.ResponseWriter, r *http.Request) {
	vars := mux.Vars(r)
	id := vars["id"]

	result, err := dbPool.Exec(context.Background(), `
		DELETE FROM api_keys WHERE id = $1
	`, id)

	if err != nil {
		log.Printf("Error deleting API key: %v", err)
		http.Error(w, "Failed to delete API key", http.StatusInternalServerError)
		return
	}

	rowsAffected := result.RowsAffected()
	if rowsAffected == 0 {
		http.Error(w, "API key not found", http.StatusNotFound)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]string{"message": "API key deleted successfully"})
}

func getAiAPIKeys(w http.ResponseWriter, r *http.Request) {
	rows, err := dbPool.Query(context.Background(), `
		SELECT id, provider, api_key_name, key_values, created_at, updated_at
		FROM ai_api_keys
		ORDER BY provider, api_key_name
	`)
	if err != nil {
		log.Printf("Error fetching AI API keys: %v", err)
		http.Error(w, "Failed to fetch AI API keys", http.StatusInternalServerError)
		return
	}
	defer rows.Close()

	var aiApiKeys []map[string]interface{}
	for rows.Next() {
		var id, provider, apiKeyName, keyValuesJSON string
		var createdAt, updatedAt time.Time

		err := rows.Scan(&id, &provider, &apiKeyName, &keyValuesJSON, &createdAt, &updatedAt)
		if err != nil {
			log.Printf("Error scanning AI API key row: %v", err)
			continue
		}

		var keyValues map[string]interface{}
		unreadable := false
		decJSON, derr := utils.DecryptSecretString("ai_api_keys", id, "key_values", keyValuesJSON)
		if derr == nil {
			derr = json.Unmarshal([]byte(decJSON), &keyValues)
		}
		if derr != nil {
			log.Printf("Error reading AI key row %s: %v", id, derr)
			unreadable = true
		}

		// Mask sensitive values
		maskedKeyValues := make(map[string]interface{})
		for key, value := range keyValues {
			if strValue, ok := value.(string); ok && strValue != "" {
				if len(strValue) > 4 {
					maskedKeyValues[key] = strings.Repeat("*", len(strValue)-4) + strValue[len(strValue)-4:]
				} else {
					maskedKeyValues[key] = strings.Repeat("*", len(strValue))
				}
			} else {
				maskedKeyValues[key] = value
			}
		}

		aiApiKeys = append(aiApiKeys, map[string]interface{}{
			"id":           id,
			"provider":     provider,
			"api_key_name": apiKeyName,
			"key_values":   maskedKeyValues,
			"unreadable":   unreadable,
			"created_at":   createdAt,
			"updated_at":   updatedAt,
		})
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(aiApiKeys)
}

func createAiAPIKey(w http.ResponseWriter, r *http.Request) {
	var request struct {
		Provider  string                 `json:"provider"`
		KeyName   string                 `json:"api_key_name"`
		KeyValues map[string]interface{} `json:"key_values"`
	}

	if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
		log.Printf("[ERROR] Failed to decode AI API key request: %v", err)
		http.Error(w, "Invalid request body", http.StatusBadRequest)
		return
	}

	// Log the incoming request data
	log.Printf("[DEBUG] Incoming AI API key request:")
	log.Printf("  Provider: %s", request.Provider)
	log.Printf("  Key Name: %s", request.KeyName)

	// Validate required fields
	if request.Provider == "" || request.KeyName == "" {
		log.Printf("[ERROR] Missing required fields - Provider: %v, Key Name: %v", request.Provider == "", request.KeyName == "")
		http.Error(w, "Missing required fields", http.StatusBadRequest)
		return
	}

	// Validate that API key is provided for all providers
	if apiKey, ok := request.KeyValues["api_key"].(string); !ok || apiKey == "" {
		log.Printf("[ERROR] Missing API key for provider: %s", request.Provider)
		http.Error(w, "Missing API key", http.StatusBadRequest)
		return
	}

	// Convert key_values to JSON string and encrypt at rest with row-bound AAD
	keyValuesJSON, err := json.Marshal(request.KeyValues)
	if err != nil {
		log.Printf("[ERROR] Failed to marshal AI key values: %v", err)
		http.Error(w, "Failed to process key values", http.StatusInternalServerError)
		return
	}

	rowID := uuid.New().String()
	encKeyValues, encErr := utils.EncryptSecretString("ai_api_keys", rowID, "key_values", string(keyValuesJSON))
	if encErr != nil {
		utils.WriteSecretNotSaved(w, encErr)
		return
	}

	// Log the data being stored
	log.Printf("[DEBUG] Storing AI API key in database:")
	log.Printf("  Provider: %s", request.Provider)
	log.Printf("  Key Name: %s", request.KeyName)

	// Try to insert the AI API key
	_, err = dbPool.Exec(context.Background(), `
		INSERT INTO ai_api_keys (id, provider, api_key_name, key_values)
		VALUES ($1, $2, $3, $4)
	`, rowID, request.Provider, request.KeyName, encKeyValues)

	if err != nil {
		// Check if this is a unique constraint violation
		if strings.Contains(err.Error(), "unique constraint") {
			log.Printf("[ERROR] AI API key with name '%s' already exists for provider '%s'", request.KeyName, request.Provider)
			utils.WriteError(w, http.StatusConflict, "key_name_taken", keyNameTakenMessage(request.Provider, request.KeyName))
			return
		}
		// Any other database error
		log.Printf("[ERROR] Failed to store AI API key: %v", err)
		http.Error(w, "Failed to store AI API key", http.StatusInternalServerError)
		return
	}

	log.Printf("[DEBUG] AI API key stored successfully")
	w.WriteHeader(http.StatusCreated)
}

func updateAiAPIKey(w http.ResponseWriter, r *http.Request) {
	vars := mux.Vars(r)
	id := vars["id"]

	var request struct {
		APIKeyName string                 `json:"api_key_name"`
		KeyValues  map[string]interface{} `json:"key_values"`
	}

	if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
		http.Error(w, "Invalid request body", http.StatusBadRequest)
		return
	}

	// Anything less would replace the stored key with nothing.
	if apiKey, _ := request.KeyValues["api_key"].(string); apiKey == "" || request.APIKeyName == "" {
		http.Error(w, "api_key_name and key_values.api_key are required", http.StatusBadRequest)
		return
	}

	// Convert key_values to JSON string and encrypt at rest
	keyValuesJSON, err := json.Marshal(request.KeyValues)
	if err != nil {
		http.Error(w, "Failed to process key values", http.StatusInternalServerError)
		return
	}

	encKeyValues, encErr := utils.EncryptSecretString("ai_api_keys", id, "key_values", string(keyValuesJSON))
	if encErr != nil {
		utils.WriteSecretNotSaved(w, encErr)
		return
	}

	result, err := dbPool.Exec(context.Background(), `
		UPDATE ai_api_keys 
		SET api_key_name = $1, key_values = $2, updated_at = NOW()
		WHERE id = $3
	`, request.APIKeyName, encKeyValues, id)

	if err != nil {
		log.Printf("Error updating AI API key: %v", err)
		http.Error(w, "Failed to update AI API key", http.StatusInternalServerError)
		return
	}

	rowsAffected := result.RowsAffected()
	if rowsAffected == 0 {
		http.Error(w, "AI API key not found", http.StatusNotFound)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]string{"message": "AI API key updated successfully"})
}

func deleteAiAPIKey(w http.ResponseWriter, r *http.Request) {
	vars := mux.Vars(r)
	id := vars["id"]

	result, err := dbPool.Exec(context.Background(), `
		DELETE FROM ai_api_keys WHERE id = $1
	`, id)

	if err != nil {
		log.Printf("Error deleting AI API key: %v", err)
		http.Error(w, "Failed to delete AI API key", http.StatusInternalServerError)
		return
	}

	rowsAffected := result.RowsAffected()
	if rowsAffected == 0 {
		http.Error(w, "AI API key not found", http.StatusNotFound)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]string{"message": "AI API key deleted successfully"})
}

func getCompanyDomainsByTool(w http.ResponseWriter, r *http.Request) {
	vars := mux.Vars(r)
	scopeTargetID := vars["scope_target_id"]
	tool := vars["tool"]

	if scopeTargetID == "" || tool == "" {
		http.Error(w, "scope_target_id and tool are required", http.StatusBadRequest)
		return
	}

	var domains []string
	var err error

	switch tool {
	case "google_dorking":
		domains, err = utils.GetGoogleDorkingDomainsForTool(scopeTargetID)
	case "reverse_whois":
		domains, err = utils.GetReverseWhoisDomainsForTool(scopeTargetID)
	case "ctl_company":
		domains, err = utils.GetCTLCompanyDomainsForTool(scopeTargetID)
	case "securitytrails_company":
		domains, err = utils.GetSecurityTrailsCompanyDomainsForTool(scopeTargetID)
	case "censys_company":
		domains, err = utils.GetCensysCompanyDomainsForTool(scopeTargetID)
	case "github_recon":
		domains, err = utils.GetGitHubReconDomainsForTool(scopeTargetID)
	case "shodan_company":
		domains, err = utils.GetShodanCompanyDomainsForTool(scopeTargetID)
	case "live_web_servers":
		domains, err = utils.GetLiveWebServerDomainsForTool(scopeTargetID)
	default:
		http.Error(w, "Invalid tool specified", http.StatusBadRequest)
		return
	}

	if err != nil {
		log.Printf("Error fetching domains for tool %s: %v", tool, err)
		http.Error(w, "Failed to fetch domains", http.StatusInternalServerError)
		return
	}

	if domains == nil {
		domains = []string{}
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]interface{}{
		"domains": domains,
		"count":   len(domains),
	})
}

func deleteCompanyDomainFromTool(w http.ResponseWriter, r *http.Request) {
	vars := mux.Vars(r)
	scopeTargetID := vars["scope_target_id"]
	tool := vars["tool"]
	domain := vars["domain"]

	log.Printf("[DOMAIN-API] [DEBUG] Individual delete request: scope_target_id=%s, tool=%s, domain='%s'", scopeTargetID, tool, domain)

	if scopeTargetID == "" || tool == "" || domain == "" {
		log.Printf("[DOMAIN-API] [ERROR] Missing required parameters: scope_target_id='%s', tool='%s', domain='%s'", scopeTargetID, tool, domain)
		http.Error(w, "scope_target_id, tool, and domain are required", http.StatusBadRequest)
		return
	}

	var err error
	var success bool

	log.Printf("[DOMAIN-API] [DEBUG] Processing individual delete for tool: %s, domain: '%s'", tool, domain)

	deleteDomain, known := map[string]func(string, string) (bool, error){
		"google_dorking":         utils.DeleteGoogleDorkingDomainFromTool,
		"reverse_whois":          utils.DeleteReverseWhoisDomainFromTool,
		"ctl_company":            utils.DeleteCTLCompanyDomainFromTool,
		"securitytrails_company": utils.DeleteSecurityTrailsCompanyDomainFromTool,
		"censys_company":         utils.DeleteCensysCompanyDomainFromTool,
		"github_recon":           utils.DeleteGitHubReconDomainFromTool,
		"shodan_company":         utils.DeleteShodanCompanyDomainFromTool,
		"live_web_servers":       utils.DeleteLiveWebServerDomainFromTool,
	}[tool]
	if !known {
		log.Printf("[DOMAIN-API] [ERROR] Invalid tool specified: %s", tool)
		http.Error(w, "Invalid tool specified", http.StatusBadRequest)
		return
	}
	err = utils.TrimCompanyDomains(context.Background(), scopeTargetID, func() error {
		var err error
		success, err = deleteDomain(scopeTargetID, domain)
		return err
	})

	if err != nil {
		log.Printf("[DOMAIN-API] [ERROR] Error deleting domain '%s' from tool %s: %v", domain, tool, err)
		http.Error(w, "Failed to delete domain", http.StatusInternalServerError)
		return
	}

	if !success {
		log.Printf("[DOMAIN-API] [WARNING] Domain '%s' not found in tool %s", domain, tool)
		http.Error(w, "Domain not found", http.StatusNotFound)
		return
	}

	log.Printf("[DOMAIN-API] [INFO] Successfully deleted domain '%s' from tool %s", domain, tool)

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	json.NewEncoder(w).Encode(map[string]interface{}{
		"success": true,
		"message": "Domain deleted successfully",
	})
}

func deleteAllCompanyDomainsFromTool(w http.ResponseWriter, r *http.Request) {
	vars := mux.Vars(r)
	scopeTargetID := vars["scope_target_id"]
	tool := vars["tool"]

	log.Printf("[DOMAIN-API] [DEBUG] Delete all domains request: scope_target_id=%s, tool=%s", scopeTargetID, tool)
	log.Printf("[DOMAIN-API] [DEBUG] Request URL: %s", r.URL.Path)

	if scopeTargetID == "" || tool == "" {
		log.Printf("[DOMAIN-API] [ERROR] Missing parameters: scope_target_id=%s, tool=%s", scopeTargetID, tool)
		http.Error(w, "scope_target_id and tool are required", http.StatusBadRequest)
		return
	}

	var err error
	var count int64

	log.Printf("[DOMAIN-API] [DEBUG] Processing delete all for tool: %s", tool)

	deleteAll, known := map[string]func(string) (int64, error){
		"google_dorking":         utils.DeleteAllGoogleDorkingDomainsFromTool,
		"reverse_whois":          utils.DeleteAllReverseWhoisDomainsFromTool,
		"ctl_company":            utils.DeleteAllCTLCompanyDomainsFromTool,
		"securitytrails_company": utils.DeleteAllSecurityTrailsCompanyDomainsFromTool,
		"censys_company":         utils.DeleteAllCensysCompanyDomainsFromTool,
		"github_recon":           utils.DeleteAllGitHubReconDomainsFromTool,
		"shodan_company":         utils.DeleteAllShodanCompanyDomainsFromTool,
		"live_web_servers":       utils.DeleteAllLiveWebServerDomainsFromTool,
	}[tool]
	if !known {
		log.Printf("[DOMAIN-API] [ERROR] Invalid tool specified: %s", tool)
		http.Error(w, "Invalid tool specified", http.StatusBadRequest)
		return
	}
	err = utils.TrimCompanyDomains(context.Background(), scopeTargetID, func() error {
		var err error
		count, err = deleteAll(scopeTargetID)
		return err
	})

	if err != nil {
		log.Printf("[DOMAIN-API] [ERROR] Error deleting all domains from tool %s: %v", tool, err)
		http.Error(w, "Failed to delete domains", http.StatusInternalServerError)
		return
	}

	log.Printf("[DOMAIN-API] [INFO] Successfully deleted %d domains from tool %s", count, tool)

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	json.NewEncoder(w).Encode(map[string]interface{}{
		"success": true,
		"message": fmt.Sprintf("Deleted %d domains successfully", count),
		"count":   count,
	})
}

// getAmassEnumConfig retrieves the Amass Enum configuration for a scope target
func getAmassEnumConfig(w http.ResponseWriter, r *http.Request) {
	vars := mux.Vars(r)
	scopeTargetID := vars["scope_target_id"]

	if scopeTargetID == "" {
		http.Error(w, "Scope target ID is required", http.StatusBadRequest)
		return
	}

	// Query the configuration from the database
	query := `
		SELECT selected_domains, 
		       COALESCE(wildcard_domains, '[]'::jsonb) as wildcard_domains
		FROM amass_enum_configs 
		WHERE scope_target_id = $1
		ORDER BY updated_at DESC 
		LIMIT 1
	`

	var selectedDomainsJSON, wildcardDomainsJSON []byte
	err := dbPool.QueryRow(context.Background(), query, scopeTargetID).Scan(&selectedDomainsJSON, &wildcardDomainsJSON)

	if err != nil {
		if err.Error() == "no rows in result set" {
			// No configuration found, return empty response
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			json.NewEncoder(w).Encode(map[string]interface{}{
				"domains":                  []string{},
				"include_wildcard_results": true,
				"wildcard_domains":         []string{},
			})
			return
		}
		log.Printf("Error fetching Amass Enum config: %v", err)
		http.Error(w, "Failed to fetch configuration", http.StatusInternalServerError)
		return
	}

	// Parse the JSONB arrays
	var selectedDomains, wildcardDomains []string
	if err := json.Unmarshal(selectedDomainsJSON, &selectedDomains); err != nil {
		log.Printf("Error parsing selected domains JSON: %v", err)
		http.Error(w, "Failed to parse configuration", http.StatusInternalServerError)
		return
	}
	if err := json.Unmarshal(wildcardDomainsJSON, &wildcardDomains); err != nil {
		log.Printf("Error parsing wildcard domains JSON: %v", err)
		http.Error(w, "Failed to parse configuration", http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	json.NewEncoder(w).Encode(map[string]interface{}{
		"domains":                  selectedDomains,
		"include_wildcard_results": true,
		"wildcard_domains":         wildcardDomains,
	})
}

// saveAmassEnumConfig saves the Amass Enum configuration for a scope target
func saveAmassEnumConfig(w http.ResponseWriter, r *http.Request) {
	vars := mux.Vars(r)
	scopeTargetID := vars["scope_target_id"]

	if scopeTargetID == "" {
		http.Error(w, "Scope target ID is required", http.StatusBadRequest)
		return
	}

	// Parse the request body
	var request struct {
		Domains                []string `json:"domains"`
		IncludeWildcardResults bool     `json:"include_wildcard_results"`
		WildcardDomains        []string `json:"wildcard_domains"`
	}

	if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
		log.Printf("Error decoding request body: %v", err)
		http.Error(w, "Invalid request body", http.StatusBadRequest)
		return
	}

	// Convert arrays to JSON
	selectedDomainsJSON, err := json.Marshal(request.Domains)
	if err != nil {
		log.Printf("Error marshaling selected domains: %v", err)
		http.Error(w, "Failed to process domains", http.StatusInternalServerError)
		return
	}

	wildcardDomainsJSON, err := json.Marshal(request.WildcardDomains)
	if err != nil {
		log.Printf("Error marshaling wildcard domains: %v", err)
		http.Error(w, "Failed to process wildcard domains", http.StatusInternalServerError)
		return
	}

	// Insert or update the configuration
	query := `
		INSERT INTO amass_enum_configs (scope_target_id, selected_domains, include_wildcard_results, wildcard_domains, created_at, updated_at)
		VALUES ($1, $2, $3, $4, NOW(), NOW())
		ON CONFLICT (scope_target_id)
		DO UPDATE SET 
			selected_domains = EXCLUDED.selected_domains,
			include_wildcard_results = EXCLUDED.include_wildcard_results,
			wildcard_domains = EXCLUDED.wildcard_domains,
			updated_at = NOW()
		RETURNING id
	`

	var configID string
	err = dbPool.QueryRow(context.Background(), query, scopeTargetID, string(selectedDomainsJSON), request.IncludeWildcardResults, string(wildcardDomainsJSON)).Scan(&configID)
	if err != nil {
		log.Printf("Error saving Amass Enum config: %v", err)
		http.Error(w, "Failed to save configuration", http.StatusInternalServerError)
		return
	}

	log.Printf("Saved Amass Enum config for scope target %s with %d domains", scopeTargetID, len(request.Domains))

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	json.NewEncoder(w).Encode(map[string]interface{}{
		"success":   true,
		"config_id": configID,
		"message":   fmt.Sprintf("Configuration saved with %d domains", len(request.Domains)),
	})
}

// getAmassIntelConfig retrieves the Amass Intel configuration for a scope target
func getAmassIntelConfig(w http.ResponseWriter, r *http.Request) {
	vars := mux.Vars(r)
	scopeTargetID := vars["scope_target_id"]

	if scopeTargetID == "" {
		http.Error(w, "Scope target ID is required", http.StatusBadRequest)
		return
	}

	// Query the configuration from the database
	query := `
		SELECT selected_network_ranges
		FROM amass_intel_configs 
		WHERE scope_target_id = $1
		ORDER BY updated_at DESC 
		LIMIT 1
	`

	var selectedNetworkRangesJSON []byte
	err := dbPool.QueryRow(context.Background(), query, scopeTargetID).Scan(&selectedNetworkRangesJSON)

	if err != nil {
		if err.Error() == "no rows in result set" {
			// No configuration found, return empty response
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			json.NewEncoder(w).Encode(map[string]interface{}{
				"network_ranges": []string{},
			})
			return
		}
		log.Printf("Error fetching Amass Intel config: %v", err)
		http.Error(w, "Failed to fetch configuration", http.StatusInternalServerError)
		return
	}

	// Parse the JSONB array of selected network ranges
	var selectedNetworkRanges []string
	if err := json.Unmarshal(selectedNetworkRangesJSON, &selectedNetworkRanges); err != nil {
		log.Printf("Error parsing selected network ranges JSON: %v", err)
		http.Error(w, "Failed to parse configuration", http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	json.NewEncoder(w).Encode(map[string]interface{}{
		"network_ranges": selectedNetworkRanges,
	})
}

// saveAmassIntelConfig saves the Amass Intel configuration for a scope target
func saveAmassIntelConfig(w http.ResponseWriter, r *http.Request) {
	vars := mux.Vars(r)
	scopeTargetID := vars["scope_target_id"]

	if scopeTargetID == "" {
		http.Error(w, "Scope target ID is required", http.StatusBadRequest)
		return
	}

	// Parse the request body
	var request struct {
		NetworkRanges []string `json:"network_ranges"`
	}

	if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
		log.Printf("Error decoding request body: %v", err)
		http.Error(w, "Invalid request body", http.StatusBadRequest)
		return
	}

	// Convert selected network ranges to JSON
	selectedNetworkRangesJSON, err := json.Marshal(request.NetworkRanges)
	if err != nil {
		log.Printf("Error marshaling selected network ranges: %v", err)
		http.Error(w, "Failed to process network ranges", http.StatusInternalServerError)
		return
	}

	// Insert or update the configuration
	query := `
		INSERT INTO amass_intel_configs (scope_target_id, selected_network_ranges, created_at, updated_at)
		VALUES ($1, $2, NOW(), NOW())
		ON CONFLICT (scope_target_id)
		DO UPDATE SET 
			selected_network_ranges = EXCLUDED.selected_network_ranges,
			updated_at = NOW()
		RETURNING id
	`

	var configID string
	err = dbPool.QueryRow(context.Background(), query, scopeTargetID, string(selectedNetworkRangesJSON)).Scan(&configID)
	if err != nil {
		log.Printf("Error saving Amass Intel config: %v", err)
		http.Error(w, "Failed to save configuration", http.StatusInternalServerError)
		return
	}

	log.Printf("Saved Amass Intel config for scope target %s with %d network ranges", scopeTargetID, len(request.NetworkRanges))

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	json.NewEncoder(w).Encode(map[string]interface{}{
		"success":   true,
		"config_id": configID,
		"message":   fmt.Sprintf("Configuration saved with %d network ranges", len(request.NetworkRanges)),
	})
}

// getDNSxConfig retrieves the DNSx configuration for a scope target
func getDNSxConfig(w http.ResponseWriter, r *http.Request) {
	vars := mux.Vars(r)
	scopeTargetID := vars["scope_target_id"]

	if scopeTargetID == "" {
		http.Error(w, "Scope target ID is required", http.StatusBadRequest)
		return
	}

	// Query the configuration from the database
	query := `
		SELECT selected_domains, 
		       COALESCE(wildcard_domains, '[]'::jsonb) as wildcard_domains
		FROM dnsx_configs 
		WHERE scope_target_id = $1
		ORDER BY updated_at DESC 
		LIMIT 1
	`

	var selectedDomainsJSON, wildcardDomainsJSON []byte
	err := dbPool.QueryRow(context.Background(), query, scopeTargetID).Scan(&selectedDomainsJSON, &wildcardDomainsJSON)

	if err != nil {
		if err.Error() == "no rows in result set" {
			// No configuration found, return empty response
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			json.NewEncoder(w).Encode(map[string]interface{}{
				"domains":                  []string{},
				"include_wildcard_results": true,
				"wildcard_domains":         []string{},
			})
			return
		}
		log.Printf("Error fetching DNSx config: %v", err)
		http.Error(w, "Failed to fetch configuration", http.StatusInternalServerError)
		return
	}

	// Parse the JSONB arrays
	var selectedDomains, wildcardDomains []string
	if err := json.Unmarshal(selectedDomainsJSON, &selectedDomains); err != nil {
		log.Printf("Error parsing selected domains JSON: %v", err)
		http.Error(w, "Failed to parse configuration", http.StatusInternalServerError)
		return
	}
	if err := json.Unmarshal(wildcardDomainsJSON, &wildcardDomains); err != nil {
		log.Printf("Error parsing wildcard domains JSON: %v", err)
		http.Error(w, "Failed to parse configuration", http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	json.NewEncoder(w).Encode(map[string]interface{}{
		"domains":                  selectedDomains,
		"include_wildcard_results": true,
		"wildcard_domains":         wildcardDomains,
	})
}

// saveDNSxConfig saves the DNSx configuration for a scope target
func saveDNSxConfig(w http.ResponseWriter, r *http.Request) {
	vars := mux.Vars(r)
	scopeTargetID := vars["scope_target_id"]

	if scopeTargetID == "" {
		http.Error(w, "Scope target ID is required", http.StatusBadRequest)
		return
	}

	// Parse the request body
	var request struct {
		Domains                []string `json:"domains"`
		IncludeWildcardResults bool     `json:"include_wildcard_results"`
		WildcardDomains        []string `json:"wildcard_domains"`
	}

	if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
		log.Printf("Error decoding request body: %v", err)
		http.Error(w, "Invalid request body", http.StatusBadRequest)
		return
	}

	// Convert arrays to JSON
	selectedDomainsJSON, err := json.Marshal(request.Domains)
	if err != nil {
		log.Printf("Error marshaling selected domains: %v", err)
		http.Error(w, "Failed to process domains", http.StatusInternalServerError)
		return
	}

	wildcardDomainsJSON, err := json.Marshal(request.WildcardDomains)
	if err != nil {
		log.Printf("Error marshaling wildcard domains: %v", err)
		http.Error(w, "Failed to process wildcard domains", http.StatusInternalServerError)
		return
	}

	// Insert or update the configuration
	query := `
		INSERT INTO dnsx_configs (scope_target_id, selected_domains, include_wildcard_results, wildcard_domains, created_at, updated_at)
		VALUES ($1, $2, $3, $4, NOW(), NOW())
		ON CONFLICT (scope_target_id)
		DO UPDATE SET 
			selected_domains = EXCLUDED.selected_domains,
			include_wildcard_results = EXCLUDED.include_wildcard_results,
			wildcard_domains = EXCLUDED.wildcard_domains,
			updated_at = NOW()
		RETURNING id
	`

	var configID string
	err = dbPool.QueryRow(context.Background(), query, scopeTargetID, string(selectedDomainsJSON), request.IncludeWildcardResults, string(wildcardDomainsJSON)).Scan(&configID)
	if err != nil {
		log.Printf("Error saving DNSx config: %v", err)
		http.Error(w, "Failed to save configuration", http.StatusInternalServerError)
		return
	}

	log.Printf("Saved DNSx config for scope target %s with %d domains", scopeTargetID, len(request.Domains))

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	json.NewEncoder(w).Encode(map[string]interface{}{
		"success":   true,
		"config_id": configID,
		"message":   fmt.Sprintf("Configuration saved with %d domains", len(request.Domains)),
	})
}

// getLiveWebServersCount returns the count of live web servers for a scope target
func getLiveWebServersCount(w http.ResponseWriter, r *http.Request) {
	vars := mux.Vars(r)
	scopeTargetID := vars["scope_target_id"]

	if scopeTargetID == "" {
		http.Error(w, "Scope target ID is required", http.StatusBadRequest)
		return
	}

	var count int

	// First try to count from IP/Port scans (for Company targets)
	ipPortQuery := `
		SELECT COUNT(DISTINCT lws.id)
		FROM live_web_servers lws
		JOIN ip_port_scans ips ON lws.scan_id = ips.scan_id
		WHERE ips.scope_target_id = $1 AND ips.status = 'success'
	`

	err := dbPool.QueryRow(context.Background(), ipPortQuery, scopeTargetID).Scan(&count)
	if err != nil {
		log.Printf("Error fetching live web servers count from IP/Port scans for scope target %s: %v", scopeTargetID, err)
		count = 0
	}

	// If no results from IP/Port scans, try HTTPx scans (for Wildcard targets)
	if count == 0 {
		live, err := utils.LatestLiveWebServers(context.Background(), scopeTargetID)
		if err != nil {
			log.Printf("No live web servers from HTTPx scans for scope target %s: %v", scopeTargetID, err)
		}
		count = len(live)
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	json.NewEncoder(w).Encode(map[string]interface{}{
		"count": count,
	})
}

func populateBurpsuite(w http.ResponseWriter, r *http.Request) {
	if utils.IsPublicMode() && strings.ToLower(strings.TrimSpace(os.Getenv("ARS0N_ENABLE_LOCAL_BURP"))) != "true" {
		utils.WriteError(w, http.StatusForbidden, "local_burp_disabled", "Burp Suite local bridge is disabled when ARS0N_PUBLIC_MODE=true unless ARS0N_ENABLE_LOCAL_BURP=true")
		return
	}
	var requestBody struct {
		URLs []string `json:"urls"`
	}

	err := json.NewDecoder(r.Body).Decode(&requestBody)
	if err != nil {
		http.Error(w, "Invalid request body", http.StatusBadRequest)
		return
	}

	if len(requestBody.URLs) == 0 {
		http.Error(w, "No URLs provided", http.StatusBadRequest)
		return
	}

	result, err := utils.PopulateBurpsuiteWithContext(r.Context(), requestBody.URLs)
	w.Header().Set("Content-Type", "application/json")
	if err != nil {
		log.Printf("[ERROR] Failed to populate Burpsuite: %v", err)
		w.WriteHeader(http.StatusBadGateway)
		json.NewEncoder(w).Encode(map[string]interface{}{
			"status":  "error",
			"error":   err.Error(),
			"result":  result,
		})
		return
	}

	json.NewEncoder(w).Encode(map[string]interface{}{
		"status":    "success",
		"message":   fmt.Sprintf("Populated Burpsuite: %d succeeded, %d failed, %d skipped", result.Succeeded, result.Failed, result.Skipped),
		"succeeded": result.Succeeded,
		"failed":    result.Failed,
		"skipped":   result.Skipped,
		"attempted": result.Attempted,
		"truncated": result.Truncated,
		"errors":    result.Errors,
	})
}

func processApiEndpoint(w http.ResponseWriter, r *http.Request) {
	var requestBody struct {
		Method            string                 `json:"method"`
		Path              string                 `json:"path"`
		BaseURL           string                 `json:"baseUrl"`
		Body              interface{}            `json:"body"`
		APIKey            string                 `json:"apiKey"`
		ProxyIP           string                 `json:"proxyIP"`
		ProxyPort         int                    `json:"proxyPort"`
		Parameters        []interface{}          `json:"parameters"`
		ManualInputValues map[string]interface{} `json:"manualInputValues"`
	}

	err := json.NewDecoder(r.Body).Decode(&requestBody)
	if err != nil {
		http.Error(w, "Invalid request body", http.StatusBadRequest)
		return
	}

	if requestBody.Method == "" || requestBody.Path == "" {
		http.Error(w, "Method and Path are required", http.StatusBadRequest)
		return
	}

	err = utils.ProcessApiRequest(
		requestBody.Method,
		requestBody.Path,
		requestBody.BaseURL,
		requestBody.Body,
		requestBody.APIKey,
		requestBody.ProxyIP,
		requestBody.ProxyPort,
		requestBody.Parameters,
		requestBody.ManualInputValues,
	)
	if err != nil {
		log.Printf("[ERROR] Failed to process API endpoint: %v", err)
		http.Error(w, fmt.Sprintf("Failed to process API endpoint: %v", err), http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]string{
		"status":  "success",
		"message": fmt.Sprintf("Successfully processed %s %s", requestBody.Method, requestBody.Path),
	})
}

func getCloudEnumConfig(w http.ResponseWriter, r *http.Request) {
	vars := mux.Vars(r)
	scopeTargetID := vars["scope_target_id"]

	log.Printf("[CLOUD-ENUM-CONFIG] Getting configuration for scope target: %s", scopeTargetID)

	var config struct {
		Keywords            []string               `json:"keywords"`
		Threads             int                    `json:"threads"`
		EnabledPlatforms    map[string]interface{} `json:"enabled_platforms"`
		CustomDNSServer     string                 `json:"custom_dns_server"`
		DNSResolverMode     string                 `json:"dns_resolver_mode"`
		ResolverConfig      string                 `json:"resolver_config"`
		AdditionalResolvers string                 `json:"additional_resolvers"`
		MutationsFilePath   string                 `json:"mutations_file_path"`
		BruteFilePath       string                 `json:"brute_file_path"`
		ResolverFilePath    string                 `json:"resolver_file_path"`
		SelectedServices    map[string][]string    `json:"selected_services"`
		SelectedRegions     map[string][]string    `json:"selected_regions"`
	}

	var platformsJSON []byte
	var servicesJSON []byte
	var regionsJSON []byte
	err := dbPool.QueryRow(context.Background(), `
		SELECT keywords, threads, enabled_platforms, custom_dns_server, 
		       dns_resolver_mode, resolver_config, additional_resolvers,
		       mutations_file_path, brute_file_path, resolver_file_path,
		       selected_services, selected_regions
		FROM cloud_enum_configs 
		WHERE scope_target_id = $1 
		ORDER BY updated_at DESC 
		LIMIT 1
	`, scopeTargetID).Scan(
		&config.Keywords,
		&config.Threads,
		&platformsJSON,
		&config.CustomDNSServer,
		&config.DNSResolverMode,
		&config.ResolverConfig,
		&config.AdditionalResolvers,
		&config.MutationsFilePath,
		&config.BruteFilePath,
		&config.ResolverFilePath,
		&servicesJSON,
		&regionsJSON,
	)

	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		log.Printf("[CLOUD-ENUM-CONFIG] Error getting config: %v", err)
		http.Error(w, "Database error", http.StatusInternalServerError)
		return
	}

	if errors.Is(err, pgx.ErrNoRows) {
		// Return default config
		config.Keywords = []string{}
		config.Threads = 5
		config.EnabledPlatforms = map[string]interface{}{
			"aws":   true,
			"azure": true,
			"gcp":   true,
		}
		config.CustomDNSServer = ""
		config.DNSResolverMode = "multiple"
		config.ResolverConfig = "default"
		config.AdditionalResolvers = ""
		config.MutationsFilePath = ""
		config.BruteFilePath = ""
		config.ResolverFilePath = ""
		config.SelectedServices = map[string][]string{
			"aws":   {"s3"},
			"azure": {"storage-accounts"},
			"gcp":   {"gcp-buckets"},
		}
		config.SelectedRegions = map[string][]string{
			"aws":   {"us-east-1"},
			"azure": {"eastus"},
			"gcp":   {"us-central1"},
		}
	} else {
		// Parse JSON fields
		json.Unmarshal(platformsJSON, &config.EnabledPlatforms)
		json.Unmarshal(servicesJSON, &config.SelectedServices)
		json.Unmarshal(regionsJSON, &config.SelectedRegions)
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(config)
}

// cloudEnumConfigJSON reads the settings from either body the route takes: the settings screen sends
// a form, because it can carry wordlist files, and an assistant sends plain JSON.
func cloudEnumConfigJSON(w http.ResponseWriter, r *http.Request) (string, error) {
	if strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") {
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 1<<20))
		return string(body), err
	}
	if err := r.ParseMultipartForm(10 << 20); err != nil { // 10 MB limit
		return "", err
	}
	return r.FormValue("config"), nil
}

func saveCloudEnumConfig(w http.ResponseWriter, r *http.Request) {
	vars := mux.Vars(r)
	scopeTargetID := vars["scope_target_id"]

	log.Printf("[CLOUD-ENUM-CONFIG] Saving configuration for scope target: %s", scopeTargetID)

	configJSON, err := cloudEnumConfigJSON(w, r)
	if err != nil {
		log.Printf("[CLOUD-ENUM-CONFIG] Error reading the request: %v", err)
		http.Error(w, "Error parsing form", http.StatusBadRequest)
		return
	}
	if configJSON == "" {
		http.Error(w, "Config is required", http.StatusBadRequest)
		return
	}

	var config struct {
		Keywords            []string               `json:"keywords"`
		Threads             int                    `json:"threads"`
		EnabledPlatforms    map[string]interface{} `json:"enabled_platforms"`
		CustomDNSServer     string                 `json:"custom_dns_server"`
		DNSResolverMode     string                 `json:"dns_resolver_mode"`
		ResolverConfig      string                 `json:"resolver_config"`
		AdditionalResolvers string                 `json:"additional_resolvers"`
		SelectedServices    map[string][]string    `json:"selected_services"`
		SelectedRegions     map[string][]string    `json:"selected_regions"`
	}

	err = json.Unmarshal([]byte(configJSON), &config)
	if err != nil {
		log.Printf("[CLOUD-ENUM-CONFIG] Error parsing config JSON: %v", err)
		http.Error(w, "Invalid config format", http.StatusBadRequest)
		return
	}

	// Handle file uploads
	var mutationsFilePath, bruteFilePath, resolverFilePath string

	// Create uploads directory if it doesn't exist
	os.MkdirAll("/tmp/cloud_enum_configs", 0755)

	// Handle mutations file
	mutationsFile, _, err := r.FormFile("mutations_file")
	if err == nil {
		defer mutationsFile.Close()

		mutationsFilePath = fmt.Sprintf("/tmp/cloud_enum_configs/mutations_%s.txt", scopeTargetID)
		outFile, err := os.Create(mutationsFilePath)
		if err != nil {
			log.Printf("[CLOUD-ENUM-CONFIG] Error creating mutations file: %v", err)
		} else {
			defer outFile.Close()
			io.Copy(outFile, mutationsFile)
			log.Printf("[CLOUD-ENUM-CONFIG] Saved mutations file: %s", mutationsFilePath)
		}
	}

	// Handle brute force file
	bruteFile, _, err := r.FormFile("brute_file")
	if err == nil {
		defer bruteFile.Close()

		bruteFilePath = fmt.Sprintf("/tmp/cloud_enum_configs/brute_%s.txt", scopeTargetID)
		outFile, err := os.Create(bruteFilePath)
		if err != nil {
			log.Printf("[CLOUD-ENUM-CONFIG] Error creating brute file: %v", err)
		} else {
			defer outFile.Close()
			io.Copy(outFile, bruteFile)
			log.Printf("[CLOUD-ENUM-CONFIG] Saved brute file: %s", bruteFilePath)
		}
	}

	// Handle resolver file
	resolverFile, _, err := r.FormFile("resolver_file")
	if err == nil {
		defer resolverFile.Close()

		resolverFilePath = fmt.Sprintf("/tmp/cloud_enum_configs/resolvers_%s.txt", scopeTargetID)
		outFile, err := os.Create(resolverFilePath)
		if err != nil {
			log.Printf("[CLOUD-ENUM-CONFIG] Error creating resolver file: %v", err)
		} else {
			defer outFile.Close()
			io.Copy(outFile, resolverFile)
			log.Printf("[CLOUD-ENUM-CONFIG] Saved resolver file: %s", resolverFilePath)
		}
	}

	// Convert to JSON for database storage (JSONB columns)
	platformsJSON, _ := json.Marshal(config.EnabledPlatforms)
	servicesJSON, _ := json.Marshal(config.SelectedServices)
	regionsJSON, _ := json.Marshal(config.SelectedRegions)

	// Insert or update config
	_, err = dbPool.Exec(context.Background(), `
		INSERT INTO cloud_enum_configs (
			scope_target_id, keywords, threads, enabled_platforms, 
			custom_dns_server, dns_resolver_mode, resolver_config, additional_resolvers,
			mutations_file_path, brute_file_path, resolver_file_path, 
			selected_services, selected_regions, updated_at
		) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, CURRENT_TIMESTAMP)
		ON CONFLICT (scope_target_id) 
		DO UPDATE SET 
			keywords = EXCLUDED.keywords,
			threads = EXCLUDED.threads,
			enabled_platforms = EXCLUDED.enabled_platforms,
			custom_dns_server = EXCLUDED.custom_dns_server,
			dns_resolver_mode = EXCLUDED.dns_resolver_mode,
			resolver_config = EXCLUDED.resolver_config,
			additional_resolvers = EXCLUDED.additional_resolvers,
			mutations_file_path = COALESCE(NULLIF(EXCLUDED.mutations_file_path, ''), cloud_enum_configs.mutations_file_path),
			brute_file_path = COALESCE(NULLIF(EXCLUDED.brute_file_path, ''), cloud_enum_configs.brute_file_path),
			resolver_file_path = COALESCE(NULLIF(EXCLUDED.resolver_file_path, ''), cloud_enum_configs.resolver_file_path),
			selected_services = EXCLUDED.selected_services,
			selected_regions = EXCLUDED.selected_regions,
			updated_at = CURRENT_TIMESTAMP
	`, scopeTargetID, config.Keywords, config.Threads, platformsJSON,
		config.CustomDNSServer, config.DNSResolverMode, config.ResolverConfig, config.AdditionalResolvers,
		mutationsFilePath, bruteFilePath, resolverFilePath, servicesJSON, regionsJSON)

	if err != nil {
		log.Printf("[CLOUD-ENUM-CONFIG] Error saving config: %v", err)
		http.Error(w, "Database error", http.StatusInternalServerError)
		return
	}

	log.Printf("[CLOUD-ENUM-CONFIG] Configuration saved successfully for scope target: %s", scopeTargetID)

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]string{"status": "success"})
}

func buildWordlistFromDomains(w http.ResponseWriter, r *http.Request) {
	vars := mux.Vars(r)
	scopeTargetID := vars["scope_target_id"]
	wordlistType := vars["type"] // "mutations" or "brute"

	if _, err := uuid.Parse(scopeTargetID); err != nil {
		http.Error(w, "Invalid scope_target_id", http.StatusBadRequest)
		return
	}
	if wordlistType != "mutations" && wordlistType != "brute" {
		http.Error(w, "Invalid wordlist type (expected mutations or brute)", http.StatusBadRequest)
		return
	}

	log.Printf("[BUILD-WORDLIST] Building %s wordlist for scope target: %s", wordlistType, scopeTargetID)

	// Get domains from various sources
	rootDomains, err := getConsolidatedRootDomains(scopeTargetID)
	if err != nil {
		log.Printf("[BUILD-WORDLIST] Error fetching root domains: %v", err)
	}

	amassEnumDomains, err := getAmassEnumDomains(scopeTargetID)
	if err != nil {
		log.Printf("[BUILD-WORDLIST] Error fetching Amass domains: %v", err)
	}

	dnsxDomains, err := getDNSxDomains(scopeTargetID)
	if err != nil {
		log.Printf("[BUILD-WORDLIST] Error fetching DNSx domains: %v", err)
	}

	liveWebServerDomains, err := getLiveWebServerDomains(scopeTargetID)
	if err != nil {
		log.Printf("[BUILD-WORDLIST] Error fetching live web server domains: %v", err)
	}

	// Combine all domains
	allDomains := append(rootDomains, amassEnumDomains...)
	allDomains = append(allDomains, dnsxDomains...)
	allDomains = append(allDomains, liveWebServerDomains...)

	log.Printf("[BUILD-WORDLIST] Found %d root domains, %d Amass domains, %d DNSx domains, %d live web server domains",
		len(rootDomains), len(amassEnumDomains), len(dnsxDomains), len(liveWebServerDomains))

	// Extract unique words from domains
	domainWords := make(map[string]bool)
	tlds := map[string]bool{
		"com": true, "net": true, "org": true, "edu": true, "gov": true,
		"mil": true, "co": true, "uk": true, "au": true, "ca": true,
		"de": true, "fr": true, "jp": true, "br": true, "mx": true,
		"in": true, "cn": true, "ru": true, "kr": true, "it": true,
		"www": true, "mail": true, "ftp": true, "smtp": true, "pop": true,
		"imap": true, "ns": true, "dns": true,
	}

	for _, domain := range allDomains {
		// Split domain by dots and extract words
		parts := strings.Split(strings.ToLower(domain), ".")
		for _, part := range parts {
			// Further split by hyphens and underscores
			subParts := strings.FieldsFunc(part, func(c rune) bool {
				return c == '-' || c == '_'
			})

			for _, word := range subParts {
				word = strings.TrimSpace(word)
				if len(word) >= 2 && !tlds[word] && word != "" {
					domainWords[word] = true
				}
			}
		}
	}

	// Read base wordlist directly from container (no shell interpolation or temp files)
	// and merge/deduplicate/sort cleanly in Go.
	containerName := "ars0n-framework-v2-cloud_enum-1"
	var domainWordsList []string
	for word := range domainWords {
		domainWordsList = append(domainWordsList, word)
	}

	log.Printf("[BUILD-WORDLIST] Extracted %d unique words from domains", len(domainWordsList))

	catCtx, catCancel := context.WithTimeout(r.Context(), 30*time.Second)
	baseBytes, err := exec.CommandContext(catCtx, "docker", "exec", containerName, "cat", "/app/rs0nfuzz.txt").Output()
	catCancel()
	var mergedContent string
	var totalWords int
	if err != nil {
		log.Printf("[BUILD-WORDLIST] rs0nfuzz.txt not found in container, using fallback approach")
		fallbackBase := "admin\napi\ndev\ntest\nstaging\nprod\nbackup\nassets\ndata\nfiles"
		mergedContent, totalWords = utils.MergeAndSortWordlist(fallbackBase, domainWordsList)
	} else {
		mergedContent, totalWords = utils.MergeAndSortWordlist(string(baseBytes), domainWordsList)
	}

	baseWordCount := totalWords - len(domainWordsList)
	if baseWordCount < 0 {
		baseWordCount = 0
	}

	log.Printf("[BUILD-WORDLIST] Generated %d total words (%d from domains, %d from base) for %s wordlist",
		totalWords, len(domainWordsList), baseWordCount, wordlistType)

	filename := fmt.Sprintf("%s-wordlist.txt", wordlistType)
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%s", filename))
	w.Header().Set("Content-Type", "text/plain")
	w.Header().Set("Content-Length", fmt.Sprintf("%d", len(mergedContent)))
	w.Write([]byte(mergedContent))
}

func getConsolidatedRootDomains(scopeTargetID string) ([]string, error) {
	var domains []string

	rows, err := dbPool.Query(context.Background(), `
		SELECT DISTINCT domain 
		FROM consolidated_company_domains 
		WHERE scope_target_id = $1
	`, scopeTargetID)
	if err != nil {
		return domains, err
	}
	defer rows.Close()

	for rows.Next() {
		var domain string
		if err := rows.Scan(&domain); err == nil {
			domains = append(domains, domain)
		}
	}

	return domains, nil
}

func getAmassEnumDomains(scopeTargetID string) ([]string, error) {
	var domains []string

	rows, err := dbPool.Query(context.Background(), `
		SELECT DISTINCT subdomain 
		FROM subdomains s
		JOIN amass_scans a ON s.scan_id = a.scan_id
		WHERE a.scope_target_id = $1
	`, scopeTargetID)
	if err != nil {
		return domains, err
	}
	defer rows.Close()

	for rows.Next() {
		var domain string
		if err := rows.Scan(&domain); err == nil {
			domains = append(domains, domain)
		}
	}

	return domains, nil
}

func getDNSxDomains(scopeTargetID string) ([]string, error) {
	var domains []string

	// Get domains from dnsx company scans
	rows, err := dbPool.Query(context.Background(), `
		SELECT DISTINCT record 
		FROM dns_records d
		JOIN dnsx_company_scans ds ON d.scan_id = ds.scan_id
		WHERE ds.scope_target_id = $1
		AND d.record_type IN ('A', 'AAAA', 'CNAME')
	`, scopeTargetID)
	if err != nil {
		return domains, err
	}
	defer rows.Close()

	for rows.Next() {
		var domain string
		if err := rows.Scan(&domain); err == nil {
			domains = append(domains, domain)
		}
	}

	return domains, nil
}

func getLiveWebServerDomains(scopeTargetID string) ([]string, error) {
	var domains []string
	domainMap := make(map[string]bool)

	// Get domains from live web server URLs
	rows, err := dbPool.Query(context.Background(), `
		SELECT DISTINCT lws.url 
		FROM live_web_servers lws
		JOIN ip_port_scans ips ON lws.scan_id = ips.scan_id
		WHERE ips.scope_target_id = $1 AND ips.status = 'success' 
		AND lws.url IS NOT NULL AND lws.url != ''
	`, scopeTargetID)
	if err != nil {
		return domains, err
	}
	defer rows.Close()

	for rows.Next() {
		var url string
		if err := rows.Scan(&url); err == nil {
			// Extract domain from URL
			if url != "" {
				if domain := extractDomainFromURL(url); domain != "" && !isIPv4Address(domain) {
					domainMap[domain] = true
				}
			}
		}
	}

	// Convert map to slice
	for domain := range domainMap {
		domains = append(domains, domain)
	}

	return domains, nil
}

// Helper function to extract domain from URL
func extractDomainFromURL(urlStr string) string {
	if !strings.HasPrefix(urlStr, "http://") && !strings.HasPrefix(urlStr, "https://") {
		urlStr = "http://" + urlStr
	}

	// Simple domain extraction from URL
	parts := strings.Split(urlStr, "/")
	if len(parts) >= 3 {
		hostPart := parts[2]
		// Remove port if present
		if colonIndex := strings.Index(hostPart, ":"); colonIndex != -1 {
			hostPart = hostPart[:colonIndex]
		}
		return hostPart
	}
	return ""
}

// Helper function to check if a string is an IPv4 address
func isIPv4Address(s string) bool {
	return strings.Contains(s, ".") &&
		len(strings.Split(s, ".")) == 4 &&
		!strings.Contains(s, " ")
}

func getKatanaCompanyConfig(w http.ResponseWriter, r *http.Request) {
	vars := mux.Vars(r)
	scopeTargetID := vars["scope_target_id"]

	log.Printf("[INFO] Getting Katana Company config for scope target ID: %s", scopeTargetID)

	var config struct {
		ID                      string    `json:"id"`
		ScopeTargetID           string    `json:"scope_target_id"`
		SelectedDomains         []string  `json:"selected_domains"`
		IncludeWildcardResults  bool      `json:"include_wildcard_results"`
		SelectedWildcardDomains []string  `json:"selected_wildcard_domains"`
		SelectedLiveWebServers  []string  `json:"selected_live_web_servers"`
		CreatedAt               time.Time `json:"created_at"`
		UpdatedAt               time.Time `json:"updated_at"`
	}

	query := `SELECT id, scope_target_id, selected_domains, include_wildcard_results, selected_wildcard_domains, selected_live_web_servers, created_at, updated_at FROM katana_company_configs WHERE scope_target_id = $1`

	var selectedDomainsJSON, selectedWildcardDomainsJSON, selectedLiveWebServersJSON string
	err := dbPool.QueryRow(context.Background(), query, scopeTargetID).Scan(
		&config.ID,
		&config.ScopeTargetID,
		&selectedDomainsJSON,
		&config.IncludeWildcardResults,
		&selectedWildcardDomainsJSON,
		&selectedLiveWebServersJSON,
		&config.CreatedAt,
		&config.UpdatedAt,
	)

	if err != nil {
		if err == pgx.ErrNoRows {
			log.Printf("[INFO] No Katana Company config found for scope target %s, returning empty config", scopeTargetID)
			config = struct {
				ID                      string    `json:"id"`
				ScopeTargetID           string    `json:"scope_target_id"`
				SelectedDomains         []string  `json:"selected_domains"`
				IncludeWildcardResults  bool      `json:"include_wildcard_results"`
				SelectedWildcardDomains []string  `json:"selected_wildcard_domains"`
				SelectedLiveWebServers  []string  `json:"selected_live_web_servers"`
				CreatedAt               time.Time `json:"created_at"`
				UpdatedAt               time.Time `json:"updated_at"`
			}{
				ScopeTargetID:           scopeTargetID,
				SelectedDomains:         []string{},
				IncludeWildcardResults:  false,
				SelectedWildcardDomains: []string{},
				SelectedLiveWebServers:  []string{},
			}
		} else {
			log.Printf("[ERROR] Failed to get Katana Company config: %v", err)
			http.Error(w, "Failed to get config", http.StatusInternalServerError)
			return
		}
	} else {
		json.Unmarshal([]byte(selectedDomainsJSON), &config.SelectedDomains)
		json.Unmarshal([]byte(selectedWildcardDomainsJSON), &config.SelectedWildcardDomains)
		json.Unmarshal([]byte(selectedLiveWebServersJSON), &config.SelectedLiveWebServers)
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(config)
}

func saveKatanaCompanyConfig(w http.ResponseWriter, r *http.Request) {
	vars := mux.Vars(r)
	scopeTargetID := vars["scope_target_id"]

	log.Printf("[INFO] Saving Katana Company config for scope target ID: %s", scopeTargetID)

	var config struct {
		SelectedDomains         []string `json:"selected_domains"`
		IncludeWildcardResults  bool     `json:"include_wildcard_results"`
		SelectedWildcardDomains []string `json:"selected_wildcard_domains"`
		SelectedLiveWebServers  []string `json:"selected_live_web_servers"`
	}

	if err := json.NewDecoder(r.Body).Decode(&config); err != nil {
		log.Printf("[ERROR] Failed to decode request body: %v", err)
		http.Error(w, "Invalid request body", http.StatusBadRequest)
		return
	}

	selectedDomainsJSON, _ := json.Marshal(config.SelectedDomains)
	selectedWildcardDomainsJSON, _ := json.Marshal(config.SelectedWildcardDomains)
	selectedLiveWebServersJSON, _ := json.Marshal(config.SelectedLiveWebServers)

	query := `
		INSERT INTO katana_company_configs (scope_target_id, selected_domains, include_wildcard_results, selected_wildcard_domains, selected_live_web_servers, updated_at)
		VALUES ($1, $2, $3, $4, $5, NOW())
		ON CONFLICT (scope_target_id)
		DO UPDATE SET
			selected_domains = $2,
			include_wildcard_results = $3,
			selected_wildcard_domains = $4,
			selected_live_web_servers = $5,
			updated_at = NOW()
	`

	_, err := dbPool.Exec(context.Background(), query, scopeTargetID, selectedDomainsJSON, config.IncludeWildcardResults, selectedWildcardDomainsJSON, selectedLiveWebServersJSON)
	if err != nil {
		log.Printf("[ERROR] Failed to save Katana Company config: %v", err)
		http.Error(w, "Failed to save config", http.StatusInternalServerError)
		return
	}

	log.Printf("[INFO] Successfully saved Katana Company config for scope target %s", scopeTargetID)
	w.WriteHeader(http.StatusOK)
	json.NewEncoder(w).Encode(map[string]string{"status": "success"})
}

// visibleTargetSQL limits scope_targets st to those the caller may open. $2 is configReader(r).
const visibleTargetSQL = `($2::uuid IS NULL
						OR COALESCE(st.visibility, 'workspace') = 'workspace'
						OR st.created_by = $2::uuid
						OR EXISTS (SELECT 1 FROM scope_target_members m WHERE m.scope_target_id = st.id AND m.user_id = $2::uuid))`

// configReader returns the user id visibleTargetSQL filters by, or nil for an admin, who sees all.
// A request without a user gets an id nobody has, so it sees shared targets only.
func configReader(r *http.Request) interface{} {
	u := utils.AuthUserFromContext(r.Context())
	if u == nil {
		return uuid.Nil.String()
	}
	if u.IsAdmin() {
		return nil
	}
	return u.ID
}

// canWriteConfig reports whether the caller may write a config to targetID.
func canWriteConfig(r *http.Request, targetID string) bool {
	u := utils.AuthUserFromContext(r.Context())
	allowed, _, _, err := utils.CanAccessScopeTarget(r.Context(), u, targetID, true)
	return err == nil && allowed
}

func getHttpxConfig(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	vars := mux.Vars(r)
	scopeTargetID := vars["scope_target_id"]

	if scopeTargetID == "" {
		http.Error(w, "Missing scope_target_id", http.StatusBadRequest)
		return
	}

	var configJSON []byte
	err := dbPool.QueryRow(context.Background(),
		`SELECT config FROM httpx_configs WHERE scope_target_id = $1::uuid`, scopeTargetID).Scan(&configJSON)

	if err != nil {
		if err == pgx.ErrNoRows {
			var scopeType string
			typeErr := dbPool.QueryRow(context.Background(),
				`SELECT type FROM scope_targets WHERE id = $1::uuid`, scopeTargetID).Scan(&scopeType)

			if typeErr == nil && scopeType == "Wildcard" {
				fallbackErr := dbPool.QueryRow(context.Background(),
					`SELECT hc.config FROM httpx_configs hc
					JOIN scope_targets st ON hc.scope_target_id = st.id
					WHERE st.type = 'Wildcard' AND hc.scope_target_id != $1::uuid
						AND `+visibleTargetSQL+`
					ORDER BY hc.created_at DESC LIMIT 1`, scopeTargetID, configReader(r)).Scan(&configJSON)

				var config map[string]interface{}
				if fallbackErr == nil && json.Unmarshal(configJSON, &config) == nil {
					// These can carry the other target's session, or belong to its hosts and DNS only.
					for _, k := range []string{"customHeaders", "httpProxy", "proxy", "body", "requestMethods", "path", "resolvers"} {
						delete(config, k)
					}
					json.NewEncoder(w).Encode(config)
					return
				}
			}

			json.NewEncoder(w).Encode(map[string]interface{}{})
			return
		}
		http.Error(w, "Failed to get config", http.StatusInternalServerError)
		return
	}

	w.Write(configJSON)
}

func saveHttpxConfig(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	vars := mux.Vars(r)
	scopeTargetID := vars["scope_target_id"]

	if scopeTargetID == "" {
		http.Error(w, "Missing scope_target_id", http.StatusBadRequest)
		return
	}

	var config map[string]interface{}
	if err := json.NewDecoder(r.Body).Decode(&config); err != nil {
		http.Error(w, "Invalid JSON", http.StatusBadRequest)
		return
	}

	applyToAllWildcards := false
	if v, ok := config["apply_to_all_wildcards"].(bool); ok {
		applyToAllWildcards = v
		delete(config, "apply_to_all_wildcards")
	}

	configJSON, _ := json.Marshal(config)

	_, err := dbPool.Exec(r.Context(), `
		INSERT INTO httpx_configs (scope_target_id, config, created_at)
		VALUES ($1::uuid, $2, NOW())
		ON CONFLICT (scope_target_id)
		DO UPDATE SET config = EXCLUDED.config, created_at = NOW()
	`, scopeTargetID, configJSON)

	if err != nil {
		http.Error(w, "Failed to save config", http.StatusInternalServerError)
		return
	}

	// Only propagate to other wildcard targets when explicitly requested so editing one target's
	// HTTPX settings never silently clobbers unrelated engagements.
	if applyToAllWildcards {
		var scopeType string
		typeErr := dbPool.QueryRow(r.Context(),
			`SELECT type FROM scope_targets WHERE id = $1::uuid`, scopeTargetID).Scan(&scopeType)

		if typeErr == nil && scopeType == "Wildcard" {
			rows, queryErr := dbPool.Query(r.Context(),
				`SELECT id FROM scope_targets WHERE type = 'Wildcard' AND id != $1::uuid`, scopeTargetID)
			if queryErr == nil {
				defer rows.Close()
				for rows.Next() {
					var otherID string
					if rows.Scan(&otherID) == nil && canWriteConfig(r, otherID) {
						_, _ = dbPool.Exec(r.Context(), `
							INSERT INTO httpx_configs (scope_target_id, config, created_at)
							VALUES ($1::uuid, $2, NOW())
							ON CONFLICT (scope_target_id)
							DO UPDATE SET config = EXCLUDED.config, created_at = NOW()
						`, otherID, configJSON)
					}
				}
				log.Printf("[INFO] Propagated HTTPX config to all wildcard targets (opt-in)")
			}
		}
	}

	w.WriteHeader(http.StatusOK)
	json.NewEncoder(w).Encode(map[string]string{"status": "success"})
}

// Nuclei Configuration handlers
func getNucleiConfig(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	vars := mux.Vars(r)
	scopeTargetID := vars["scope_target_id"]

	if scopeTargetID == "" {
		http.Error(w, "Missing scope_target_id", http.StatusBadRequest)
		return
	}

	log.Printf("[INFO] Getting Nuclei config for scope target: %s", scopeTargetID)

	var targets, templates, severities, templateIDs, excludeIDs, excludeTags []string
	var uploadedTemplates, advancedConfigJSON []byte
	var createdAt time.Time
	var targetMode sql.NullString

	err := dbPool.QueryRow(context.Background(),
		`SELECT targets, templates, severities, uploaded_templates, created_at,
			COALESCE(target_mode, 'attack_surface'), COALESCE(template_ids, '{}'), 
			COALESCE(exclude_ids, '{}'), COALESCE(exclude_tags, '{}'), COALESCE(advanced_config, '{}')
		FROM nuclei_configs WHERE scope_target_id = $1::uuid ORDER BY created_at DESC LIMIT 1`,
		scopeTargetID).Scan(&targets, &templates, &severities, &uploadedTemplates, &createdAt,
		&targetMode, &templateIDs, &excludeIDs, &excludeTags, &advancedConfigJSON)

	if err != nil {
		if err == pgx.ErrNoRows {
			log.Printf("[INFO] No Nuclei config found for scope target %s, checking other wildcard targets", scopeTargetID)

			var scopeType string
			typeErr := dbPool.QueryRow(context.Background(),
				`SELECT type FROM scope_targets WHERE id = $1::uuid`, scopeTargetID).Scan(&scopeType)

			if typeErr == nil && scopeType == "Wildcard" {
				fallbackErr := dbPool.QueryRow(context.Background(),
					`SELECT nc.targets, nc.templates, nc.severities, nc.uploaded_templates, nc.created_at,
						COALESCE(nc.target_mode, 'attack_surface'), COALESCE(nc.template_ids, '{}'),
						COALESCE(nc.exclude_ids, '{}'), COALESCE(nc.exclude_tags, '{}'), COALESCE(nc.advanced_config, '{}')
					FROM nuclei_configs nc
					JOIN scope_targets st ON nc.scope_target_id = st.id
					WHERE st.type = 'Wildcard' AND nc.scope_target_id != $1::uuid
						AND `+visibleTargetSQL+`
					ORDER BY nc.created_at DESC LIMIT 1`, scopeTargetID, configReader(r)).Scan(
					&targets, &templates, &severities, &uploadedTemplates, &createdAt,
					&targetMode, &templateIDs, &excludeIDs, &excludeTags, &advancedConfigJSON)

				if fallbackErr == nil {
					log.Printf("[INFO] Found fallback Nuclei config from another wildcard target")
					var advConfig map[string]interface{}
					if len(advancedConfigJSON) > 0 {
						json.Unmarshal(advancedConfigJSON, &advConfig)
					}
					// These can carry the other target's session or send this target's traffic elsewhere.
					// The uploaded templates stay behind too: they often hold a session or that target's URLs.
					for _, k := range []string{"custom_headers", "proxy", "interactsh_server", "interactsh_token"} {
						delete(advConfig, k)
					}
					json.NewEncoder(w).Encode(map[string]interface{}{
						"targets":            []string{},
						"templates":          templates,
						"severities":         severities,
						"uploaded_templates": []interface{}{},
						"created_at":         nil,
						"target_mode":        targetMode.String,
						"template_ids":       templateIDs,
						"exclude_ids":        excludeIDs,
						"exclude_tags":       excludeTags,
						"advanced_config":    advConfig,
					})
					return
				}
			}

			json.NewEncoder(w).Encode(map[string]interface{}{
				"targets":            []string{},
				"templates":          utils.DefaultNucleiTemplates,
				"severities":         utils.DefaultNucleiSeverities,
				"uploaded_templates": []interface{}{},
				"created_at":         nil,
				"target_mode":        "attack_surface",
				"template_ids":       []string{},
				"exclude_ids":        []string{},
				"exclude_tags":       []string{},
				"advanced_config":    map[string]interface{}{},
			})
			return
		}
		log.Printf("[ERROR] Failed to get Nuclei config: %v", err)
		http.Error(w, "Failed to get config", http.StatusInternalServerError)
		return
	}

	var uploadedTemplatesData []interface{}
	if len(uploadedTemplates) > 0 {
		if err := json.Unmarshal(uploadedTemplates, &uploadedTemplatesData); err != nil {
			log.Printf("[WARN] Failed to unmarshal uploaded templates: %v", err)
			uploadedTemplatesData = []interface{}{}
		}
	}

	var advancedConfig map[string]interface{}
	if len(advancedConfigJSON) > 0 {
		if err := json.Unmarshal(advancedConfigJSON, &advancedConfig); err != nil {
			log.Printf("[WARN] Failed to unmarshal advanced config: %v", err)
			advancedConfig = map[string]interface{}{}
		}
	}

	response := map[string]interface{}{
		"targets":            targets,
		"templates":          templates,
		"severities":         severities,
		"uploaded_templates": uploadedTemplatesData,
		"created_at":         createdAt,
		"target_mode":        targetMode.String,
		"template_ids":       templateIDs,
		"exclude_ids":        excludeIDs,
		"exclude_tags":       excludeTags,
		"advanced_config":    advancedConfig,
	}

	log.Printf("[INFO] Successfully retrieved Nuclei config for scope target %s", scopeTargetID)
	json.NewEncoder(w).Encode(response)
}

func saveNucleiConfig(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	vars := mux.Vars(r)
	scopeTargetID := vars["scope_target_id"]

	if scopeTargetID == "" {
		http.Error(w, "Missing scope_target_id", http.StatusBadRequest)
		return
	}

	var config struct {
		Targets             []string               `json:"targets"`
		Templates           []string               `json:"templates"`
		Severities          []string               `json:"severities"`
		UploadedTemplates   []interface{}          `json:"uploaded_templates"`
		CreatedAt           string                 `json:"created_at"`
		TargetMode          string                 `json:"target_mode"`
		TemplateIDs         []string               `json:"template_ids"`
		ExcludeIDs          []string               `json:"exclude_ids"`
		ExcludeTags         []string               `json:"exclude_tags"`
		AdvancedConfig      map[string]interface{} `json:"advanced_config"`
		ApplyToAllWildcards bool                   `json:"apply_to_all_wildcards"`
	}

	if err := json.NewDecoder(r.Body).Decode(&config); err != nil {
		log.Printf("[ERROR] Failed to decode Nuclei config: %v", err)
		http.Error(w, "Invalid JSON", http.StatusBadRequest)
		return
	}

	if config.TargetMode == "" {
		config.TargetMode = "attack_surface"
	}

	log.Printf("[INFO] Saving Nuclei config for scope target %s", scopeTargetID)
	log.Printf("[INFO] Targets: %d, Templates: %d, TemplateIDs: %d, Uploaded Templates: %d, TargetMode: %s",
		len(config.Targets), len(config.Templates), len(config.TemplateIDs), len(config.UploadedTemplates), config.TargetMode)

	uploadedTemplatesJSON, _ := json.Marshal(config.UploadedTemplates)
	advancedConfigJSON, _ := json.Marshal(config.AdvancedConfig)

	_, err := dbPool.Exec(context.Background(), `
		INSERT INTO nuclei_configs (scope_target_id, targets, templates, severities, uploaded_templates, 
			target_mode, template_ids, exclude_ids, exclude_tags, advanced_config, created_at)
		VALUES ($1::uuid, $2, $3, $4, $5, $6, $7, $8, $9, $10, NOW())
		ON CONFLICT (scope_target_id) 
		DO UPDATE SET 
			targets = EXCLUDED.targets,
			templates = EXCLUDED.templates,
			severities = EXCLUDED.severities,
			uploaded_templates = EXCLUDED.uploaded_templates,
			target_mode = EXCLUDED.target_mode,
			template_ids = EXCLUDED.template_ids,
			exclude_ids = EXCLUDED.exclude_ids,
			exclude_tags = EXCLUDED.exclude_tags,
			advanced_config = EXCLUDED.advanced_config,
			created_at = NOW()
	`, scopeTargetID, config.Targets, config.Templates, config.Severities, uploadedTemplatesJSON,
		config.TargetMode, config.TemplateIDs, config.ExcludeIDs, config.ExcludeTags, advancedConfigJSON)

	if err != nil {
		log.Printf("[ERROR] Failed to save Nuclei config: %v", err)
		http.Error(w, "Failed to save config", http.StatusInternalServerError)
		return
	}

	log.Printf("[INFO] Successfully saved Nuclei config for scope target %s", scopeTargetID)

	// Only propagate to other wildcard targets when explicitly opted in via apply_to_all_wildcards.
	if config.ApplyToAllWildcards {
		var scopeType string
		typeErr := dbPool.QueryRow(r.Context(),
			`SELECT type FROM scope_targets WHERE id = $1::uuid`, scopeTargetID).Scan(&scopeType)

		if typeErr == nil && scopeType == "Wildcard" {
			rows, queryErr := dbPool.Query(r.Context(),
				`SELECT id FROM scope_targets WHERE type = 'Wildcard' AND id != $1::uuid`, scopeTargetID)
			if queryErr == nil {
				defer rows.Close()
				for rows.Next() {
					var otherID string
					if rows.Scan(&otherID) == nil && canWriteConfig(r, otherID) {
						_, _ = dbPool.Exec(r.Context(), `
							INSERT INTO nuclei_configs (scope_target_id, targets, templates, severities, uploaded_templates,
								target_mode, template_ids, exclude_ids, exclude_tags, advanced_config, created_at)
							VALUES ($1::uuid, 
								COALESCE((SELECT targets FROM nuclei_configs WHERE scope_target_id = $1::uuid), '{}'),
								$2, $3, $4, $5, $6, $7, $8, $9, NOW())
							ON CONFLICT (scope_target_id)
							DO UPDATE SET
								templates = EXCLUDED.templates,
								severities = EXCLUDED.severities,
								uploaded_templates = EXCLUDED.uploaded_templates,
								target_mode = EXCLUDED.target_mode,
								template_ids = EXCLUDED.template_ids,
								exclude_ids = EXCLUDED.exclude_ids,
								exclude_tags = EXCLUDED.exclude_tags,
								advanced_config = EXCLUDED.advanced_config,
								created_at = NOW()
						`, otherID, config.Templates, config.Severities, uploadedTemplatesJSON,
							config.TargetMode, config.TemplateIDs, config.ExcludeIDs, config.ExcludeTags, advancedConfigJSON)
					}
				}
				log.Printf("[INFO] Propagated Nuclei config settings to all wildcard targets (opt-in)")
			}
		}
	}

	w.WriteHeader(http.StatusOK)
	json.NewEncoder(w).Encode(map[string]string{"status": "success"})
}

func getNucleiScansForScopeTarget(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	vars := mux.Vars(r)
	scopeTargetID := vars["id"]

	if scopeTargetID == "" {
		http.Error(w, "Missing id parameter", http.StatusBadRequest)
		return
	}

	query := `
		SELECT scan_id, status, targets, templates, result, error, created_at, execution_time
		FROM nuclei_scans 
		WHERE scope_target_id = $1::uuid 
		ORDER BY created_at DESC
	`

	rows, err := dbPool.Query(context.Background(), query, scopeTargetID)
	if err != nil {
		log.Printf("[ERROR] Failed to get Nuclei scans: %v", err)
		http.Error(w, "Failed to get scans", http.StatusInternalServerError)
		return
	}
	defer rows.Close()

	var scans []map[string]interface{}
	for rows.Next() {
		var scanID, status, result, error, executionTime sql.NullString
		var targets, templates []string
		var createdAt time.Time

		err := rows.Scan(&scanID, &status, &targets, &templates, &result, &error, &createdAt, &executionTime)
		if err != nil {
			log.Printf("[ERROR] Failed to scan Nuclei scan row: %v", err)
			continue
		}

		scan := map[string]interface{}{
			"scan_id":        scanID.String,
			"status":         status.String,
			"targets":        targets,
			"templates":      templates,
			"result":         result.String,
			"error":          error.String,
			"created_at":     createdAt,
			"execution_time": executionTime.String,
		}

		scans = append(scans, scan)
	}

	json.NewEncoder(w).Encode(scans)
}

func startNucleiScan(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	vars := mux.Vars(r)
	scopeTargetID := vars["id"]

	if scopeTargetID == "" {
		http.Error(w, "Missing id parameter", http.StatusBadRequest)
		return
	}

	log.Printf("[INFO] Starting Nuclei scan for scope target: %s", scopeTargetID)

	var targets, templates, severities, templateIDs, excludeIDs, excludeTags []string
	var uploadedTemplatesJSON, advancedConfigJSON []byte
	var targetMode sql.NullString
	err := dbPool.QueryRow(context.Background(),
		`SELECT targets, templates, severities, uploaded_templates, 
			COALESCE(target_mode, 'attack_surface'), COALESCE(template_ids, '{}'),
			COALESCE(exclude_ids, '{}'), COALESCE(exclude_tags, '{}'), COALESCE(advanced_config, '{}')
		FROM nuclei_configs WHERE scope_target_id = $1::uuid ORDER BY created_at DESC LIMIT 1`,
		scopeTargetID).Scan(&targets, &templates, &severities, &uploadedTemplatesJSON,
		&targetMode, &templateIDs, &excludeIDs, &excludeTags, &advancedConfigJSON)

	if errors.Is(err, pgx.ErrNoRows) {
		templates, severities = utils.DefaultNucleiTemplates, utils.DefaultNucleiSeverities
	} else if err != nil {
		log.Printf("[ERROR] Failed to get Nuclei config: %v", err)
		http.Error(w, "Could not read the Nuclei settings of this target. Try again.", http.StatusInternalServerError)
		return
	}

	message := "Nuclei scan started successfully"
	if len(targets) == 0 {
		found, foundMode, reason, err := utils.NucleiTargetsWhenNoneChosen(r.Context(), scopeTargetID)
		if err != nil {
			log.Printf("[ERROR] Failed to work out the Nuclei targets of %s: %v", scopeTargetID, err)
			http.Error(w, "Could not work out what to scan on this target. Try again.", http.StatusInternalServerError)
			return
		}
		if len(found) == 0 {
			http.Error(w, reason, http.StatusBadRequest)
			return
		}
		targets, targetMode.String = found, foundMode
		message = fmt.Sprintf("Nuclei scan started. No targets were chosen, so it runs on everything found so far: %d.", len(found))
	}

	var uploadedTemplates []map[string]interface{}
	if len(uploadedTemplatesJSON) > 0 {
		if err := json.Unmarshal(uploadedTemplatesJSON, &uploadedTemplates); err != nil {
			log.Printf("[WARN] Failed to parse uploaded templates: %v", err)
		}
	}

	var advancedConfig map[string]interface{}
	if len(advancedConfigJSON) > 0 {
		if err := json.Unmarshal(advancedConfigJSON, &advancedConfig); err != nil {
			log.Printf("[WARN] Failed to parse advanced config: %v", err)
			advancedConfig = map[string]interface{}{}
		}
	}

	scanID := uuid.New().String()

	_, err = dbPool.Exec(context.Background(), `
		INSERT INTO nuclei_scans (scan_id, scope_target_id, targets, templates, status, created_at) 
		VALUES ($1, $2::uuid, $3, $4, 'pending', NOW())
	`, scanID, scopeTargetID, targets, templates)

	if err != nil {
		log.Printf("[ERROR] Failed to insert Nuclei scan record: %v", err)
		http.Error(w, "Failed to create scan record", http.StatusInternalServerError)
		return
	}

	mode := targetMode.String
	if mode == "" {
		mode = "attack_surface"
	}

	go func() {
		log.Printf("[INFO] Starting background Nuclei scan %s (target_mode: %s)", scanID, mode)
		ctx, finishRun := utils.BeginScanRun("nuclei", scanID)
		defer finishRun()
		if utils.ScanStopped(ctx, "nuclei", scanID) {
			return
		}

		_, err := dbPool.Exec(context.Background(), `
			UPDATE nuclei_scans SET status = 'running', updated_at = NOW() WHERE scan_id = $1 AND status IS DISTINCT FROM 'cancelled'
		`, scanID)

		if err != nil {
			log.Printf("[ERROR] Failed to update scan status to running: %v", err)
			return
		}

		startTime := time.Now()

		var outputFile string
		var findings []utils.NucleiFinding
		var scanErr error

		if mode == "httpx" {
			outputFile, findings, scanErr = utils.ExecuteNucleiScanDirect(
				ctx, scanID, targets, templates, severities, templateIDs, excludeIDs, excludeTags,
				uploadedTemplates, advancedConfig, scopeTargetID)
		} else {
			outputFile, findings, scanErr = utils.ExecuteNucleiScanForScopeTarget(
				ctx, scanID, scopeTargetID, targets, templates, severities, templateIDs, excludeIDs, excludeTags,
				uploadedTemplates, advancedConfig, dbPool)
		}

		executionTime := time.Since(startTime)

		if scanErr != nil && (errors.Is(scanErr, utils.ErrCancelledByOperator) || utils.ScanStopped(ctx, "nuclei", scanID)) {
			if findings == nil {
				findings = []utils.NucleiFinding{}
			}
			findingsJSON, err := json.Marshal(findings)
			if err != nil {
				findingsJSON = []byte("[]")
			}
			_, _ = dbPool.Exec(context.Background(), `
				UPDATE nuclei_scans SET
					status = 'cancelled',
					result = $1,
					execution_time = $2,
					updated_at = NOW()
				WHERE scan_id = $3
			`, string(findingsJSON), executionTime.String(), scanID)
			log.Printf("[INFO] Nuclei scan %s cancelled with %d salvaged findings", scanID, len(findings))
			if outputFile != "" {
				os.Remove(outputFile)
			}
			return
		}

		if scanErr != nil {
			log.Printf("[ERROR] Nuclei scan failed: %v", scanErr)
			_, updateErr := dbPool.Exec(context.Background(), `
				UPDATE nuclei_scans SET 
					status = 'failed', 
					error = $1, 
					execution_time = $2,
					updated_at = NOW() 
				WHERE scan_id = $3 AND status IS DISTINCT FROM 'cancelled'
			`, scanErr.Error(), executionTime.String(), scanID)
			if updateErr != nil {
				log.Printf("[ERROR] Failed to update scan with error: %v", updateErr)
			}
			return
		}

		if findings == nil {
			findings = []utils.NucleiFinding{}
		}
		findingsJSON, err := json.Marshal(findings)
		if err != nil {
			log.Printf("[ERROR] Failed to marshal findings: %v", err)
			findingsJSON = []byte("[]")
		}

		_, err = dbPool.Exec(context.Background(), `
			UPDATE nuclei_scans SET 
				status = 'success', 
				result = $1, 
				execution_time = $2,
				updated_at = NOW() 
			WHERE scan_id = $3 AND status IS DISTINCT FROM 'cancelled'
		`, string(findingsJSON), executionTime.String(), scanID)

		if err != nil {
			log.Printf("[ERROR] Failed to update scan with results: %v", err)
		} else {
			log.Printf("[INFO] Nuclei scan %s completed successfully with %d findings", scanID, len(findings))
		}

		if outputFile != "" {
			os.Remove(outputFile)
		}
	}()

	response := map[string]string{
		"scan_id": scanID,
		"status":  "pending",
		"message": message,
	}

	log.Printf("[INFO] Nuclei scan %s initiated for scope target %s", scanID, scopeTargetID)
	json.NewEncoder(w).Encode(response)
}

func getNucleiScanStatus(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	vars := mux.Vars(r)
	scanID := vars["scan_id"]

	if scanID == "" {
		http.Error(w, "Missing scan_id parameter", http.StatusBadRequest)
		return
	}

	var status, result, error, executionTime sql.NullString
	var createdAt, updatedAt time.Time

	err := dbPool.QueryRow(context.Background(), `
		SELECT status, result, error, execution_time, created_at, updated_at
		FROM nuclei_scans 
		WHERE scan_id = $1
	`, scanID).Scan(&status, &result, &error, &executionTime, &createdAt, &updatedAt)

	if err != nil {
		if err == pgx.ErrNoRows {
			http.Error(w, "Scan not found", http.StatusNotFound)
			return
		}
		log.Printf("[ERROR] Failed to get scan status: %v", err)
		http.Error(w, "Failed to get scan status", http.StatusInternalServerError)
		return
	}

	response := map[string]interface{}{
		"scan_id":        scanID,
		"status":         status.String,
		"result":         result.String,
		"error":          error.String,
		"execution_time": executionTime.String,
		"created_at":     createdAt,
		"updated_at":     updatedAt,
	}

	json.NewEncoder(w).Encode(response)
}

var nucleiTemplateCache struct {
	mu          sync.RWMutex
	templates   []map[string]interface{}
	directories []map[string]interface{}
	fetchedAt   time.Time
}

func listNucleiTemplates(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")

	nucleiTemplateCache.mu.RLock()
	cachedTemplates := nucleiTemplateCache.templates
	cachedDirectories := nucleiTemplateCache.directories
	cacheValid := cachedTemplates != nil && time.Since(nucleiTemplateCache.fetchedAt) < 30*time.Minute
	nucleiTemplateCache.mu.RUnlock()

	if cacheValid {
		json.NewEncoder(w).Encode(map[string]interface{}{
			"templates":   cachedTemplates,
			"directories": cachedDirectories,
			"cached":      true,
		})
		return
	}

	log.Printf("[INFO] Fetching Nuclei template list from container")

	tlCtx, tlCancel := context.WithTimeout(r.Context(), 60*time.Second)
	cmd := exec.CommandContext(tlCtx, "docker", "exec", "ars0n-framework-v2-nuclei-1", "nuclei", "-tl")
	output, err := cmd.Output()
	tlCancel()
	if err != nil {
		log.Printf("[ERROR] Failed to list Nuclei templates: %v", err)
		http.Error(w, "Failed to list templates", http.StatusInternalServerError)
		return
	}

	templates, directories := parseNucleiTemplateList(string(output))

	nucleiTemplateCache.mu.Lock()
	nucleiTemplateCache.templates = templates
	nucleiTemplateCache.directories = directories
	nucleiTemplateCache.fetchedAt = time.Now()
	nucleiTemplateCache.mu.Unlock()

	log.Printf("[INFO] Found %d Nuclei templates in %d directories", len(templates), len(directories))

	json.NewEncoder(w).Encode(map[string]interface{}{
		"templates":   templates,
		"directories": directories,
		"cached":      false,
	})
}

// parseNucleiTemplateList turns the output of nuclei -tl into the templates and their directories.
func parseNucleiTemplateList(output string) (templates, directories []map[string]interface{}) {
	lines := strings.Split(strings.TrimSpace(output), "\n")
	dirMap := make(map[string]int)

	for _, line := range lines {
		line = strings.TrimSpace(line)
		// The scanner prints its banner and update notices around the list.
		if !strings.HasSuffix(line, ".yaml") && !strings.HasSuffix(line, ".yml") {
			continue
		}

		parts := strings.Split(line, "/")
		dir := ""
		if len(parts) > 1 {
			dir = strings.Join(parts[:len(parts)-1], "/")
		}

		templateID := strings.TrimSuffix(parts[len(parts)-1], ".yaml")
		templateID = strings.TrimSuffix(templateID, ".yml")

		templates = append(templates, map[string]interface{}{
			"id":        templateID,
			"path":      line,
			"directory": dir,
		})

		if dir != "" {
			dirMap[dir]++
			for i := 1; i < len(parts)-1; i++ {
				parentDir := strings.Join(parts[:i+1], "/")
				if _, exists := dirMap[parentDir]; !exists {
					dirMap[parentDir] = 0
				}
			}
		}
	}

	for dir, count := range dirMap {
		directories = append(directories, map[string]interface{}{
			"path":  dir,
			"count": count,
		})
	}
	return templates, directories
}

func getWildcardNucleiTargets(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	vars := mux.Vars(r)
	scopeTargetID := vars["id"]

	if scopeTargetID == "" {
		http.Error(w, "Missing id parameter", http.StatusBadRequest)
		return
	}

	log.Printf("[INFO] Getting wildcard Nuclei targets (HTTPX results) for scope target: %s", scopeTargetID)

	live, err := utils.LatestLiveWebServers(r.Context(), scopeTargetID)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) && !errors.Is(err, utils.ErrLastHttpxFoundNothing) {
		log.Printf("[ERROR] Failed to get HTTPX results: %v", err)
		http.Error(w, "Failed to get live web servers", http.StatusInternalServerError)
		return
	}

	targets := make([]map[string]interface{}, 0, len(live))
	for i, address := range live {
		targets = append(targets, map[string]interface{}{
			"id":               fmt.Sprintf("httpx-%d", i),
			"url":              address,
			"asset_type":       "live_web_server",
			"asset_identifier": address,
		})
	}

	log.Printf("[INFO] Found %d live web server targets for wildcard scope target %s", len(targets), scopeTargetID)
	json.NewEncoder(w).Encode(map[string]interface{}{
		"targets": targets,
		"count":   len(targets),
	})
}
