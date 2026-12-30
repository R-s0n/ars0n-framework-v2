package utils

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// Generic, schema-driven database bundle export/import (the .rs0n whole-target snapshot).
//
// WHY THIS REPLACES THE OLD MAP. The previous exporter (exportTableQueries in dbImportExport.go) was a
// hand-maintained map of 69 tables with EXPLICIT column lists. Two failure modes were baked in: a table
// nobody added to the map was silently absent from every export, and a COLUMN added to a covered table
// was silently dropped because the SELECT named the old columns. The result, by the time anyone looked,
// was that essentially the entire URL workflow - manual crawl, replay/variants, flows, auth, authz,
// endpoints, vectors, triage, fuzz, WAF probe, threat model, per-target settings - exported nothing.
//
// The engine here asks the DATABASE what to export, every time:
//   - every table with a scope_target_id column is a per-target table, filtered by the chosen targets;
//   - every table reachable from those by a foreign key is pulled in a fixpoint closure, so a child
//     three hops from the scope target (fuzz_finding_evidence -> fuzz_findings -> fuzz_runs) still
//     travels with it;
//   - content-addressed body blobs, which have no scope_target_id and no formal FK, are pulled by the
//     sha256 values the exported captures reference;
//   - every row is serialised with to_jsonb, so EVERY column and EVERY type (uuid, jsonb, arrays,
//     bytea, timestamps) crosses the wire exactly, with no per-column code to fall out of date.
//
// Import is the mirror: jsonb_populate_record turns each stored row back into the table's real rowtype,
// upserting on the table's ACTUAL primary key (not an assumed "id"). Foreign-key triggers are disabled
// for the load with SET LOCAL session_replication_role='replica', because the snapshot is internally
// consistent by construction and enforcing FKs mid-load would only force a topological sort that
// self-referential tables (replay_request_versions.parent_version_id) and cycles would break anyway.

// Files from 2.1 on end with export_end. Without it a file that broke off can look like a whole one.
const bundleFormatVersion = "2.1"

// bundleEnd is the last thing in a file: how many rows it has of each table.
type bundleEnd struct {
	Rows map[string]int `json:"rows"`
}

// ErrBundleIncomplete means that a file has no proper end, or fewer rows than its end says.
var ErrBundleIncomplete = errors.New("the export file is incomplete")

// brokenOff turns "the file ended here" from a reader into ErrBundleIncomplete. Only for errors of
// reading the file: a lost database connection gives the same io error.
func brokenOff(err error) error {
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return fmt.Errorf("%w: %v", ErrBundleIncomplete, err)
	}
	return err
}

func checkBundleEnd(version string, end *bundleEnd, read map[string]int) error {
	if end == nil {
		if version == "" || version == "2.0" {
			return nil // written before there was an end mark
		}
		return fmt.Errorf("%w: it has no end mark", ErrBundleIncomplete)
	}
	for table, rows := range end.Rows {
		if read[table] != rows {
			return fmt.Errorf("%w: it has %d of %d rows of %s", ErrBundleIncomplete, read[table], rows, table)
		}
	}
	return nil
}

// safeIdent guards every identifier interpolated into SQL. Names come from information_schema, so they
// are already trusted; this is defence in depth against a future caller passing something else.
var safeIdent = regexp.MustCompile(`^[a-z_][a-z0-9_]*$`)

func quoteIdent(name string) (string, error) {
	if !safeIdent.MatchString(name) {
		return "", fmt.Errorf("unsafe identifier %q", name)
	}
	return `"` + name + `"`, nil
}

// bundleFile is the on-disk shape (gzip of this JSON). Field names match the v1 format so the client's
// counters and any old reader keep working; rows are json.RawMessage so a bigint id or a deep jsonb
// body is never rounded through float64.
type bundleFile struct {
	ExportMetadata ExportMetadata               `json:"export_metadata"`
	ScopeTargets   []json.RawMessage            `json:"scope_targets"`
	TableData      map[string][]json.RawMessage `json:"table_data"`
	ExportEnd      *bundleEnd                   `json:"export_end,omitempty"`
}

type fkEdge struct {
	childCol    string
	parentTable string
	parentCol   string
}

// bundleSchema is the live picture of the database the engine plans against.
type bundleSchema struct {
	allTables        map[string]bool     // every base table in public (excluding bundleSkipTables)
	perTarget        map[string]bool     // tables with a scope_target_id column
	importableTables map[string]bool     // strict allowlist: per-target closure minus denied global/secret tables
	pk               map[string][]string // table -> primary key columns (nil = no PK)
	columns          map[string][]string // table -> all column names
	childFKs         map[string][]fkEdge // child table -> its outbound FK edges
	// refCols[parentTable][parentCol] = true when some FK points at that column, so export only has to
	// remember the values of columns something can reference.
	refCols map[string]map[string]bool
	// maxLen[table][column] is the length limit of a varchar column.
	maxLen map[string]map[string]int
}

// bundleSkipTables are never exported or imported: a PK-less backup artefact, and the migration
// bookkeeping table (its rows are about THIS database's migration history, not the target's findings).
var bundleSkipTables = map[string]bool{
	"cue_backup_prekeyfix": true,
	"schema_migrations":    true,
	"users":                true,
	"auth_sessions":        true,
	"webauthn_credentials": true,
	"invite_tokens":        true,
	"api_tokens":           true,
	"extension_pair_codes": true,
	"user_preferences":     true,
	"security_audit_log":   true,
	"scope_target_members": true,
	"custom_workflows":     true,
	"custom_tools":         true,
	"custom_steps":         true,
	"assistant_events":     true,
}

// bundleDeniedTables are instance-global, credential, filesystem-path, or operator-auth tables that
// a target .rs0n snapshot must never overwrite on import, even if a crafted bundle includes them.
var bundleDeniedTables = map[string]bool{
	"cue_backup_prekeyfix": true,
	"schema_migrations":    true,
	"api_keys":             true,
	"ai_api_keys":          true,
	"user_settings":        true,
	"oob_webhook_settings": true,
	"framework_secrets":    true,
	"ffuf_wordlists":       true,
	"mcp_server_config":    true,
	"auto_scan_config":     true,
	"settings":             true,
	"users":                true,
	"sessions":             true,
	"auth_sessions":        true,
	"webauthn_credentials": true,
	"invite_tokens":        true,
	"api_tokens":           true,
	"extension_pair_codes": true,
	"user_preferences":     true,
	"security_audit_log":   true,
	"scope_target_members": true,
	"custom_workflows":     true,
	"custom_tools":         true,
	"custom_steps":         true,
	"assistant_events":     true,
}

// isBundleDeniedTable reports whether a table name is explicitly barred from .rs0n bundle import.
func isBundleDeniedTable(table string) bool {
	if bundleDeniedTables[table] {
		return true
	}
	if strings.HasPrefix(table, "operator_") ||
		strings.HasPrefix(table, "security_audit_") ||
		strings.HasPrefix(table, "webauthn_") {
		return true
	}
	return false
}

// computeImportableTables computes the exact set of tables a .rs0n target snapshot is permitted to
// write: scope_targets, every table carrying a scope_target_id column, every child table reachable
// via foreign keys from those tables, and content-addressed manual_crawl_body_blobs, strictly minus
// any denied global, secret, or operator-auth table.
func computeImportableTables(s *bundleSchema) map[string]bool {
	allowed := map[string]bool{}
	if s.allTables["scope_targets"] && !isBundleDeniedTable("scope_targets") {
		allowed["scope_targets"] = true
	}
	for table := range s.perTarget {
		if s.allTables[table] && !isBundleDeniedTable(table) {
			allowed[table] = true
		}
	}
	for pass := 0; pass < 20; pass++ {
		changed := false
		for table := range s.allTables {
			if allowed[table] || isBundleDeniedTable(table) {
				continue
			}
			for _, edge := range s.childFKs[table] {
				if allowed[edge.parentTable] {
					allowed[table] = true
					changed = true
					break
				}
			}
		}
		if !changed {
			break
		}
	}
	if s.allTables["manual_crawl_body_blobs"] && !isBundleDeniedTable("manual_crawl_body_blobs") {
		allowed["manual_crawl_body_blobs"] = true
	}
	return allowed
}

func collectBundleSchema(ctx context.Context) (*bundleSchema, error) {
	s := &bundleSchema{
		allTables: map[string]bool{},
		perTarget: map[string]bool{},
		pk:        map[string][]string{},
		columns:   map[string][]string{},
		childFKs:  map[string][]fkEdge{},
		refCols:   map[string]map[string]bool{},
		maxLen:    map[string]map[string]int{},
	}

	// All base tables, and every column in order.
	rows, err := dbPool.Query(ctx, `
		SELECT c.table_name, c.column_name, COALESCE(c.character_maximum_length, 0)
		  FROM information_schema.columns c
		  JOIN information_schema.tables t
		    ON t.table_schema = c.table_schema AND t.table_name = c.table_name
		 WHERE c.table_schema = 'public' AND t.table_type = 'BASE TABLE'
		 ORDER BY c.table_name, c.ordinal_position`)
	if err != nil {
		return nil, fmt.Errorf("read columns: %w", err)
	}
	for rows.Next() {
		var table, col string
		var maxLen int
		if err := rows.Scan(&table, &col, &maxLen); err != nil {
			rows.Close()
			return nil, err
		}
		if bundleSkipTables[table] {
			continue
		}
		s.allTables[table] = true
		s.columns[table] = append(s.columns[table], col)
		if maxLen > 0 {
			if s.maxLen[table] == nil {
				s.maxLen[table] = map[string]int{}
			}
			s.maxLen[table][col] = maxLen
		}
		if col == "scope_target_id" {
			s.perTarget[table] = true
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}

	// Primary keys.
	pkRows, err := dbPool.Query(ctx, `
		SELECT tc.table_name, kcu.column_name
		  FROM information_schema.table_constraints tc
		  JOIN information_schema.key_column_usage kcu
		    ON tc.constraint_name = kcu.constraint_name AND tc.table_schema = kcu.table_schema
		 WHERE tc.constraint_type = 'PRIMARY KEY' AND tc.table_schema = 'public'
		 ORDER BY tc.table_name, kcu.ordinal_position`)
	if err != nil {
		return nil, fmt.Errorf("read primary keys: %w", err)
	}
	for pkRows.Next() {
		var table, col string
		if err := pkRows.Scan(&table, &col); err != nil {
			pkRows.Close()
			return nil, err
		}
		if s.allTables[table] {
			s.pk[table] = append(s.pk[table], col)
		}
	}
	pkRows.Close()
	if err := pkRows.Err(); err != nil {
		return nil, err
	}

	// Foreign keys. Grouped by constraint so a composite FK contributes matched column pairs in order,
	// not a cartesian product of the two column lists (which the naive three-way join produces). Read from
	// the catalog itself: the information_schema views took seconds here, and sometimes did not end.
	fkRows, err := dbPool.Query(ctx, `
		SELECT con.conname, child.relname, child_col.attname, parent.relname, parent_col.attname, k.ord::int
		  FROM pg_constraint con
		  CROSS JOIN LATERAL unnest(con.conkey, con.confkey) WITH ORDINALITY AS k(child_num, parent_num, ord)
		  JOIN pg_class child ON child.oid = con.conrelid
		  JOIN pg_class parent ON parent.oid = con.confrelid
		  JOIN pg_attribute child_col ON child_col.attrelid = con.conrelid AND child_col.attnum = k.child_num
		  JOIN pg_attribute parent_col ON parent_col.attrelid = con.confrelid AND parent_col.attnum = k.parent_num
		 WHERE con.contype = 'f' AND con.connamespace = 'public'::regnamespace
		 ORDER BY con.conname, child.relname, k.ord`)
	if err != nil {
		return nil, fmt.Errorf("read foreign keys: %w", err)
	}
	for fkRows.Next() {
		var cname, child, childCol, parent, parentCol string
		var ord int
		if err := fkRows.Scan(&cname, &child, &childCol, &parent, &parentCol, &ord); err != nil {
			fkRows.Close()
			return nil, err
		}
		if !s.allTables[child] || !s.allTables[parent] {
			continue
		}
		s.childFKs[child] = append(s.childFKs[child], fkEdge{childCol: childCol, parentTable: parent, parentCol: parentCol})
		if s.refCols[parent] == nil {
			s.refCols[parent] = map[string]bool{}
		}
		s.refCols[parent][parentCol] = true
	}
	fkRows.Close()
	if err := fkRows.Err(); err != nil {
		return nil, err
	}

	s.importableTables = computeImportableTables(s)
	return s, nil
}

// topologicalSortTables orders tables so parent tables precede child tables according to schema.childFKs.
// Self-referential FK edges (parent == child) are ignored for ordering and handled separately when
// importing under live FK enforcement. Ties are broken alphabetically for deterministic output.
func topologicalSortTables(s *bundleSchema, tables []string) []string {
	if len(tables) <= 1 || s == nil {
		out := append([]string(nil), tables...)
		sort.Strings(out)
		return out
	}
	inSet := make(map[string]bool, len(tables))
	for _, t := range tables {
		inSet[t] = true
	}

	inDegree := make(map[string]int, len(inSet))
	childrenOf := make(map[string][]string, len(inSet))
	for t := range inSet {
		inDegree[t] = 0
	}
	for child := range inSet {
		seenParents := map[string]bool{}
		for _, e := range s.childFKs[child] {
			parent := e.parentTable
			if parent == child || !inSet[parent] || seenParents[parent] {
				continue
			}
			seenParents[parent] = true
			childrenOf[parent] = append(childrenOf[parent], child)
			inDegree[child]++
		}
	}

	ready := make([]string, 0, len(inSet))
	for t, deg := range inDegree {
		if deg == 0 {
			ready = append(ready, t)
		}
	}
	sort.Strings(ready)

	ordered := make([]string, 0, len(inSet))
	for len(ready) > 0 {
		cur := ready[0]
		ready = ready[1:]
		ordered = append(ordered, cur)
		for _, child := range childrenOf[cur] {
			inDegree[child]--
			if inDegree[child] == 0 {
				ready = append(ready, child)
			}
		}
		sort.Strings(ready)
	}

	// Append any remaining tables (only possible if a multi-table FK cycle exists) deterministically.
	if len(ordered) < len(inSet) {
		placed := make(map[string]bool, len(ordered))
		for _, t := range ordered {
			placed[t] = true
		}
		var rest []string
		for t := range inSet {
			if !placed[t] {
				rest = append(rest, t)
			}
		}
		sort.Strings(rest)
		ordered = append(ordered, rest...)
	}
	return ordered
}

// planExportTables computes every exportable table (excluding scope_targets and content-addressed
// manual_crawl_body_blobs, which is streamed last) in topological parent-first order.
func planExportTables(s *bundleSchema) []string {
	candidates := make([]string, 0, len(s.importableTables))
	for t := range s.importableTables {
		if t == "scope_targets" || t == "manual_crawl_body_blobs" {
			continue
		}
		candidates = append(candidates, t)
	}
	return topologicalSortTables(s, candidates)
}

// selfFKColumns returns the column names on table that reference the same table via a foreign key.
func selfFKColumns(s *bundleSchema, table string) map[string]bool {
	if s == nil {
		return nil
	}
	var out map[string]bool
	for _, e := range s.childFKs[table] {
		if e.parentTable == table {
			if out == nil {
				out = map[string]bool{}
			}
			out[e.childCol] = true
		}
	}
	return out
}

// ---------------------------------------------------------------------------
// Export
// ---------------------------------------------------------------------------

// preparedBundleExport holds validated export preflight state so HTTP handlers can validate inputs
// and query scope_targets BEFORE committing HTTP 200 streaming headers.
type preparedBundleExport struct {
	schema         *bundleSchema
	scopeTargetIDs []string
	scopeTargets   []json.RawMessage
	targetNames    []string
	orderedTables  []string
	// redactor hides secrets. It is nil when they are exported on purpose.
	redactor *exportRedactor
}

// openExportRedactor reads the secrets to look for before the first byte of the file is written, so
// that a problem with them stops the export instead of letting one through.
func openExportRedactor(ctx context.Context, schema *bundleSchema, scopeTargetIDs []string, redactSecrets bool) (*exportRedactor, error) {
	if !redactSecrets {
		return nil, nil
	}
	redactor, err := newExportRedactor(schema.maxLen)
	if err != nil {
		return nil, err
	}
	return redactor, redactor.loadKnownSecrets(ctx, scopeTargetIDs)
}

func prepareBundleExport(ctx context.Context, scopeTargetIDs []string, redactSecrets bool) (*preparedBundleExport, error) {
	if len(scopeTargetIDs) == 0 {
		return nil, fmt.Errorf("no scope targets specified")
	}
	schema, err := collectBundleSchema(ctx)
	if err != nil {
		return nil, err
	}

	redactor, err := openExportRedactor(ctx, schema, scopeTargetIDs, redactSecrets)
	if err != nil {
		return nil, err
	}

	rows, err := dbPool.Query(ctx, `SELECT to_jsonb(t)::text FROM "scope_targets" t WHERE id = ANY($1)`, scopeTargetIDs)
	if err != nil {
		return nil, fmt.Errorf("export scope_targets: %w", err)
	}
	defer rows.Close()

	var stRows []json.RawMessage
	var names []string
	for rows.Next() {
		var raw []byte
		if err := rows.Scan(&raw); err != nil {
			return nil, fmt.Errorf("scan scope_targets: %w", err)
		}
		cp := make([]byte, len(raw))
		copy(cp, raw)
		stRows = append(stRows, cp)
		var m map[string]interface{}
		if json.Unmarshal(cp, &m) == nil {
			if n, ok := m["scope_target"].(string); ok {
				if redactor != nil {
					n = redactor.text(n)
				}
				names = append(names, n)
			}
		}
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate scope_targets: %w", err)
	}

	return &preparedBundleExport{
		schema:         schema,
		scopeTargetIDs: scopeTargetIDs,
		scopeTargets:   stRows,
		targetNames:    names,
		orderedTables:  planExportTables(schema),
		redactor:       redactor,
	}, nil
}

// streamBundleExport writes a v2.0 JSON bundle directly to w (typically a gzip.Writer wrapping an
// http.ResponseWriter) one row at a time in topological parent-first order. Peak RAM stays O(1)
// with respect to blob/row payload size: only lightweight FK target key values and capture sha256
// hashes are retained in memory while streaming.
func streamBundleExport(ctx context.Context, w io.Writer, prep *preparedBundleExport) (ExportMetadata, error) {
	meta := ExportMetadata{
		ExportedAt:     time.Now().UTC(),
		Version:        bundleFormatVersion,
		ScopeTargetIDs: prep.scopeTargetIDs,
		ScopeTargets:   prep.targetNames,
		Redacted:       prep.redactor != nil,
	}

	schema := prep.schema
	exportedVals := map[string]map[string]map[string]bool{}
	blobShas := map[string]bool{}

	recordRefVals := func(table string, raw json.RawMessage) {
		wanted := schema.refCols[table]
		needBlobs := table == "manual_crawl_captures"
		if len(wanted) == 0 && !needBlobs {
			return
		}
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.UseNumber()
		var m map[string]interface{}
		if err := dec.Decode(&m); err != nil {
			return
		}
		for col := range wanted {
			if v, ok := m[col]; ok && v != nil {
				if exportedVals[table] == nil {
					exportedVals[table] = map[string]map[string]bool{}
				}
				if exportedVals[table][col] == nil {
					exportedVals[table][col] = map[string]bool{}
				}
				exportedVals[table][col][fmt.Sprintf("%v", v)] = true
			}
		}
		if needBlobs {
			if s, ok := m["response_body_sha256"].(string); ok && s != "" {
				blobShas[s] = true
			}
			collectSha256(m["storage_originals"], blobShas)
		}
	}

	// Write front header: export_metadata MUST come first so peekBundleVersion reads version in O(1).
	metaBytes, err := json.Marshal(meta)
	if err != nil {
		return meta, fmt.Errorf("marshal export_metadata: %w", err)
	}
	if _, err := io.WriteString(w, `{"export_metadata":`); err != nil {
		return meta, err
	}
	if _, err := w.Write(metaBytes); err != nil {
		return meta, err
	}

	// Write scope_targets array.
	if _, err := io.WriteString(w, `,"scope_targets":[`); err != nil {
		return meta, err
	}
	for i, raw := range prep.scopeTargets {
		recordRefVals("scope_targets", raw)
		outRow := raw
		if prep.redactor != nil {
			if outRow, err = prep.redactor.row("scope_targets", raw); err != nil {
				return meta, err
			}
		}
		if i > 0 {
			if _, err := io.WriteString(w, ","); err != nil {
				return meta, err
			}
		}
		if _, err := w.Write(outRow); err != nil {
			return meta, err
		}
	}
	if _, err := io.WriteString(w, `],"table_data":{`); err != nil {
		return meta, err
	}

	totalRecords := len(prep.scopeTargets)
	var tablesExported []string
	end := bundleEnd{Rows: map[string]int{"scope_targets": totalRecords}}
	firstTable := true

	streamTable := func(table, where string, args ...interface{}) error {
		qt, err := quoteIdent(table)
		if err != nil {
			return err
		}
		rowExpr := "to_jsonb(t)"
		if table == "workflow_step_marks" {
			rowExpr = "(to_jsonb(t) - 'set_by')"
		} else if table == "custom_tool_runs" {
			rowExpr = "(to_jsonb(t) - 'tool_id')"
		} else if table == "custom_tool_items" {
			rowExpr = "(to_jsonb(t) - 'id')"
		}
		sqlStr := fmt.Sprintf("SELECT %s::text FROM %s t", rowExpr, qt)
		if where != "" {
			sqlStr += " WHERE " + where
		}
		rows, err := dbPool.Query(ctx, sqlStr, args...)
		if err != nil {
			return err
		}
		defer rows.Close()

		tableOpened := false
		rowCount := 0
		for rows.Next() {
			var raw []byte
			if err := rows.Scan(&raw); err != nil {
				return err
			}
			recordRefVals(table, raw)
			outRow := json.RawMessage(raw)
			if prep.redactor != nil {
				if outRow, err = prep.redactor.row(table, outRow); err != nil {
					return err
				}
			}
			if !tableOpened {
				if !firstTable {
					if _, err := io.WriteString(w, ","); err != nil {
						return err
					}
				}
				keyBytes, _ := json.Marshal(table)
				if _, err := w.Write(keyBytes); err != nil {
					return err
				}
				if _, err := io.WriteString(w, ":["); err != nil {
					return err
				}
				tableOpened = true
				firstTable = false
			} else {
				if _, err := io.WriteString(w, ","); err != nil {
					return err
				}
			}
			if _, err := w.Write(outRow); err != nil {
				return err
			}
			rowCount++
		}
		if err := rows.Err(); err != nil {
			return err
		}
		if tableOpened {
			if _, err := io.WriteString(w, "]"); err != nil {
				return err
			}
			tablesExported = append(tablesExported, table)
			totalRecords += rowCount
			end.Rows[table] += rowCount
		}
		return nil
	}

	for _, table := range prep.orderedTables {
		if schema.perTarget[table] {
			if err := streamTable(table, "scope_target_id = ANY($1)", prep.scopeTargetIDs); err != nil {
				return meta, fmt.Errorf("stream %s: %w", table, err)
			}
			continue
		}
		edges := schema.childFKs[table]
		if len(edges) == 0 {
			continue
		}
		var conds []string
		var args []interface{}
		for _, e := range edges {
			if e.parentTable == table {
				continue
			}
			vals := exportedVals[e.parentTable][e.parentCol]
			if len(vals) == 0 {
				continue
			}
			qc, err := quoteIdent(e.childCol)
			if err != nil {
				continue
			}
			args = append(args, setToSlice(vals))
			conds = append(conds, fmt.Sprintf("%s = ANY($%d)", qc, len(args)))
		}
		if len(conds) == 0 {
			continue
		}
		if err := streamTable(table, strings.Join(conds, " OR "), args...); err != nil {
			return meta, fmt.Errorf("stream child %s: %w", table, err)
		}
	}

	if schema.allTables["manual_crawl_body_blobs"] && len(blobShas) > 0 {
		if err := streamTable("manual_crawl_body_blobs", "sha256 = ANY($1)", setToSlice(blobShas)); err != nil {
			return meta, fmt.Errorf("stream manual_crawl_body_blobs: %w", err)
		}
	}

	endBytes, err := json.Marshal(end)
	if err != nil {
		return meta, fmt.Errorf("marshal export_end: %w", err)
	}
	if _, err := fmt.Fprintf(w, `},"export_end":%s}`, endBytes); err != nil {
		return meta, err
	}

	meta.TotalRecords = totalRecords
	meta.TablesExported = tablesExported
	return meta, nil
}

// exportBundle produces a redacted in-memory whole-target snapshot (used by CSV export and internal
// callers that need random access across tables).
func exportBundle(ctx context.Context, scopeTargetIDs []string) (*bundleFile, error) {
	return exportBundleWithOptions(ctx, scopeTargetIDs, true)
}

// exportBundleWithOptions produces a whole-target snapshot with optional secret redaction.
func exportBundleWithOptions(ctx context.Context, scopeTargetIDs []string, redactSecrets bool) (*bundleFile, error) {
	if len(scopeTargetIDs) == 0 {
		return nil, fmt.Errorf("no scope targets specified")
	}
	schema, err := collectBundleSchema(ctx)
	if err != nil {
		return nil, err
	}

	redactor, err := openExportRedactor(ctx, schema, scopeTargetIDs, redactSecrets)
	if err != nil {
		return nil, err
	}

	out := &bundleFile{TableData: map[string][]json.RawMessage{}}

	// exportedVals[table][col] = set of stringified values that other rows can reference. Only columns
	// that are FK targets are tracked, which keeps this to a handful of id/scan_id columns.
	exportedVals := map[string]map[string]map[string]bool{}
	// rowKeys[table] = set of already-exported row identities, so a child pulled through two FK paths is
	// stored once.
	rowKeys := map[string]map[string]bool{}

	remember := func(table string, raws []json.RawMessage) {
		wanted := schema.refCols[table]
		pkCols := schema.pk[table]
		for _, raw := range raws {
			var m map[string]interface{}
			if err := json.Unmarshal(raw, &m); err != nil {
				continue
			}
			// Track referenceable values.
			for col := range wanted {
				if v, ok := m[col]; ok && v != nil {
					if exportedVals[table] == nil {
						exportedVals[table] = map[string]map[string]bool{}
					}
					if exportedVals[table][col] == nil {
						exportedVals[table][col] = map[string]bool{}
					}
					exportedVals[table][col][fmt.Sprintf("%v", v)] = true
				}
			}
			// Track row identity (by PK) for dedupe.
			if len(pkCols) > 0 {
				if rowKeys[table] == nil {
					rowKeys[table] = map[string]bool{}
				}
				rowKeys[table][rowIdentity(m, pkCols)] = true
			}
		}
	}

	redactSlice := func(table string, raws []json.RawMessage) ([]json.RawMessage, error) {
		if redactor == nil || len(raws) == 0 {
			return raws, nil
		}
		res := make([]json.RawMessage, len(raws))
		for i, raw := range raws {
			if res[i], err = redactor.row(table, raw); err != nil {
				return nil, err
			}
		}
		return res, nil
	}

	selectWhere := func(table, where string, args ...interface{}) ([]json.RawMessage, error) {
		qt, err := quoteIdent(table)
		if err != nil {
			return nil, err
		}
		rowExpr := "to_jsonb(t)"
		if table == "workflow_step_marks" {
			rowExpr = "(to_jsonb(t) - 'set_by')"
		} else if table == "custom_tool_runs" {
			rowExpr = "(to_jsonb(t) - 'tool_id')"
		} else if table == "custom_tool_items" {
			rowExpr = "(to_jsonb(t) - 'id')"
		}
		sql := fmt.Sprintf("SELECT %s::text FROM %s t", rowExpr, qt)
		if where != "" {
			sql += " WHERE " + where
		}
		rows, err := dbPool.Query(ctx, sql, args...)
		if err != nil {
			return nil, err
		}
		defer rows.Close()
		var raws []json.RawMessage
		for rows.Next() {
			var raw []byte
			if err := rows.Scan(&raw); err != nil {
				return nil, err
			}
			cp := make([]byte, len(raw))
			copy(cp, raw)
			raws = append(raws, cp)
		}
		return raws, rows.Err()
	}

	// scope_targets themselves.
	stRows, err := selectWhere("scope_targets", "id = ANY($1)", scopeTargetIDs)
	if err != nil {
		return nil, fmt.Errorf("export scope_targets: %w", err)
	}
	remember("scope_targets", stRows)
	if out.ScopeTargets, err = redactSlice("scope_targets", stRows); err != nil {
		return nil, err
	}

	var tablesExported []string
	total := len(stRows)

	// Export in topological parent-first order across all per-target and child tables.
	ordered := planExportTables(schema)
	for _, table := range ordered {
		if schema.perTarget[table] {
			raws, err := selectWhere(table, "scope_target_id = ANY($1)", scopeTargetIDs)
			if err != nil {
				return nil, fmt.Errorf("export %s: %w", table, err)
			}
			if len(raws) > 0 {
				remember(table, raws)
				if out.TableData[table], err = redactSlice(table, raws); err != nil {
					return nil, err
				}
				tablesExported = append(tablesExported, table)
				total += len(raws)
			}
			continue
		}
		edges := schema.childFKs[table]
		if len(edges) == 0 {
			continue
		}
		var conds []string
		var args []interface{}
		for _, e := range edges {
			if e.parentTable == table {
				continue
			}
			vals := exportedVals[e.parentTable][e.parentCol]
			if len(vals) == 0 {
				continue
			}
			qc, err := quoteIdent(e.childCol)
			if err != nil {
				continue
			}
			args = append(args, setToSlice(vals))
			conds = append(conds, fmt.Sprintf("%s = ANY($%d)", qc, len(args)))
		}
		if len(conds) == 0 {
			continue
		}
		raws, err := selectWhere(table, strings.Join(conds, " OR "), args...)
		if err != nil {
			return nil, fmt.Errorf("export %s: %w", table, err)
		}
		fresh := dedupeNewRows(raws, schema.pk[table], rowKeys[table])
		if len(fresh) > 0 {
			remember(table, fresh)
			clean, err := redactSlice(table, fresh)
			if err != nil {
				return nil, err
			}
			out.TableData[table] = append(out.TableData[table], clean...)
			if !bundleContains(tablesExported, table) {
				tablesExported = append(tablesExported, table)
			}
			total += len(fresh)
		}
	}

	// Content-addressed body blobs: no scope_target_id, no FK, referenced by captures' sha256 values.
	if schema.allTables["manual_crawl_body_blobs"] {
		blobRaws, err := exportBodyBlobs(ctx, out)
		if err != nil {
			return nil, fmt.Errorf("export manual_crawl_body_blobs: %w", err)
		}
		if len(blobRaws) > 0 {
			if out.TableData["manual_crawl_body_blobs"], err = redactSlice("manual_crawl_body_blobs", blobRaws); err != nil {
				return nil, err
			}
			tablesExported = append(tablesExported, "manual_crawl_body_blobs")
			total += len(blobRaws)
		}
	}

	names := make([]string, 0, len(stRows))
	for _, raw := range out.ScopeTargets {
		var m map[string]interface{}
		if json.Unmarshal(raw, &m) == nil {
			if n, ok := m["scope_target"].(string); ok {
				names = append(names, n)
			}
		}
	}

	out.ExportEnd = &bundleEnd{Rows: map[string]int{"scope_targets": len(out.ScopeTargets)}}
	for table, rows := range out.TableData {
		out.ExportEnd.Rows[table] = len(rows)
	}
	out.ExportMetadata = ExportMetadata{
		ExportedAt:     time.Now().UTC(),
		Version:        bundleFormatVersion,
		ScopeTargetIDs: scopeTargetIDs,
		ScopeTargets:   names,
		TotalRecords:   total,
		TablesExported: tablesExported,
		Redacted:       redactSecrets,
	}
	return out, nil
}

// exportBodyBlobs pulls the blob rows whose sha256 is referenced by any exported manual_crawl_captures
// row - both the response_body_sha256 column and any sha256 recorded inside the storage_originals jsonb.
func exportBodyBlobs(ctx context.Context, out *bundleFile) ([]json.RawMessage, error) {
	captures := out.TableData["manual_crawl_captures"]
	if len(captures) == 0 {
		return nil, nil
	}
	shaSet := map[string]bool{}
	for _, raw := range captures {
		var m map[string]interface{}
		if json.Unmarshal(raw, &m) != nil {
			continue
		}
		if s, ok := m["response_body_sha256"].(string); ok && s != "" {
			shaSet[s] = true
		}
		// storage_originals is an object whose leaves may carry a sha256 for the request/response bodies.
		collectSha256(m["storage_originals"], shaSet)
	}
	if len(shaSet) == 0 {
		return nil, nil
	}
	rows, err := dbPool.Query(ctx,
		`SELECT to_jsonb(t)::text FROM manual_crawl_body_blobs t WHERE sha256 = ANY($1)`, setToSlice(shaSet))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var raws []json.RawMessage
	for rows.Next() {
		var raw []byte
		if err := rows.Scan(&raw); err != nil {
			return nil, err
		}
		cp := make([]byte, len(raw))
		copy(cp, raw)
		raws = append(raws, cp)
	}
	return raws, rows.Err()
}

// collectSha256 walks an arbitrary decoded-JSON value and records any string under a key that looks
// like a sha256 hash, so blobs referenced only from inside storage_originals still travel.
func collectSha256(v interface{}, out map[string]bool) {
	switch t := v.(type) {
	case map[string]interface{}:
		for k, val := range t {
			if s, ok := val.(string); ok {
				lk := strings.ToLower(k)
				if strings.Contains(lk, "sha256") || lk == "sha" || lk == "hash" {
					if len(s) == 64 {
						out[s] = true
					}
				}
			} else {
				collectSha256(val, out)
			}
		}
	case []interface{}:
		for _, item := range t {
			collectSha256(item, out)
		}
	}
}

// ---------------------------------------------------------------------------
// Import
// ---------------------------------------------------------------------------

// tryEnableReplicaRole enables session_replication_role='replica' inside a savepoint when the DB
// user has superuser privilege, and falls back gracefully to live FK enforcement on non-superuser
// roles (managed Postgres / least-privilege local roles) without aborting the transaction.
func tryEnableReplicaRole(ctx context.Context, tx pgx.Tx) (bool, error) {
	const sp = "bundle_replica_sp"
	if _, err := tx.Exec(ctx, "SAVEPOINT "+sp); err != nil {
		return false, fmt.Errorf("savepoint replica role: %w", err)
	}
	if _, err := tx.Exec(ctx, "SET LOCAL session_replication_role = 'replica'"); err != nil {
		var pgErr *pgconn.PgError
		isPerm := (errors.As(err, &pgErr) && pgErr.Code == "42501") ||
			strings.Contains(strings.ToLower(err.Error()), "permission denied") ||
			strings.Contains(strings.ToLower(err.Error()), "must be superuser")
		if _, rbErr := tx.Exec(ctx, "ROLLBACK TO SAVEPOINT "+sp); rbErr != nil {
			return false, fmt.Errorf("rollback replica role savepoint: %w", rbErr)
		}
		_, _ = tx.Exec(ctx, "RELEASE SAVEPOINT "+sp)
		if isPerm {
			log.Printf("[BUNDLE] import: DB role cannot set session_replication_role='replica'; loading in topological order with live FK enforcement")
			return false, nil
		}
		return false, fmt.Errorf("disable fk triggers: %w", err)
	}
	_, _ = tx.Exec(ctx, "RELEASE SAVEPOINT "+sp)
	return true, nil
}

// Batch bounds, shared by the buffered importBundleTable and the streaming importer. A batch is cut
// at whichever limit comes first. 32 MB of serialised JSON stays well under Postgres's 256 MB jsonb
// field limit even after to_jsonb doubles a bytea via hex.
const (
	bundleMaxBatchRows  = 1000
	bundleMaxBatchBytes = 32 << 20
)

// buildBundleInsertSQL builds one table's full-schema upsert statement, keyed on its real primary key.
func buildBundleInsertSQL(schema *bundleSchema, table string) (sqlText string, known bool, err error) {
	if schema == nil || !schema.importableTables[table] || isBundleDeniedTable(table) {
		return "", false, nil
	}
	return buildBundleInsertSQLForColumns(schema, table, schema.columns[table])
}

// buildBundleInsertSQLForColumns builds a schema-resilient upsert statement targeting ONLY the
// intersection of `cols` and the live table columns in `schema.columns[table]`. Omitting absent
// columns from the INSERT column list lets PostgreSQL apply SQL DEFAULTs when importing an older
// bundle into a newer schema that added NOT NULL DEFAULT columns, while jsonb_populate_record keeps
// exact native type conversion (uuid, bytea, jsonb, arrays, timestamps) for every included column.
func buildBundleInsertSQLForColumns(schema *bundleSchema, table string, cols []string) (sqlText string, known bool, err error) {
	if schema == nil || !schema.importableTables[table] || isBundleDeniedTable(table) {
		return "", false, nil
	}
	qt, err := quoteIdent(table)
	if err != nil {
		return "", false, err
	}

	wanted := make(map[string]bool, len(cols))
	for _, c := range cols {
		wanted[c] = true
	}
	selected := make([]string, 0, len(cols))
	for _, c := range schema.columns[table] {
		if (table == "scope_targets" && (c == "created_by" || c == "workflow_id")) ||
			(table == "tool_preferences" && c == "updated_by") ||
			(table == "workflow_step_marks" && c == "set_by") ||
			(table == "custom_tool_runs" && c == "tool_id") ||
			(table == "custom_tool_items" && c == "id") {
			// User UUIDs, custom workflow IDs, and BIGSERIAL surrogate IDs are install-local; never write foreign IDs on import.
			continue
		}
		if wanted[c] {
			selected = append(selected, c)
		}
	}
	if len(selected) == 0 {
		return "", true, nil
	}

	quotedCols := make([]string, 0, len(selected))
	selectExprs := make([]string, 0, len(selected))
	selectedSet := make(map[string]bool, len(selected))
	for _, c := range selected {
		qc, qerr := quoteIdent(c)
		if qerr != nil {
			return "", false, qerr
		}
		quotedCols = append(quotedCols, qc)
		selectExprs = append(selectExprs, "r."+qc)
		selectedSet[c] = true
	}

	pkCols := schema.pk[table]
	allPKPresent := len(pkCols) > 0
	for _, pk := range pkCols {
		if !selectedSet[pk] {
			allPKPresent = false
			break
		}
	}

	var conflict string
	if table == "custom_tool_items" {
		conflict = "ON CONFLICT (scan_id, md5(value)) DO NOTHING"
	} else if allPKPresent {
		quotedPK := make([]string, 0, len(pkCols))
		pkSet := map[string]bool{}
		for _, c := range pkCols {
			qc, qerr := quoteIdent(c)
			if qerr != nil {
				return "", false, qerr
			}
			quotedPK = append(quotedPK, qc)
			pkSet[c] = true
		}
		var sets []string
		for _, c := range selected {
			if pkSet[c] {
				continue
			}
			qc, qerr := quoteIdent(c)
			if qerr != nil {
				return "", false, qerr
			}
			sets = append(sets, bundleConflictSet(table, c, qt, qc))
		}
		if len(sets) == 0 {
			conflict = fmt.Sprintf("ON CONFLICT (%s) DO NOTHING", strings.Join(quotedPK, ", "))
		} else {
			conflict = fmt.Sprintf("ON CONFLICT (%s) DO UPDATE SET %s",
				strings.Join(quotedPK, ", "), strings.Join(sets, ", "))
		}
	}

	return fmt.Sprintf(
		"INSERT INTO %s (%s) SELECT %s FROM jsonb_array_elements($1::jsonb) elem "+
			"CROSS JOIN LATERAL jsonb_populate_record(NULL::%s, elem) r %s",
		qt,
		strings.Join(quotedCols, ", "),
		strings.Join(selectExprs, ", "),
		qt,
		conflict,
	), true, nil
}

// buildBundleSelfFKUpdateSQL builds the Pass-2 UPDATE statement that restores self-referential FK
// columns after all rows of a table have been inserted.
//
// Three invariants hold in BOTH replica and non-replica modes:
//  1. If the imported JSON omits the column (legacy bundle), the existing column value is preserved.
//  2. If the imported value references a parent row that exists in the table, the link is written.
//  3. If the imported value references a parent row absent from the table (child-only export),
//     the column is set to NULL rather than failing an FK constraint or leaving a dangling pointer.
func buildBundleSelfFKUpdateSQL(schema *bundleSchema, table string, selfCols []string) (string, error) {
	qt, err := quoteIdent(table)
	if err != nil {
		return "", err
	}
	pkCols := schema.pk[table]
	if len(pkCols) == 0 || len(selfCols) == 0 {
		return "", nil
	}
	parentColByChild := map[string]string{}
	for _, e := range schema.childFKs[table] {
		if e.parentTable == table {
			parentColByChild[e.childCol] = e.parentCol
		}
	}
	var setParts, whereParts []string
	for _, c := range selfCols {
		qc, qerr := quoteIdent(c)
		if qerr != nil {
			return "", qerr
		}
		pCol := parentColByChild[c]
		if pCol == "" {
			pCol = pkCols[0]
		}
		qpCol, qperr := quoteIdent(pCol)
		if qperr != nil {
			return "", qperr
		}
		// c is already validated by quoteIdent (^[a-z_][a-z0-9_]*$), so single-quoting it for
		// jsonb key presence check (`elem ? 'col'`) is injection-free.
		setParts = append(setParts, fmt.Sprintf(
			"%s = CASE WHEN elem ? '%s' THEN CASE WHEN r.%s IS NOT NULL AND EXISTS (SELECT 1 FROM %s p WHERE p.%s = r.%s) THEN r.%s ELSE NULL END ELSE t.%s END",
			qc, c, qc, qt, qpCol, qc, qc, qc,
		))
	}
	for _, pk := range pkCols {
		qpk, qerr := quoteIdent(pk)
		if qerr != nil {
			return "", qerr
		}
		whereParts = append(whereParts, fmt.Sprintf("t.%s = r.%s", qpk, qpk))
	}
	return fmt.Sprintf(
		"UPDATE %s t SET %s FROM jsonb_array_elements($1::jsonb) elem "+
			"CROSS JOIN LATERAL jsonb_populate_record(NULL::%s, elem) r WHERE %s",
		qt,
		strings.Join(setParts, ", "),
		qt,
		strings.Join(whereParts, " AND "),
	), nil
}

// extractRowPresentColumns returns the intersection of JSON keys present in raw and schema.columns[table],
// minus any columns in excludeCols, preserving live schema column order.
func extractRowPresentColumns(schema *bundleSchema, table string, raw json.RawMessage, excludeCols map[string]bool) ([]string, bool) {
	var m map[string]json.RawMessage
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, false
	}
	cols := make([]string, 0, len(m))
	for _, c := range schema.columns[table] {
		if excludeCols != nil && excludeCols[c] {
			continue
		}
		if _, ok := m[c]; ok {
			cols = append(cols, c)
		}
	}
	return cols, true
}

// importBundleBatchSchemaAware partitions a batch by its present live-column signature (almost always
// a single group) and runs buildBundleInsertSQLForColumns + importBundleBatch so omitted NOT NULL
// DEFAULT columns use Postgres defaults rather than explicit NULLs.
func importBundleBatchSchemaAware(ctx context.Context, tx pgx.Tx, schema *bundleSchema, table string, batch []json.RawMessage, excludeCols map[string]bool) (imported int, failed int, fatal error) {
	if len(batch) == 0 {
		return 0, 0, nil
	}
	type colGroup struct {
		cols []string
		rows []json.RawMessage
	}
	order := make([]string, 0, 1)
	groups := make(map[string]*colGroup, 1)

	for _, raw := range batch {
		raw = quietImportedJSON(table, raw)
		cols, ok := extractRowPresentColumns(schema, table, raw, excludeCols)
		if !ok || len(cols) == 0 {
			failed++
			continue
		}
		sig := strings.Join(cols, "\x00")
		g, exists := groups[sig]
		if !exists {
			g = &colGroup{cols: cols}
			groups[sig] = g
			order = append(order, sig)
		}
		g.rows = append(g.rows, raw)
	}

	for _, sig := range order {
		g := groups[sig]
		sqlText, known, berr := buildBundleInsertSQLForColumns(schema, table, g.cols)
		if berr != nil {
			return imported, failed, berr
		}
		if !known || sqlText == "" {
			continue
		}
		imp, fail, ferr := importBundleBatch(ctx, tx, sqlText, table, g.rows)
		imported += imp
		failed += fail
		if ferr == nil && table == "manual_crawl_captures" && !slices.Contains(g.cols, "page_opened") {
			// The file is older than that column, so it does not say which hosts the user opened.
			_, _, ferr = importBundleBatch(ctx, tx, `
				UPDATE manual_crawl_captures c SET page_opened = TRUE
				  FROM jsonb_array_elements($1::jsonb) elem
				 WHERE c.id = (elem ->> 'id')::uuid AND `+openedPageSQL, table+"(opened pages)", g.rows)
		}
		if ferr != nil {
			return imported, failed, ferr
		}
	}
	return imported, failed, nil
}

// importBundleTable upserts every row of one table assuming replica mode (kept for internal callers).
func importBundleTable(ctx context.Context, tx pgx.Tx, schema *bundleSchema, table string, raws []json.RawMessage) (imported int, failed int, skipped int, err error) {
	return importBundleTableWithMode(ctx, tx, schema, table, raws, true)
}

// importBundleTableWithMode upserts every row of one table in byte-bounded batches using schema-aware
// column intersection. When replicaMode is false and the table carries self-referential FK columns,
// Pass 1 omits self-FK columns and Pass 2 updates them after all rows are present.
func importBundleTableWithMode(ctx context.Context, tx pgx.Tx, schema *bundleSchema, table string, raws []json.RawMessage, replicaMode bool) (imported int, failed int, skipped int, err error) {
	if len(raws) == 0 {
		return 0, 0, 0, nil
	}
	if schema == nil || !schema.importableTables[table] || isBundleDeniedTable(table) {
		log.Printf("[BUNDLE] import: table %q is not importable (unknown or disallowed), skipping %d rows", table, len(raws))
		return 0, 0, len(raws), nil
	}

	// Always run self-referential FK columns in Pass 2 (both replica and non-replica modes) so
	// child-only exports never leave dangling parent pointers and legacy bundles without the column
	// preserve existing links.
	excludeSelf := selfFKColumns(schema, table)
	var selfColsSorted []string
	for c := range excludeSelf {
		selfColsSorted = append(selfColsSorted, c)
	}
	sort.Strings(selfColsSorted)

	total := 0
	for i := 0; i < len(raws); {
		end := i
		batchBytes := 0
		for end < len(raws) && end-i < bundleMaxBatchRows {
			rb := len(raws[end])
			if end > i && batchBytes+rb > bundleMaxBatchBytes {
				break
			}
			batchBytes += rb
			end++
		}
		imp, fail, ferr := importBundleBatchSchemaAware(ctx, tx, schema, table, raws[i:end], excludeSelf)
		total += imp
		failed += fail
		if ferr != nil {
			return total, failed, 0, ferr
		}
		i = end
	}

	// Pass 2: link self-referential FK columns once every row of this table exists.
	if len(selfColsSorted) > 0 {
		updSQL, uerr := buildBundleSelfFKUpdateSQL(schema, table, selfColsSorted)
		if uerr != nil {
			return total, failed, 0, uerr
		}
		if updSQL != "" {
			for i := 0; i < len(raws); {
				end := i
				batchBytes := 0
				for end < len(raws) && end-i < bundleMaxBatchRows {
					rb := len(raws[end])
					if end > i && batchBytes+rb > bundleMaxBatchBytes {
						break
					}
					batchBytes += rb
					end++
				}
				if _, _, ferr := importBundleBatch(ctx, tx, updSQL, table+"(self-fk)", raws[i:end]); ferr != nil {
					return total, failed, 0, ferr
				}
				i = end
			}
		}
	}

	if table == "scope_targets" {
		if err := lowercaseWildcardTargets(ctx, tx); err != nil {
			return total, failed, 0, err
		}
	}

	if failed > 0 {
		log.Printf("[BUNDLE] imported %d/%d rows into %s (%d row(s) could not be loaded)", total, len(raws), table, failed)
	} else {
		log.Printf("[BUNDLE] imported %d rows into %s", total, table)
	}
	return total, failed, 0, nil
}

// importBundleBatch loads one batch as a single statement, and on any non-fatal failure retries the
// batch ONE ROW AT A TIME so a single oversized or malformed row is isolated rather than taking the
// other rows down with it. It returns how many rows loaded, how many could not be loaded at all,
// and a fatal error only when the transaction itself became unusable.
func importBundleBatch(ctx context.Context, tx pgx.Tx, sql, table string, batch []json.RawMessage) (imported int, failed int, fatal error) {
	if len(batch) == 0 {
		return 0, 0, nil
	}
	n, ok, ferr := tryBundleExec(ctx, tx, sql, batch)
	if ferr != nil {
		return 0, 0, ferr
	}
	if ok {
		return n, 0, nil
	}
	if len(batch) == 1 {
		log.Printf("[BUNDLE] import %s: a row could not be loaded even on its own (%d bytes); counting it as failed", table, len(batch[0]))
		return 0, 1, nil
	}
	for _, raw := range batch {
		imp, fail, ferr := importBundleBatch(ctx, tx, sql, table, []json.RawMessage{raw})
		if ferr != nil {
			return imported, failed, ferr
		}
		imported += imp
		failed += fail
	}
	return imported, failed, nil
}

// tryBundleExec runs one jsonb-array insert inside its own savepoint so a failure rolls back only
// this attempt and leaves the transaction usable for the next. ok is false for a failure that is
// this batch's own (a marshal error, or a row the server rejected); fatal is set only when the
// savepoint machinery itself failed, which means the connection or transaction is gone.
func tryBundleExec(ctx context.Context, tx pgx.Tx, sql string, batch []json.RawMessage) (imported int, ok bool, fatal error) {
	arr, merr := json.Marshal(batch)
	if merr != nil {
		return 0, false, nil
	}
	const sp = "bundle_sp"
	if _, err := tx.Exec(ctx, "SAVEPOINT "+sp); err != nil {
		return 0, false, fmt.Errorf("savepoint: %w", err)
	}
	tag, execErr := tx.Exec(ctx, sql, arr)
	if execErr != nil {
		if _, rberr := tx.Exec(ctx, "ROLLBACK TO SAVEPOINT "+sp); rberr != nil {
			return 0, false, fmt.Errorf("rollback to savepoint: %w", rberr)
		}
		return 0, false, nil
	}
	_, _ = tx.Exec(ctx, "RELEASE SAVEPOINT "+sp)
	return int(tag.RowsAffected()), true, nil
}

// importBundleStreamV2 restores a v2 bundle by STREAMING it: it walks the JSON with a decoder and
// imports each table's rows in byte-bounded batches as they are read, so peak memory is one batch
// (tens of MB) regardless of file size. jsonStream is the DECOMPRESSED bundle (the caller owns the
// gzip reader). Its return shape matches processBundleImportJSON (scopeTargets, tables, records,
// failed) so a handler can use either. A file that breaks off gives ErrBundleIncomplete, and then
// nothing of it is stored.
// ImportBundleStreamForTest exposes the streaming v2 importer for integration tests in package main.
func ImportBundleStreamForTest(ctx context.Context, jsonStream io.Reader) (int, int, int, int, int, error) {
	return importBundleStreamV2(ctx, jsonStream)
}

func importBundleStreamV2(ctx context.Context, jsonStream io.Reader) (scopeTargets int, tables int, records int, failed int, skipped int, err error) {
	schema, err := collectBundleSchema(ctx)
	if err != nil {
		return 0, 0, 0, 0, 0, err
	}
	conn, err := dbPool.Acquire(ctx)
	if err != nil {
		return 0, 0, 0, 0, 0, err
	}
	defer conn.Release()
	tx, err := conn.Begin(ctx)
	if err != nil {
		return 0, 0, 0, 0, 0, err
	}
	defer tx.Rollback(ctx)
	replicaMode, err := tryEnableReplicaRole(ctx, tx)
	if err != nil {
		return 0, 0, 0, 0, 0, err
	}

	var version string
	var end *bundleEnd
	read := map[string]int{} // rows in the file, by table
	seenTables := map[string]bool{}
	deferred := map[string][]json.RawMessage{}

	// Capture targets that ALREADY have asset snapshots before this import starts so re-importing
	// a bundle never overwrites or mixes two asset histories for the same target.
	existingSnapshotTargets := map[string]bool{}
	if schema.importableTables["asset_snapshots"] {
		if sRows, serr := tx.Query(ctx, `SELECT DISTINCT scope_target_id::text FROM asset_snapshots`); serr == nil {
			for sRows.Next() {
				var tid string
				if sRows.Scan(&tid) == nil && tid != "" {
					existingSnapshotTargets[tid] = true
				}
			}
			sRows.Close()
		}
	}

	dec := json.NewDecoder(jsonStream)
	if t, terr := dec.Token(); terr != nil || t != json.Delim('{') {
		return 0, 0, 0, 0, 0, fmt.Errorf("bundle is not a JSON object")
	}
	for dec.More() {
		keyTok, terr := dec.Token()
		if terr != nil {
			return 0, 0, 0, 0, 0, brokenOff(terr)
		}
		key, _ := keyTok.(string)
		switch key {
		case "scope_targets":
			var rows []json.RawMessage
			if derr := dec.Decode(&rows); derr != nil {
				return 0, 0, 0, 0, 0, fmt.Errorf("decode scope_targets: %w", brokenOff(derr))
			}
			read["scope_targets"] += len(rows)
			n, fail, skip, ferr := importBundleTableWithMode(ctx, tx, schema, "scope_targets", rows, replicaMode)
			if ferr != nil {
				return 0, 0, 0, 0, 0, fmt.Errorf("import scope_targets: %w", ferr)
			}
			if fail > 0 {
				return 0, 0, 0, 0, 0, fmt.Errorf("import scope_targets: %d row(s) could not be loaded, so the restore was aborted to avoid orphaned child rows", fail)
			}
			seenTables["scope_targets"] = true
			scopeTargets = n
			records += n
			skipped += skip
		case "table_data":
			if t, terr := dec.Token(); terr != nil {
				return 0, 0, 0, 0, 0, brokenOff(terr)
			} else if t != json.Delim('{') {
				return 0, 0, 0, 0, 0, fmt.Errorf("table_data is not a JSON object")
			}
			for dec.More() {
				tnTok, terr := dec.Token()
				if terr != nil {
					return 0, 0, 0, 0, 0, brokenOff(terr)
				}
				table, _ := tnTok.(string)

				// Under live FK enforcement (non-superuser role), if a legacy alphabetically-ordered
				// bundle places a child table ahead of an unseen parent table (or carries self-FKs),
				// defer that table for topological replay right before commit. New bundles exported
				// in topological order stream with zero deferral.
				shouldDefer := false
				if schema.importableTables[table] && !isBundleDeniedTable(table) {
					if len(selfFKColumns(schema, table)) > 0 {
						shouldDefer = true
					} else if !replicaMode {
						for _, e := range schema.childFKs[table] {
							if e.parentTable != table && schema.importableTables[e.parentTable] && !seenTables[e.parentTable] {
								shouldDefer = true
								break
							}
						}
					}
				}
				if shouldDefer {
					var rows []json.RawMessage
					if derr := dec.Decode(&rows); derr != nil {
						return 0, 0, 0, 0, 0, fmt.Errorf("decode deferred %s: %w", table, brokenOff(derr))
					}
					read[table] += len(rows)
					deferred[table] = append(deferred[table], rows...)
					continue
				}

				n, fail, skip, ferr := streamImportTable(ctx, tx, schema, table, dec, read, existingSnapshotTargets)
				records += n
				failed += fail
				skipped += skip
				if ferr != nil {
					return 0, 0, 0, 0, 0, fmt.Errorf("import %s: %w", table, ferr)
				}
				seenTables[table] = true
				if n > 0 {
					tables++
				}
			}
			if _, terr := dec.Token(); terr != nil { // closing } of table_data
				return 0, 0, 0, 0, 0, brokenOff(terr)
			}
		case "export_metadata":
			var md ExportMetadata
			if derr := dec.Decode(&md); derr != nil {
				return 0, 0, 0, 0, 0, fmt.Errorf("decode export_metadata: %w", brokenOff(derr))
			}
			version = md.Version
		case "export_end":
			if derr := dec.Decode(&end); derr != nil {
				return 0, 0, 0, 0, 0, fmt.Errorf("decode export_end: %w", brokenOff(derr))
			}
		default:
			// Any unknown top-level key: consume and discard.
			var skip json.RawMessage
			if derr := dec.Decode(&skip); derr != nil {
				return 0, 0, 0, 0, 0, brokenOff(derr)
			}
		}
	}
	if _, terr := dec.Token(); terr != nil { // closing } of the file
		return 0, 0, 0, 0, 0, brokenOff(terr)
	}
	// The gzip checksum comes last, and it is only compared when everything was read.
	if _, cerr := io.Copy(io.Discard, jsonStream); cerr != nil {
		return 0, 0, 0, 0, 0, brokenOff(cerr)
	}
	if err := checkBundleEnd(version, end, read); err != nil {
		return 0, 0, 0, 0, 0, err
	}

	if len(deferred) > 0 {
		defNames := make([]string, 0, len(deferred))
		for t := range deferred {
			defNames = append(defNames, t)
		}
		for _, table := range topologicalSortTables(schema, defNames) {
			rowsToLoad := deferred[table]
			if (table == "asset_snapshots" || table == "asset_history") && len(existingSnapshotTargets) > 0 {
				rowsToLoad, _ = filterOutExistingAssetHistoryRows(rowsToLoad, existingSnapshotTargets)
			}
			n, fail, skip, ferr := importBundleTableWithMode(ctx, tx, schema, table, rowsToLoad, replicaMode)
			records += n
			failed += fail
			skipped += skip
			if ferr != nil {
				return 0, 0, 0, 0, 0, fmt.Errorf("import deferred %s: %w", table, ferr)
			}
			if n > 0 {
				tables++
			}
		}
	}

	if err := tx.Commit(ctx); err != nil {
		return 0, 0, 0, 0, 0, fmt.Errorf("commit: %w", err)
	}
	return scopeTargets, tables, records, failed, skipped, nil
}

// streamImportTable reads one table's JSON array element by element from the decoder and imports it
// in byte-bounded batches using schema-aware column intersection, so a table of any size costs one
// batch of memory and omitted NOT NULL DEFAULT columns stay intact across schema upgrades.
func bundleRowScopeTargetID(raw json.RawMessage) string {
	var row struct {
		ScopeTargetID string `json:"scope_target_id"`
	}
	if json.Unmarshal(raw, &row) == nil {
		return row.ScopeTargetID
	}
	return ""
}

func filterOutExistingAssetHistoryRows(rows []json.RawMessage, existing map[string]bool) ([]json.RawMessage, int) {
	if len(rows) == 0 || len(existing) == 0 {
		return rows, 0
	}
	kept := make([]json.RawMessage, 0, len(rows))
	skipped := 0
	for _, r := range rows {
		if tid := bundleRowScopeTargetID(r); tid != "" && existing[tid] {
			skipped++
			continue
		}
		kept = append(kept, r)
	}
	return kept, skipped
}

func streamImportTable(ctx context.Context, tx pgx.Tx, schema *bundleSchema, table string, dec *json.Decoder, read map[string]int, existingSnapshotTargets map[string]bool) (imported int, failed int, skipped int, fatal error) {
	if t, terr := dec.Token(); terr != nil {
		return 0, 0, 0, brokenOff(terr)
	} else if t != json.Delim('[') {
		return 0, 0, 0, fmt.Errorf("table %s is not a JSON array", table)
	}
	known := schema != nil && schema.importableTables[table] && !isBundleDeniedTable(table)
	checkExistingHistory := (table == "asset_snapshots" || table == "asset_history") && len(existingSnapshotTargets) > 0

	batch := make([]json.RawMessage, 0, 256)
	batchBytes := 0
	flush := func() error {
		if len(batch) == 0 {
			return nil
		}
		imp, fail, ferr := importBundleBatchSchemaAware(ctx, tx, schema, table, batch, nil)
		imported += imp
		failed += fail
		batch = batch[:0]
		batchBytes = 0
		return ferr
	}

	for dec.More() {
		var row json.RawMessage
		if derr := dec.Decode(&row); derr != nil {
			return imported, failed, skipped, brokenOff(derr)
		}
		read[table]++
		if !known {
			// The target does not have this table: drain the array without importing and COUNT the
			// rows as skipped, matching importBundleTable, so the restore never reports them as loaded.
			skipped++
			continue
		}
		if checkExistingHistory {
			if tid := bundleRowScopeTargetID(row); tid != "" && existingSnapshotTargets[tid] {
				continue
			}
		}
		batch = append(batch, row)
		batchBytes += len(row)
		if len(batch) >= bundleMaxBatchRows || batchBytes >= bundleMaxBatchBytes {
			if ferr := flush(); ferr != nil {
				return imported, failed, skipped, ferr
			}
		}
	}
	if ferr := flush(); ferr != nil {
		return imported, failed, skipped, ferr
	}
	if _, terr := dec.Token(); terr != nil { // closing ] of the array
		return imported, failed, skipped, brokenOff(terr)
	}

	if !known {
		log.Printf("[BUNDLE] import: table %q is not importable (unknown or disallowed), skipped %d rows", table, skipped)
		return 0, 0, skipped, nil
	}
	if failed > 0 {
		log.Printf("[BUNDLE] imported %d rows into %s (%d row(s) could not be loaded)", imported, table, failed)
	} else {
		log.Printf("[BUNDLE] imported %d rows into %s", imported, table)
	}
	return imported, failed, skipped, nil
}

// peekBundleVersion reads only export_metadata.version from the front of a bundle stream, so a
// handler can choose the streaming v2 path or the buffered v1 path without reading the whole file.
func peekBundleVersion(r io.Reader) (string, error) {
	dec := json.NewDecoder(r)
	if t, err := dec.Token(); err != nil || t != json.Delim('{') {
		return "", fmt.Errorf("bundle is not a JSON object")
	}
	for dec.More() {
		keyTok, err := dec.Token()
		if err != nil {
			return "", err
		}
		key, _ := keyTok.(string)
		if key == "export_metadata" {
			var md ExportMetadata
			if err := dec.Decode(&md); err != nil {
				return "", err
			}
			return md.Version, nil
		}
		var skip json.RawMessage
		if err := dec.Decode(&skip); err != nil {
			return "", err
		}
	}
	return "", nil
}

// processBundleImportJSON imports a file that is already unpacked in memory: from a URL, from the
// assistant server, and every v1 file. v2 goes through the same streaming import as an upload.
func processBundleImportJSON(ctx context.Context, jsonData []byte) (scopeTargets, tables, records, failed, skipped int, err error) {
	version, err := peekBundleVersion(bytes.NewReader(jsonData))
	if err != nil {
		return 0, 0, 0, 0, 0, brokenOff(err)
	}
	if strings.HasPrefix(version, "2") {
		return importBundleStreamV2(ctx, bytes.NewReader(jsonData))
	}

	// Legacy v1 bundle (uuids stored as byte arrays, hand-maintained table set).
	var ed ExportData
	if err := json.Unmarshal(jsonData, &ed); err != nil {
		return 0, 0, 0, 0, 0, fmt.Errorf("invalid v1 bundle: %w", err)
	}
	records, tables, failed, skipped, err = importDatabaseData(&ed)
	if err != nil {
		return 0, 0, 0, 0, 0, err
	}
	return len(ed.ScopeTargets), tables, records, failed, skipped, nil
}

// ---------------------------------------------------------------------------
// helpers
// ---------------------------------------------------------------------------

func rowIdentity(m map[string]interface{}, pkCols []string) string {
	parts := make([]string, len(pkCols))
	for i, c := range pkCols {
		parts[i] = fmt.Sprintf("%v", m[c])
	}
	return strings.Join(parts, "\x00")
}

func dedupeNewRows(raws []json.RawMessage, pkCols []string, seen map[string]bool) []json.RawMessage {
	if len(pkCols) == 0 {
		// Cannot dedupe without a key; return as-is (only PK-less tables hit this, and those are skipped).
		return raws
	}
	var out []json.RawMessage
	for _, raw := range raws {
		var m map[string]interface{}
		if json.Unmarshal(raw, &m) != nil {
			continue
		}
		key := rowIdentity(m, pkCols)
		if seen != nil && seen[key] {
			continue
		}
		out = append(out, raw)
	}
	return out
}

func setToSlice(s map[string]bool) []string {
	out := make([]string, 0, len(s))
	for k := range s {
		out = append(out, k)
	}
	return out
}

func bundleContains(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}
