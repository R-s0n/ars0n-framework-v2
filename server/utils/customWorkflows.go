package utils

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"math"
	"net/http"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode"

	"github.com/google/uuid"
	"github.com/gorilla/mux"
	"github.com/jackc/pgx/v5"
)

const (
	maxCustomWorkflowBodyBytes = 64 * 1024
	maxWorkflowImportBodyBytes = 256 * 1024
	maxWorkflowImportCount     = 20
	maxWorkflowImportTools     = 50
	maxWorkflowNestingLevels   = 5
	maxManualStepNoteRunes     = 2000
	maxWorkflowConnections     = 200
	maxWorkflowBoardCoord      = 20000.0
	maxMovedToolsPerStep       = 20

	// Lessons in one workflow, counting every workflow inside it. Five levels of 100 steps that all
	// name the next workflow fit in a 23 KB file and unfold to 10^10 lessons.
	maxWorkflowUnfoldedLessons = 500

	// Single advisory lock key ("ars0n_wf") serializing every workflow graph mutation,
	// import, delete, and target/child workflow depth check inside its transaction.
	customWorkflowGraphLockKey int64 = 0x617273306e5f7766
)

var (
	workflowSlugRe     = regexp.MustCompile(`^[a-z][a-z0-9-]{0,63}$`)
	workflowToolSlugRe = regexp.MustCompile(`^[a-z0-9_-]{1,64}$`)
)

// CustomWorkflowStep is one entry in custom_workflows.steps JSONB.
// Old saved workflows have empty Kind, nil X/Y, and empty After/MovedTools and keep working without migration.
type CustomWorkflowStep struct {
	ID         string              `json:"id"`
	Kind       string              `json:"kind,omitempty"`     // "" (built-in) | "manual" | "workflow" | "custom"
	Category   string              `json:"category,omitempty"` // "" | "recon" | "enumeration" | "testing" (manual & custom only)
	Parent     *string             `json:"parent"`
	After      []string            `json:"after,omitempty"`
	X          *float64            `json:"x,omitempty"`
	Y          *float64            `json:"y,omitempty"`
	Title      string              `json:"title,omitempty"`
	Note       string              `json:"note,omitempty"`
	OffTools   []string            `json:"off_tools,omitempty"`
	MovedTools []string            `json:"moved_tools,omitempty"` // built-in scan card keys moved into this step
	Tools      []CustomStepToolRef `json:"tools,omitempty"`       // for kind == "custom"
	OwnTools   []CustomStepToolRef `json:"own_tools,omitempty"`   // for built-in kind == ""
	WorkflowID *string             `json:"workflow_id,omitempty"`
}

// nonMovableScanStepKeys lists built-in scan steps that live inside one of the 9 pipeline cards
// (or a workspace card) and therefore stay in their step rather than moving on the board.
var nonMovableScanStepKeys = map[string]bool{
	"company/live-web-servers/ip-port":          true,
	"company/live-web-servers/company-metadata": true,
	"company/consolidate-root-domains/investigate": true,
	"company/attack-surface/investigate-fqdns":  true,
	"wildcard/consolidate-round-1/httpx":        true,
	"wildcard/consolidate-round-2/httpx":        true,
	"wildcard/consolidate-round-3/httpx":        true,
	"url/endpoints/endpoint-scan":               true,
	"url/attack-vectors/reflection-probe":       true,
	"url/attack-vectors/triage":                 true,
	"url/request-flows/flow-detection":          true,
}

// IsMovableBuiltinScanStep reports whether cardKey is a standalone built-in kind:"scan" card
// belonging to base workflow that may move between steps on the workflow board.
func IsMovableBuiltinScanStep(base, cardKey string) bool {
	k := strings.TrimSpace(cardKey)
	if k == "" || nonMovableScanStepKeys[k] {
		return false
	}
	sd, ok := LookupLessonStep(k)
	if !ok {
		return false
	}
	return strings.EqualFold(sd.Workflow, base) && sd.Type == "scan"
}

// CustomWorkflow is the API wire representation of a saved custom workflow.
type CustomWorkflow struct {
	ID         string               `json:"id"`
	Name       string               `json:"name"`
	Base       string               `json:"base"`
	Steps      []CustomWorkflowStep `json:"steps"`
	CreatedBy  string               `json:"created_by,omitempty"`
	CreatedAt  time.Time            `json:"created_at"`
	UpdatedAt  time.Time            `json:"updated_at"`
	UsageCount int                  `json:"usage_count"`
	UsedIn     []string             `json:"used_in,omitempty"`
	CanEdit    bool                 `json:"can_edit"`
}

type customWorkflowUpsertReq struct {
	Name  string               `json:"name"`
	Base  string               `json:"base"`
	Steps []CustomWorkflowStep `json:"steps"`
}

func cleanPlainText(raw string, keepNewlines bool) string {
	var b strings.Builder
	b.Grow(len(raw))
	for _, r := range raw {
		if r == '\r' {
			continue
		}
		if r == '\n' || r == '\t' {
			if keepNewlines {
				b.WriteRune(r)
			} else {
				b.WriteRune(' ')
			}
			continue
		}
		if unicode.IsControl(r) {
			continue
		}
		b.WriteRune(r)
	}
	return strings.TrimSpace(b.String())
}

func builtInNestedChildBase(parentBase, stepID string) string {
	switch strings.ToLower(strings.TrimSpace(parentBase)) + "/" + strings.TrimSpace(stepID) {
	case "company/wildcard-workflow":
		return "wildcard"
	case "company/url-workflow", "wildcard/url-workflow":
		return "url"
	default:
		return ""
	}
}

func defaultWorkflowHeight(base string) int {
	switch strings.ToLower(strings.TrimSpace(base)) {
	case "company":
		return 3 // Company -> Wildcard -> URL
	case "wildcard":
		return 2 // Wildcard -> URL
	default:
		return 1 // URL
	}
}

func validateCustomWorkflowPayload(req *customWorkflowUpsertReq) (string, string, []CustomWorkflowStep, string) {
	name := cleanPlainText(req.Name, false)
	if len([]rune(name)) < 1 || len([]rune(name)) > 60 {
		return "", "", nil, "Workflow name must be between 1 and 60 characters"
	}

	base := strings.ToLower(strings.TrimSpace(req.Base))
	if base != "company" && base != "wildcard" && base != "url" {
		return "", "", nil, "Workflow base must be company, wildcard, or url"
	}

	if req.Steps == nil {
		return "", "", nil, "Workflow steps must be a JSON array"
	}
	if len(req.Steps) > 100 {
		return "", "", nil, "Workflow cannot exceed 100 steps"
	}

	seen := make(map[string]int, len(req.Steps)) // id -> index in cleaned
	cleaned := make([]CustomWorkflowStep, 0, len(req.Steps))
	rawParents := make([]string, 0, len(req.Steps))
	rawAfters := make([][]string, 0, len(req.Steps))
	movedGlobally := map[string]bool{}

	for _, raw := range req.Steps {
		id := strings.TrimSpace(raw.ID)
		if !workflowSlugRe.MatchString(id) {
			return "", "", nil, "Step id must be a lowercase slug starting with a letter: " + id
		}
		if _, dup := seen[id]; dup {
			return "", "", nil, "Duplicate step id in workflow: " + id
		}

		kind := strings.ToLower(strings.TrimSpace(raw.Kind))
		if kind != "" && kind != "manual" && kind != "workflow" && kind != "custom" {
			return "", "", nil, "Invalid step kind on step " + id + ": " + raw.Kind
		}

		cat := strings.ToLower(strings.TrimSpace(raw.Category))
		if cat != "" && !ValidLessonCategory(cat) {
			return "", "", nil, "Invalid category on step " + id + ": " + raw.Category
		}
		var stepCategory string
		if kind == "manual" || kind == "custom" {
			stepCategory = cat
		}

		// Validate optional board coordinates: if either is present, both must be finite within +-20,000.
		var xPtr, yPtr *float64
		if raw.X != nil || raw.Y != nil {
			if raw.X == nil || raw.Y == nil {
				return "", "", nil, "Step " + id + " must provide both x and y positions together"
			}
			xv, yv := *raw.X, *raw.Y
			if math.IsNaN(xv) || math.IsInf(xv, 0) || math.IsNaN(yv) || math.IsInf(yv, 0) {
				return "", "", nil, "Step " + id + " position must be finite numbers"
			}
			if math.Abs(xv) > maxWorkflowBoardCoord || math.Abs(yv) > maxWorkflowBoardCoord {
				return "", "", nil, fmt.Sprintf("Step %s position must be within +/-%.0f", id, maxWorkflowBoardCoord)
			}
			xCopy, yCopy := xv, yv
			xPtr, yPtr = &xCopy, &yCopy
		}

		title := cleanPlainText(raw.Title, false)
		if len([]rune(title)) > 36 {
			return "", "", nil, "Step title cannot exceed 36 characters: " + id
		}

		var note string
		var offTools []string
		var movedTools []string
		var stepTools []CustomStepToolRef
		var ownTools []CustomStepToolRef
		var wfIDPtr *string

		cleanToolRefs := func(refs []CustomStepToolRef, label string) ([]CustomStepToolRef, string) {
			if len(refs) == 0 {
				return nil, ""
			}
			if len(refs) > maxCustomStepTools {
				return nil, fmt.Sprintf("Step %s can have at most %d %s", id, maxCustomStepTools, label)
			}
			out := make([]CustomStepToolRef, 0, len(refs))
			seenRefs := map[string]bool{}
			for _, tr := range refs {
				tid := strings.TrimSpace(tr.ToolID)
				if _, uerr := uuid.Parse(tid); uerr != nil {
					return nil, fmt.Sprintf("Invalid tool_id on step %s: %s", id, tr.ToolID)
				}
				if seenRefs[tid] {
					continue
				}
				seenRefs[tid] = true
				out = append(out, CustomStepToolRef{ToolID: tid, Settings: tr.Settings})
			}
			return out, ""
		}

		cleanMovedTools := func(keys []string) ([]string, string) {
			if len(keys) == 0 {
				return nil, ""
			}
			if len(keys) > maxMovedToolsPerStep {
				return nil, fmt.Sprintf("Step %s can have at most %d moved built-in tools", id, maxMovedToolsPerStep)
			}
			out := make([]string, 0, len(keys))
			seenHere := map[string]bool{}
			for _, mk := range keys {
				ck := strings.TrimSpace(mk)
				if ck == "" {
					continue
				}
				if !IsMovableBuiltinScanStep(base, ck) {
					return nil, fmt.Sprintf("Step %s cannot include non-movable or mismatched built-in tool %q", id, ck)
				}
				if seenHere[ck] {
					continue
				}
				if movedGlobally[ck] {
					return nil, fmt.Sprintf("Built-in tool %q is moved into more than one step", ck)
				}
				seenHere[ck] = true
				movedGlobally[ck] = true
				out = append(out, ck)
			}
			return out, ""
		}

		switch kind {
		case "manual":
			if len([]rune(title)) < 1 {
				return "", "", nil, "Manual step requires a title: " + id
			}
			note = cleanPlainText(raw.Note, true)
			if len([]rune(note)) > maxManualStepNoteRunes {
				return "", "", nil, fmt.Sprintf("Step note cannot exceed %d characters: %s", maxManualStepNoteRunes, id)
			}
			if raw.WorkflowID != nil && strings.TrimSpace(*raw.WorkflowID) != "" {
				return "", "", nil, "Manual step cannot reference a workflow: " + id
			}
			if len(raw.MovedTools) > 0 {
				return "", "", nil, "Manual step cannot hold moved scan tools: " + id
			}

		case "custom":
			if len([]rune(title)) < 1 {
				return "", "", nil, "Custom step requires a title: " + id
			}
			note = cleanPlainText(raw.Note, true)
			if len([]rune(note)) > maxManualStepNoteRunes {
				return "", "", nil, fmt.Sprintf("Step note cannot exceed %d characters: %s", maxManualStepNoteRunes, id)
			}
			if raw.WorkflowID != nil && strings.TrimSpace(*raw.WorkflowID) != "" {
				return "", "", nil, "Custom step cannot reference a workflow: " + id
			}
			var msg string
			stepTools, msg = cleanToolRefs(raw.Tools, "tools")
			if msg != "" {
				return "", "", nil, msg
			}
			movedTools, msg = cleanMovedTools(raw.MovedTools)
			if msg != "" {
				return "", "", nil, msg
			}

		case "workflow":
			if raw.WorkflowID == nil || strings.TrimSpace(*raw.WorkflowID) == "" {
				return "", "", nil, "Nested workflow step requires workflow_id: " + id
			}
			w := strings.TrimSpace(*raw.WorkflowID)
			if _, err := uuid.Parse(w); err != nil {
				return "", "", nil, "Invalid workflow_id on step " + id
			}
			if len(raw.MovedTools) > 0 {
				return "", "", nil, "Nested workflow step cannot hold moved scan tools: " + id
			}
			wCopy := w
			wfIDPtr = &wCopy

		default:
			if len(raw.OffTools) > 0 {
				seenTools := make(map[string]bool, len(raw.OffTools))
				for _, tk := range raw.OffTools {
					tClean := strings.TrimSpace(tk)
					if tClean == "" {
						continue
					}
					if !workflowToolSlugRe.MatchString(tClean) {
						return "", "", nil, "Invalid tool key in off_tools: " + tClean
					}
					if !seenTools[tClean] {
						seenTools[tClean] = true
						offTools = append(offTools, tClean)
					}
				}
			}
			var msg string
			ownTools, msg = cleanToolRefs(raw.OwnTools, "own_tools")
			if msg != "" {
				return "", "", nil, msg
			}
			movedTools, msg = cleanMovedTools(raw.MovedTools)
			if msg != "" {
				return "", "", nil, msg
			}

			if raw.WorkflowID != nil {
				w := strings.TrimSpace(*raw.WorkflowID)
				if w != "" {
					if _, err := uuid.Parse(w); err != nil {
						return "", "", nil, "Invalid child workflow_id on step " + id
					}
					if builtInNestedChildBase(base, id) == "" {
						return "", "", nil, "Only nested workflow steps can set a child workflow_id: " + id
					}
					wCopy := w
					wfIDPtr = &wCopy
				}
			}
		}

		p := ""
		if raw.Parent != nil {
			p = strings.TrimSpace(*raw.Parent)
		}
		seen[id] = len(cleaned)
		rawParents = append(rawParents, p)
		rawAfters = append(rawAfters, raw.After)
		cleaned = append(cleaned, CustomWorkflowStep{
			ID:         id,
			Kind:       kind,
			Category:   stepCategory,
			X:          xPtr,
			Y:          yPtr,
			Title:      title,
			Note:       note,
			OffTools:   offTools,
			MovedTools: movedTools,
			Tools:      stepTools,
			OwnTools:   ownTools,
			WorkflowID: wfIDPtr,
		})
	}

	// Pass 2: validate parent and after references, parent nesting depth (<= 3), total connection count (<= 200),
	// and acyclicity across parent + after combined.
	adj := make(map[string][]string, len(cleaned))
	inDegree := make(map[string]int, len(cleaned))
	for _, st := range cleaned {
		inDegree[st.ID] = 0
	}
	totalEdges := 0
	for i := range cleaned {
		id := cleaned[i].ID
		p := rawParents[i]
		seenIn := map[string]bool{}
		if p != "" {
			if p == id {
				return "", "", nil, "Step " + id + " cannot connect to itself"
			}
			pIdx, ok := seen[p]
			if !ok || pIdx >= i {
				return "", "", nil, "Step " + id + " references an unknown or later parent: " + p
			}
			pCopy := p
			cleaned[i].Parent = &pCopy
			seenIn[p] = true
			adj[p] = append(adj[p], id)
			inDegree[id]++
			totalEdges++
		}
		var cleanedAfter []string
		for _, rawA := range rawAfters[i] {
			a := strings.TrimSpace(rawA)
			if a == "" {
				continue
			}
			if a == id {
				return "", "", nil, "Step " + id + " cannot depend on itself"
			}
			if _, ok := seen[a]; !ok {
				return "", "", nil, "Step " + id + " references unknown step in after: " + a
			}
			if seenIn[a] {
				continue
			}
			seenIn[a] = true
			cleanedAfter = append(cleanedAfter, a)
			adj[a] = append(adj[a], id)
			inDegree[id]++
			totalEdges++
		}
		cleaned[i].After = cleanedAfter
		if totalEdges > maxWorkflowConnections {
			return "", "", nil, fmt.Sprintf("Workflow cannot exceed %d connections", maxWorkflowConnections)
		}
	}

	// Verify parent chains do not cycle and stay within depth 3.
	parentOf := make(map[string]string, len(cleaned))
	for _, st := range cleaned {
		if st.Parent != nil && *st.Parent != "" {
			parentOf[st.ID] = *st.Parent
		}
	}
	for _, st := range cleaned {
		depth := 1
		curr := st.ID
		visitedChain := map[string]bool{curr: true}
		for {
			p, hasParent := parentOf[curr]
			if !hasParent || p == "" {
				break
			}
			if visitedChain[p] {
				return "", "", nil, "Workflow contains a cycle across step connections"
			}
			visitedChain[p] = true
			depth++
			if depth > 3 {
				return "", "", nil, "Step " + st.ID + " exceeds the maximum nesting depth of 3 levels"
			}
			curr = p
		}
	}

	// Verify DAG acyclicity over parent + after combined using Kahn's algorithm.
	queue := make([]string, 0, len(cleaned))
	for _, st := range cleaned {
		if inDegree[st.ID] == 0 {
			queue = append(queue, st.ID)
		}
	}
	visitedCount := 0
	for len(queue) > 0 {
		u := queue[0]
		queue = queue[1:]
		visitedCount++
		for _, v := range adj[u] {
			inDegree[v]--
			if inDegree[v] == 0 {
				queue = append(queue, v)
			}
		}
	}
	if visitedCount != len(cleaned) {
		return "", "", nil, "Workflow contains a cycle across step connections"
	}

	return name, base, cleaned, ""
}

func lockWorkflowGraphTx(ctx context.Context, tx pgx.Tx) error {
	_, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock($1)`, customWorkflowGraphLockKey)
	return err
}

func loadAllWorkflowsTx(ctx context.Context, tx pgx.Tx) (map[string]CustomWorkflow, error) {
	rows, err := tx.Query(ctx, `SELECT id::text, name, base, steps FROM custom_workflows`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := map[string]CustomWorkflow{}
	for rows.Next() {
		var wf CustomWorkflow
		var rawSteps []byte
		if err := rows.Scan(&wf.ID, &wf.Name, &wf.Base, &rawSteps); err != nil {
			return nil, err
		}
		wf.Base = strings.ToLower(strings.TrimSpace(wf.Base))
		wf.Steps = []CustomWorkflowStep{}
		_ = json.Unmarshal(rawSteps, &wf.Steps)
		out[wf.ID] = wf
	}
	return out, rows.Err()
}

type wfGraphEdge struct {
	targetID      string
	defaultHeight int  // > 0 when referencing a built-in default workflow instead of a custom UUID
	sameTarget    bool // its lessons are worked on the same target, so they count toward the parent
}

func workflowOutgoingEdges(wf CustomWorkflow) []wfGraphEdge {
	var edges []wfGraphEdge
	for _, st := range wf.Steps {
		kind := strings.ToLower(strings.TrimSpace(st.Kind))
		if kind == "workflow" {
			if st.WorkflowID != nil && strings.TrimSpace(*st.WorkflowID) != "" {
				edges = append(edges, wfGraphEdge{targetID: strings.TrimSpace(*st.WorkflowID), sameTarget: true})
			}
			continue
		}
		if kind == "" {
			if childBase := builtInNestedChildBase(wf.Base, st.ID); childBase != "" {
				if st.WorkflowID != nil && strings.TrimSpace(*st.WorkflowID) != "" {
					edges = append(edges, wfGraphEdge{targetID: strings.TrimSpace(*st.WorkflowID)})
				} else {
					edges = append(edges, wfGraphEdge{defaultHeight: defaultWorkflowHeight(childBase)})
				}
			}
		}
	}
	return edges
}

// validateWorkflowGraph checks references, cycles, and the 5-level maximum nesting depth across
// the entire workflow graph (including every ancestor workflow containing an edited workflow)
// and any scope_targets referencing those workflows.
// Returns (httpStatus, userMessage); httpStatus == 0 means valid.
func validateWorkflowGraphTx(
	ctx context.Context,
	tx pgx.Tx,
	overrides map[string]CustomWorkflow,
	targetOverrideID string,
	targetOverrideWfID *string,
) (int, string) {
	allWfs, err := loadAllWorkflowsTx(ctx, tx)
	if err != nil {
		log.Printf("[WORKFLOWS] load graph failed: %v", err)
		return http.StatusInternalServerError, "Failed to validate workflow graph"
	}
	for id, wf := range overrides {
		wf.Base = strings.ToLower(strings.TrimSpace(wf.Base))
		allWfs[id] = wf
	}

	// 1. Validate every referenced workflow and custom tool exists and matches the workflow's base.
	var customToolsByID map[string]CustomToolRecord
	ensureCustomToolsLoaded := func() (int, string) {
		if customToolsByID != nil {
			return 0, ""
		}
		var terr error
		customToolsByID, terr = loadAllCustomToolsMap(ctx, tx)
		if terr != nil {
			log.Printf("[WORKFLOWS] load custom tools failed: %v", terr)
			return http.StatusInternalServerError, "Failed to validate custom tools in workflow"
		}
		return 0, ""
	}
	checkStepToolRefs := func(wfBase string, refs []CustomStepToolRef) (int, string) {
		if len(refs) == 0 {
			return 0, ""
		}
		if !CustomToolsEnabled() {
			return http.StatusForbidden, "Custom tools are disabled on this install."
		}
		if stCode, msg := ensureCustomToolsLoaded(); stCode != 0 {
			return stCode, msg
		}
		for _, ref := range refs {
			rec, ok := customToolsByID[ref.ToolID]
			if !ok {
				return http.StatusBadRequest, "Referenced custom tool was not found: " + ref.ToolID
			}
			fits := false
			for _, wName := range rec.Workflows {
				if strings.EqualFold(wName, wfBase) {
					fits = true
					break
				}
			}
			if !fits {
				return http.StatusBadRequest, fmt.Sprintf("Tool %q does not fit a %s workflow.", rec.Spec.Name, wfBase)
			}
			// The saved settings aren't checked here. The tool may have changed since, and then no other
			// change to this workflow could be saved. A run takes only the values the tool still accepts.
		}
		return 0, ""
	}

	for _, wf := range overrides {
		for _, st := range wf.Steps {
			kind := strings.ToLower(strings.TrimSpace(st.Kind))
			if kind == "custom" {
				if stCode, msg := checkStepToolRefs(wf.Base, st.Tools); stCode != 0 {
					return stCode, msg
				}
				continue
			}
			if kind == "" && len(st.OwnTools) > 0 {
				if stCode, msg := checkStepToolRefs(wf.Base, st.OwnTools); stCode != 0 {
					return stCode, msg
				}
			}
			if st.WorkflowID == nil || strings.TrimSpace(*st.WorkflowID) == "" {
				continue
			}
			refID := strings.TrimSpace(*st.WorkflowID)
			refWf, exists := allWfs[refID]
			if !exists {
				return http.StatusBadRequest, "Referenced workflow was not found: " + refID
			}
			if kind == "workflow" {
				if !strings.EqualFold(refWf.Base, wf.Base) {
					return http.StatusBadRequest, fmt.Sprintf("Workflow %q uses %s, which does not match %s.", refWf.Name, refWf.Base, wf.Base)
				}
			} else if kind == "" {
				expected := builtInNestedChildBase(wf.Base, st.ID)
				if expected == "" {
					return http.StatusBadRequest, "Only nested workflow steps can set a child workflow_id: " + st.ID
				}
				if !strings.EqualFold(refWf.Base, expected) {
					return http.StatusBadRequest, fmt.Sprintf("Workflow %q uses %s, which does not match %s.", refWf.Name, refWf.Base, expected)
				}
			}
		}
	}

	// 2. Cycle detection across the whole graph (3-color DFS) plus height computation.
	// color: 0 = unvisited, 1 = visiting, 2 = done
	color := make(map[string]int, len(allWfs))
	heights := make(map[string]int, len(allWfs))
	sizes := make(map[string]int, len(allWfs)) // lessons with everything unfolded, stops counting past the limit

	var dfs func(id string) (int, string)
	dfs = func(id string) (int, string) {
		if color[id] == 2 {
			return heights[id], ""
		}
		color[id] = 1
		wf := allWfs[id]
		h := 1
		size := len(wf.Steps)
		for _, edge := range workflowOutgoingEdges(wf) {
			if edge.defaultHeight > 0 {
				if 1+edge.defaultHeight > h {
					h = 1 + edge.defaultHeight
				}
				continue
			}
			childWf, ok := allWfs[edge.targetID]
			if !ok {
				continue
			}
			if color[edge.targetID] == 1 {
				return 0, fmt.Sprintf("A workflow cannot contain itself (cycle through %s).", childWf.Name)
			}
			ch, cycleErr := dfs(edge.targetID)
			if cycleErr != "" {
				return 0, cycleErr
			}
			if 1+ch > h {
				h = 1 + ch
			}
			if edge.sameTarget {
				size = min(size+sizes[edge.targetID], maxWorkflowUnfoldedLessons+1)
			}
		}
		color[id] = 2
		heights[id] = h
		sizes[id] = size
		return h, ""
	}

	// Deterministic order so error messages are reproducible.
	sortedIDs := make([]string, 0, len(allWfs))
	for id := range allWfs {
		sortedIDs = append(sortedIDs, id)
	}
	sort.Slice(sortedIDs, func(i, j int) bool {
		if allWfs[sortedIDs[i]].Name != allWfs[sortedIDs[j]].Name {
			return allWfs[sortedIDs[i]].Name < allWfs[sortedIDs[j]].Name
		}
		return sortedIDs[i] < sortedIDs[j]
	})

	for _, id := range sortedIDs {
		if color[id] == 0 {
			if _, cycleErr := dfs(id); cycleErr != "" {
				return http.StatusBadRequest, cycleErr
			}
		}
	}

	// Check which workflows reach any overridden workflow so ancestor breaks report the parent's name first.
	reachesOverride := map[string]bool{}
	if len(overrides) > 0 {
		var checkReaches func(id string, seen map[string]bool) bool
		checkReaches = func(id string, seen map[string]bool) bool {
			if _, isOver := overrides[id]; isOver {
				return true
			}
			if seen[id] {
				return false
			}
			seen[id] = true
			for _, edge := range workflowOutgoingEdges(allWfs[id]) {
				if edge.targetID != "" && checkReaches(edge.targetID, seen) {
					return true
				}
			}
			return false
		}
		for _, id := range sortedIDs {
			if checkReaches(id, map[string]bool{}) {
				reachesOverride[id] = true
			}
		}
	}

	tooBig := func(id string) string {
		if h := heights[id]; h > maxWorkflowNestingLevels {
			return fmt.Sprintf("%s would be %d levels deep. The limit is %d.", allWfs[id].Name, h, maxWorkflowNestingLevels)
		}
		if sizes[id] > maxWorkflowUnfoldedLessons {
			return fmt.Sprintf("%s would hold more than %d lessons, counting the workflows inside it.", allWfs[id].Name, maxWorkflowUnfoldedLessons)
		}
		return ""
	}

	// Report any ancestor workflow that exceeds a limit first, then overridden workflows.
	for _, id := range sortedIDs {
		if _, isOver := overrides[id]; isOver {
			continue
		}
		if len(overrides) > 0 && !reachesOverride[id] {
			continue
		}
		if msg := tooBig(id); msg != "" {
			return http.StatusBadRequest, msg
		}
	}
	for _, id := range sortedIDs {
		if _, isOver := overrides[id]; !isOver {
			continue
		}
		if msg := tooBig(id); msg != "" {
			return http.StatusBadRequest, msg
		}
	}

	// 3. Also check target ancestor chains in scope_targets so a nested child target's workflow
	// cannot push its root target beyond 5 levels deep.
	type stNode struct {
		id         string
		name       string
		targetType string
		parentID   string
		workflowID string
	}
	stRows, err := tx.Query(ctx, `SELECT id::text, scope_target, type, COALESCE(parent_id::text, ''), COALESCE(workflow_id::text, '') FROM scope_targets`)
	if err != nil {
		log.Printf("[WORKFLOWS] load targets for depth check failed: %v", err)
		return http.StatusInternalServerError, "Failed to validate target workflow depth"
	}
	targets := map[string]stNode{}
	for stRows.Next() {
		var n stNode
		if stRows.Scan(&n.id, &n.name, &n.targetType, &n.parentID, &n.workflowID) == nil {
			targets[n.id] = n
		}
	}
	stRows.Close()

	if targetOverrideID != "" {
		if n, ok := targets[targetOverrideID]; ok {
			if targetOverrideWfID != nil {
				n.workflowID = strings.TrimSpace(*targetOverrideWfID)
			} else {
				n.workflowID = ""
			}
			targets[targetOverrideID] = n
		}
	}

	checkTarget := func(n stNode) (int, string) {
		if n.workflowID == "" {
			return 0, ""
		}
		wfHeight, ok := heights[n.workflowID]
		if !ok {
			return 0, ""
		}
		// Count distinct target ancestors above n.
		ancCount := 0
		rootName := n.name
		seen := map[string]bool{n.id: true}
		curr := n.parentID
		for curr != "" && !seen[curr] && ancCount < 10 {
			seen[curr] = true
			p, exists := targets[curr]
			if !exists {
				break
			}
			ancCount++
			rootName = p.name
			curr = p.parentID
		}
		total := ancCount + wfHeight
		if total > maxWorkflowNestingLevels {
			return http.StatusBadRequest, fmt.Sprintf("%s would be %d levels deep. The limit is %d.", rootName, total, maxWorkflowNestingLevels)
		}
		return 0, ""
	}

	if targetOverrideID != "" {
		if n, ok := targets[targetOverrideID]; ok {
			if code, msg := checkTarget(n); code != 0 {
				return code, msg
			}
		}
	} else if len(overrides) > 0 {
		for _, n := range targets {
			if n.workflowID != "" && reachesOverride[n.workflowID] {
				if code, msg := checkTarget(n); code != 0 {
					return code, msg
				}
			}
		}
	}

	return 0, ""
}

// ValidateChildWorkflowDepthTx verifies under the workflow graph advisory lock that assigning
// childWorkflowID to a child target created under parentID does not exceed 5 workflow levels.
func ValidateChildWorkflowDepthTx(ctx context.Context, tx pgx.Tx, parentID, childWorkflowID string) (int, string) {
	if strings.TrimSpace(childWorkflowID) == "" {
		return 0, ""
	}
	if err := lockWorkflowGraphTx(ctx, tx); err != nil {
		return http.StatusInternalServerError, "Failed to lock workflow graph"
	}
	allWfs, err := loadAllWorkflowsTx(ctx, tx)
	if err != nil {
		return http.StatusInternalServerError, "Failed to load workflows"
	}
	if _, ok := allWfs[childWorkflowID]; !ok {
		return 0, ""
	}

	// Compute height of childWorkflowID with cycle guard.
	known := map[string]int{}
	var heightOf func(id string, visiting map[string]bool) int
	heightOf = func(id string, visiting map[string]bool) int {
		if h, ok := known[id]; ok {
			return h
		}
		if visiting[id] {
			return 1
		}
		visiting[id] = true
		defer delete(visiting, id)
		h := 1
		for _, edge := range workflowOutgoingEdges(allWfs[id]) {
			if edge.defaultHeight > 0 {
				if 1+edge.defaultHeight > h {
					h = 1 + edge.defaultHeight
				}
				continue
			}
			if _, exists := allWfs[edge.targetID]; !exists {
				continue
			}
			ch := heightOf(edge.targetID, visiting)
			if 1+ch > h {
				h = 1 + ch
			}
		}
		known[id] = h
		return h
	}
	wfHeight := heightOf(childWorkflowID, map[string]bool{})

	// Count parentID plus its ancestors (so child sits at depth ancCount + 1).
	ancCount := 0
	rootName := ""
	seen := map[string]bool{}
	curr := parentID
	for curr != "" && !seen[curr] && ancCount < 10 {
		seen[curr] = true
		var name string
		var nextParent sql.NullString
		if err := tx.QueryRow(ctx, `SELECT scope_target, parent_id::text FROM scope_targets WHERE id = $1`, curr).Scan(&name, &nextParent); err != nil {
			break
		}
		ancCount++
		rootName = name
		curr = nextParent.String
	}

	total := ancCount + wfHeight
	if total > maxWorkflowNestingLevels {
		if rootName == "" {
			rootName = "This target"
		}
		return http.StatusBadRequest, fmt.Sprintf("%s would be %d levels deep. The limit is %d.", rootName, total, maxWorkflowNestingLevels)
	}
	return 0, ""
}

func decodeLimitedWorkflowBody(w http.ResponseWriter, r *http.Request) (*customWorkflowUpsertReq, int, string) {
	limited := http.MaxBytesReader(w, r.Body, maxCustomWorkflowBodyBytes)
	rawBytes, err := io.ReadAll(limited)
	if err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			return nil, http.StatusRequestEntityTooLarge, "Workflow payload exceeds 64 KB limit"
		}
		return nil, http.StatusBadRequest, "Failed to read request body"
	}
	if len(rawBytes) > maxCustomWorkflowBodyBytes {
		return nil, http.StatusRequestEntityTooLarge, "Workflow payload exceeds 64 KB limit"
	}
	var req customWorkflowUpsertReq
	if err := json.Unmarshal(rawBytes, &req); err != nil {
		return nil, http.StatusBadRequest, "Invalid JSON payload"
	}
	return &req, 0, ""
}

// HandleListCustomWorkflows handles GET /workflows.
func HandleListCustomWorkflows(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	user := AuthUserFromContext(ctx)

	allowedIDs, err := AccessibleScopeTargetIDSet(ctx, user)
	if err != nil {
		WriteError(w, http.StatusInternalServerError, "db_error", "Failed checking target visibility")
		return
	}

	usage := map[string]int{}
	if uRows, uerr := dbPool.Query(ctx, `SELECT id::text, workflow_id::text FROM scope_targets WHERE workflow_id IS NOT NULL`); uerr == nil {
		for uRows.Next() {
			var tid, wfid string
			if uRows.Scan(&tid, &wfid) == nil {
				if allowedIDs == nil || allowedIDs[tid] {
					usage[wfid]++
				}
			}
		}
		uRows.Close()
	}

	rows, err := dbPool.Query(ctx, `
		SELECT id::text, name, base, steps, COALESCE(created_by::text, ''), created_at, updated_at
		  FROM custom_workflows
		 ORDER BY updated_at DESC, name ASC`)
	if err != nil {
		log.Printf("[WORKFLOWS] list failed: %v", err)
		http.Error(w, "Failed to load workflows", http.StatusInternalServerError)
		return
	}
	defer rows.Close()

	list := make([]CustomWorkflow, 0)
	for rows.Next() {
		var wf CustomWorkflow
		var stepsRaw []byte
		if err := rows.Scan(&wf.ID, &wf.Name, &wf.Base, &stepsRaw, &wf.CreatedBy, &wf.CreatedAt, &wf.UpdatedAt); err != nil {
			continue
		}
		wf.Steps = []CustomWorkflowStep{}
		_ = json.Unmarshal(stepsRaw, &wf.Steps)
		wf.UsageCount = usage[wf.ID]
		wf.CanEdit = user == nil || user.IsAdmin() || (wf.CreatedBy != "" && wf.CreatedBy == user.ID)
		list = append(list, wf)
	}

	// Annotate UsedIn (names of parent workflows referencing each workflow).
	usedIn := map[string][]string{}
	for _, parent := range list {
		seen := map[string]bool{}
		for _, st := range parent.Steps {
			if st.WorkflowID == nil || strings.TrimSpace(*st.WorkflowID) == "" {
				continue
			}
			cid := strings.TrimSpace(*st.WorkflowID)
			if cid == parent.ID || seen[cid] {
				continue
			}
			seen[cid] = true
			usedIn[cid] = append(usedIn[cid], parent.Name)
		}
	}
	for i := range list {
		if parents := usedIn[list[i].ID]; len(parents) > 0 {
			sort.Strings(parents)
			list[i].UsedIn = parents
		}
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(list)
}

// HandleCreateCustomWorkflow handles POST /workflows.
func HandleCreateCustomWorkflow(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	req, status, msg := decodeLimitedWorkflowBody(w, r)
	if status != 0 {
		http.Error(w, msg, status)
		return
	}

	name, base, steps, valErr := validateCustomWorkflowPayload(req)
	if valErr != "" {
		http.Error(w, valErr, http.StatusBadRequest)
		return
	}

	stepsJSON, err := json.Marshal(steps)
	if err != nil {
		http.Error(w, "Failed to encode steps", http.StatusInternalServerError)
		return
	}
	if len(stepsJSON) > maxCustomWorkflowBodyBytes {
		http.Error(w, "Workflow steps exceed 64 KB limit", http.StatusRequestEntityTooLarge)
		return
	}

	user := AuthUserFromContext(ctx)
	var createdBy interface{}
	if user != nil && user.ID != "" {
		createdBy = user.ID
	}

	tx, err := dbPool.Begin(ctx)
	if err != nil {
		http.Error(w, "Failed to start transaction", http.StatusInternalServerError)
		return
	}
	defer tx.Rollback(ctx)

	if err := lockWorkflowGraphTx(ctx, tx); err != nil {
		http.Error(w, "Failed to lock workflow graph", http.StatusInternalServerError)
		return
	}

	newID := uuid.New().String()
	overrides := map[string]CustomWorkflow{
		newID: {ID: newID, Name: name, Base: base, Steps: steps},
	}
	if gCode, gMsg := validateWorkflowGraphTx(ctx, tx, overrides, "", nil); gCode != 0 {
		http.Error(w, gMsg, gCode)
		return
	}

	var wf CustomWorkflow
	var createdByStr string
	err = tx.QueryRow(ctx, `
		INSERT INTO custom_workflows (id, name, base, steps, created_by)
		VALUES ($1::uuid, $2, $3, $4::jsonb, $5)
		RETURNING id::text, name, base, COALESCE(created_by::text, ''), created_at, updated_at`,
		newID, name, base, string(stepsJSON), createdBy).
		Scan(&wf.ID, &wf.Name, &wf.Base, &createdByStr, &wf.CreatedAt, &wf.UpdatedAt)
	if err != nil {
		log.Printf("[WORKFLOWS] create failed: %v", err)
		http.Error(w, "Failed to create workflow", http.StatusInternalServerError)
		return
	}
	if err := tx.Commit(ctx); err != nil {
		http.Error(w, "Failed to save workflow", http.StatusInternalServerError)
		return
	}

	wf.CreatedBy = createdByStr
	wf.Steps = steps
	wf.CanEdit = true

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	_ = json.NewEncoder(w).Encode(wf)
}

// HandleUpdateCustomWorkflow handles PUT /workflows/{id}.
func HandleUpdateCustomWorkflow(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	id := strings.TrimSpace(mux.Vars(r)["id"])
	if _, err := uuid.Parse(id); err != nil {
		http.Error(w, "Invalid workflow ID", http.StatusBadRequest)
		return
	}

	req, status, msg := decodeLimitedWorkflowBody(w, r)
	if status != 0 {
		http.Error(w, msg, status)
		return
	}

	tx, err := dbPool.Begin(ctx)
	if err != nil {
		http.Error(w, "Failed to start transaction", http.StatusInternalServerError)
		return
	}
	defer tx.Rollback(ctx)

	if err := lockWorkflowGraphTx(ctx, tx); err != nil {
		http.Error(w, "Failed to lock workflow graph", http.StatusInternalServerError)
		return
	}

	var existingBase string
	var createdBy sql.NullString
	err = tx.QueryRow(ctx, `SELECT base, created_by::text FROM custom_workflows WHERE id = $1`, id).Scan(&existingBase, &createdBy)
	if errors.Is(err, pgx.ErrNoRows) {
		http.Error(w, "Workflow not found", http.StatusNotFound)
		return
	}
	if err != nil {
		http.Error(w, "Failed to load workflow", http.StatusInternalServerError)
		return
	}

	user := AuthUserFromContext(ctx)
	if user != nil && !user.IsAdmin() && (!createdBy.Valid || createdBy.String != user.ID) {
		WriteError(w, http.StatusForbidden, "forbidden", "Only the creator or an admin can edit this workflow")
		return
	}

	if strings.TrimSpace(req.Base) == "" {
		req.Base = existingBase
	}
	name, base, steps, valErr := validateCustomWorkflowPayload(req)
	if valErr != "" {
		http.Error(w, valErr, http.StatusBadRequest)
		return
	}
	if base != existingBase {
		http.Error(w, "Workflow base cannot be changed after creation", http.StatusBadRequest)
		return
	}

	stepsJSON, err := json.Marshal(steps)
	if err != nil {
		http.Error(w, "Failed to encode steps", http.StatusInternalServerError)
		return
	}
	if len(stepsJSON) > maxCustomWorkflowBodyBytes {
		http.Error(w, "Workflow steps exceed 64 KB limit", http.StatusRequestEntityTooLarge)
		return
	}

	overrides := map[string]CustomWorkflow{
		id: {ID: id, Name: name, Base: base, Steps: steps},
	}
	if gCode, gMsg := validateWorkflowGraphTx(ctx, tx, overrides, "", nil); gCode != 0 {
		http.Error(w, gMsg, gCode)
		return
	}

	var wf CustomWorkflow
	var cb string
	err = tx.QueryRow(ctx, `
		UPDATE custom_workflows
		   SET name = $2, steps = $3::jsonb, updated_at = NOW()
		 WHERE id = $1
		RETURNING id::text, name, base, COALESCE(created_by::text, ''), created_at, updated_at`,
		id, name, string(stepsJSON)).
		Scan(&wf.ID, &wf.Name, &wf.Base, &cb, &wf.CreatedAt, &wf.UpdatedAt)
	if err != nil {
		log.Printf("[WORKFLOWS] update %s failed: %v", id, err)
		http.Error(w, "Failed to update workflow", http.StatusInternalServerError)
		return
	}
	if err := tx.Commit(ctx); err != nil {
		http.Error(w, "Failed to save workflow", http.StatusInternalServerError)
		return
	}

	wf.CreatedBy = cb
	wf.Steps = steps
	wf.CanEdit = true

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(wf)
}

// HandleDeleteCustomWorkflow handles DELETE /workflows/{id}.
// Refuses with 409 Conflict listing parent workflow names if any other workflow uses this one.
func HandleDeleteCustomWorkflow(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	id := strings.TrimSpace(mux.Vars(r)["id"])
	if _, err := uuid.Parse(id); err != nil {
		http.Error(w, "Invalid workflow ID", http.StatusBadRequest)
		return
	}

	tx, err := dbPool.Begin(ctx)
	if err != nil {
		http.Error(w, "Failed to start transaction", http.StatusInternalServerError)
		return
	}
	defer tx.Rollback(ctx)

	if err := lockWorkflowGraphTx(ctx, tx); err != nil {
		http.Error(w, "Failed to lock workflow graph", http.StatusInternalServerError)
		return
	}

	var createdBy sql.NullString
	err = tx.QueryRow(ctx, `SELECT created_by::text FROM custom_workflows WHERE id = $1`, id).Scan(&createdBy)
	if errors.Is(err, pgx.ErrNoRows) {
		http.Error(w, "Workflow not found", http.StatusNotFound)
		return
	}
	if err != nil {
		http.Error(w, "Failed to load workflow", http.StatusInternalServerError)
		return
	}

	user := AuthUserFromContext(ctx)
	if user != nil && !user.IsAdmin() && (!createdBy.Valid || createdBy.String != user.ID) {
		WriteError(w, http.StatusForbidden, "forbidden", "Only the creator or an admin can delete this workflow")
		return
	}

	// Refuse deletion with 409 Conflict if any other workflow references this workflow.
	refRows, err := tx.Query(ctx, `
		SELECT name
		  FROM custom_workflows
		 WHERE id <> $1::uuid
		   AND jsonb_typeof(steps) = 'array'
		   AND EXISTS (
		       SELECT 1 FROM jsonb_array_elements(steps) AS s(step)
		        WHERE LOWER(COALESCE(s.step->>'workflow_id', '')) = LOWER($1::text)
		   )
		 ORDER BY name ASC`, id)
	if err != nil {
		http.Error(w, "Failed checking workflow references", http.StatusInternalServerError)
		return
	}
	var parentNames []string
	for refRows.Next() {
		var pname string
		if refRows.Scan(&pname) == nil && pname != "" {
			parentNames = append(parentNames, pname)
		}
	}
	refRows.Close()

	if len(parentNames) > 0 {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusConflict)
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"error":   "workflow_in_use",
			"message": "This workflow is used inside: " + strings.Join(parentNames, ", ") + ". Remove it there before deleting.",
			"parents": parentNames,
		})
		return
	}

	if _, err := tx.Exec(ctx, `DELETE FROM custom_workflows WHERE id = $1::uuid`, id); err != nil {
		log.Printf("[WORKFLOWS] delete %s failed: %v", id, err)
		http.Error(w, "Failed to delete workflow", http.StatusInternalServerError)
		return
	}
	if err := tx.Commit(ctx); err != nil {
		http.Error(w, "Failed to delete workflow", http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(map[string]interface{}{"deleted": true, "id": id})
}

type workflowImportItem struct {
	ID    string               `json:"id,omitempty"`
	Name  string               `json:"name"`
	Base  string               `json:"base"`
	Steps []CustomWorkflowStep `json:"steps"`
}

type workflowImportTool struct {
	ID   string          `json:"id"`
	Spec json.RawMessage `json:"spec"`
}

type workflowImportFile struct {
	Format    string               `json:"format"`
	Version   int                  `json:"version"`
	ID        string               `json:"id,omitempty"`
	Name      string               `json:"name"`
	Base      string               `json:"base"`
	Steps     []CustomWorkflowStep `json:"steps"`
	Workflows []workflowImportItem `json:"workflows,omitempty"`
	Tools     []workflowImportTool `json:"tools,omitempty"`
}

func canonicalCustomToolContent(spec CustomToolSpec, pinnedImg string) string {
	copySpec := spec
	copySpec.Image = strings.TrimSpace(pinnedImg)
	copySpec.SizeBytes = 0
	b, _ := json.Marshal(copySpec)
	return string(b)
}

func ensureUniqueCustomToolSlugTx(ctx context.Context, tx pgx.Tx, baseName string) (string, error) {
	base := MakeCustomToolSlug(baseName)
	for i := 0; i < 1000; i++ {
		cand := base
		if i > 0 {
			cand = fmt.Sprintf("%s-%d", base, i+1)
		}
		var exists bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM custom_tools WHERE slug = $1)`, cand).Scan(&exists); err != nil {
			return "", err
		}
		if !exists {
			return cand, nil
		}
	}
	return base + "-" + uuid.New().String()[:8], nil
}

func disambiguateCustomToolName(baseName string, usedNames map[string]bool) string {
	clean := strings.TrimSpace(baseName)
	if !usedNames[strings.ToLower(clean)] {
		return clean
	}
	for i := 2; i < 1000; i++ {
		suffix := fmt.Sprintf(" (%d)", i)
		runes := []rune(clean)
		maxPrefix := 40 - len([]rune(suffix))
		if maxPrefix < 1 {
			maxPrefix = 1
		}
		if len(runes) > maxPrefix {
			runes = runes[:maxPrefix]
		}
		cand := strings.TrimSpace(string(runes)) + suffix
		if !usedNames[strings.ToLower(cand)] {
			return cand
		}
	}
	return clean
}

// HandleImportCustomWorkflows handles POST /workflows/import.
// Accepts version 1, 2, and 3 ars0n-workflow JSON up to 256 KB, 20 workflows, and 50 bundled tools.
// Always creates new workflows owned by the caller in one advisory-locked transaction.
// Version 3 bundles own tools inside: same content is reused, same name with other content
// becomes a new tool, and existing tools are never overwritten.
func HandleImportCustomWorkflows(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	limited := http.MaxBytesReader(w, r.Body, maxWorkflowImportBodyBytes)
	rawBytes, err := io.ReadAll(limited)
	if err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			http.Error(w, "Workflow import file exceeds 256 KB limit", http.StatusRequestEntityTooLarge)
			return
		}
		http.Error(w, "Failed to read import body", http.StatusBadRequest)
		return
	}
	if len(rawBytes) > maxWorkflowImportBodyBytes {
		http.Error(w, "Workflow import file exceeds 256 KB limit", http.StatusRequestEntityTooLarge)
		return
	}

	var file workflowImportFile
	if err := json.Unmarshal(rawBytes, &file); err != nil {
		http.Error(w, "Import file is not valid JSON", http.StatusBadRequest)
		return
	}
	if file.Format != "ars0n-workflow" || (file.Version != 1 && file.Version != 2 && file.Version != 3) {
		http.Error(w, "Unsupported workflow file format. Expected ars0n-workflow version 1, 2, or 3.", http.StatusBadRequest)
		return
	}
	if len(file.Tools) > maxWorkflowImportTools {
		http.Error(w, fmt.Sprintf("Import file cannot contain more than %d tools", maxWorkflowImportTools), http.StatusBadRequest)
		return
	}

	rawItems := make([]workflowImportItem, 0, 1+len(file.Workflows))
	rootLocalID := strings.TrimSpace(file.ID)
	if rootLocalID == "" {
		rootLocalID = "__root__"
	}
	rawItems = append(rawItems, workflowImportItem{
		ID:    rootLocalID,
		Name:  file.Name,
		Base:  file.Base,
		Steps: file.Steps,
	})
	if (file.Version == 2 || file.Version == 3) && len(file.Workflows) > 0 {
		for idx, sub := range file.Workflows {
			lid := strings.TrimSpace(sub.ID)
			if lid == "" {
				http.Error(w, fmt.Sprintf("Included workflow #%d is missing an id", idx+1), http.StatusBadRequest)
				return
			}
			rawItems = append(rawItems, workflowImportItem{
				ID:    lid,
				Name:  sub.Name,
				Base:  sub.Base,
				Steps: sub.Steps,
			})
		}
	}
	if len(rawItems) > maxWorkflowImportCount {
		http.Error(w, fmt.Sprintf("Import file cannot contain more than %d workflows", maxWorkflowImportCount), http.StatusBadRequest)
		return
	}

	hasAnyCustomTools := file.Version == 3 && len(file.Tools) > 0
	if !hasAnyCustomTools {
		for _, it := range rawItems {
			for _, st := range it.Steps {
				k := strings.ToLower(strings.TrimSpace(st.Kind))
				if k == "custom" || len(st.Tools) > 0 || len(st.OwnTools) > 0 {
					hasAnyCustomTools = true
					break
				}
			}
			if hasAnyCustomTools {
				break
			}
		}
	}
	if hasAnyCustomTools {
		if !CustomToolsEnabled() {
			http.Error(w, "Custom tools are disabled on this installation.", http.StatusForbidden)
			return
		}
		importUser := AuthUserFromContext(ctx)
		if importUser == nil || !strings.EqualFold(importUser.Role, "admin") {
			http.Error(w, "Only an admin can import a workflow that includes custom tools.", http.StatusForbidden)
			return
		}
	}

	// Always allocate brand-new UUIDs so imports never overwrite existing workflows.
	localToNewID := make(map[string]string, len(rawItems))
	localBase := make(map[string]string, len(rawItems))
	for _, it := range rawItems {
		if _, dup := localToNewID[it.ID]; dup {
			http.Error(w, "Duplicate workflow id in import file: "+it.ID, http.StatusBadRequest)
			return
		}
		b := strings.ToLower(strings.TrimSpace(it.Base))
		if b != "company" && b != "wildcard" && b != "url" {
			http.Error(w, "Unknown base workflow: "+it.Base, http.StatusBadRequest)
			return
		}
		localToNewID[it.ID] = uuid.New().String()
		localBase[it.ID] = b
	}

	catalog, _ := LoadClientCatalog()
	validBuiltIn := map[string]map[string]bool{}
	if catalog != nil {
		for _, wfCat := range catalog.Workflows {
			wb := strings.ToLower(strings.TrimSpace(wfCat.Workflow))
			if validBuiltIn[wb] == nil {
				validBuiltIn[wb] = map[string]bool{}
			}
			for _, sec := range wfCat.Sections {
				validBuiltIn[wb][sec.ID] = true
			}
		}
	}

	tx, err := dbPool.Begin(ctx)
	if err != nil {
		http.Error(w, "Failed to start transaction", http.StatusInternalServerError)
		return
	}
	defer tx.Rollback(ctx)

	if err := lockWorkflowGraphTx(ctx, tx); err != nil {
		http.Error(w, "Failed to lock workflow graph", http.StatusInternalServerError)
		return
	}

	existingWfs, err := loadAllWorkflowsTx(ctx, tx)
	if err != nil {
		http.Error(w, "Failed to load existing workflows", http.StatusInternalServerError)
		return
	}

	user := AuthUserFromContext(ctx)
	var createdBy interface{}
	if user != nil && user.ID != "" {
		createdBy = user.ID
	}

	// Process version 3 bundled tools inside the same transaction.
	// Never overwrite an existing tool: identical content is reused; same name with other content gets a new row.
	existingTools, err := loadAllCustomToolsMap(ctx, tx)
	if err != nil {
		http.Error(w, "Failed to load existing custom tools", http.StatusInternalServerError)
		return
	}
	existingByContent := make(map[string]CustomToolRecord, len(existingTools))
	usedToolNames := make(map[string]bool, len(existingTools))
	for _, rec := range existingTools {
		existingByContent[canonicalCustomToolContent(rec.Spec, rec.Image)] = rec
		usedToolNames[strings.ToLower(strings.TrimSpace(rec.Spec.Name))] = true
	}

	localToolToRealID := map[string]string{}
	toolsCreated := make([]CustomToolRecord, 0)
	toolsReused := make([]CustomToolRecord, 0)
	if file.Version == 3 && len(file.Tools) > 0 {
		seenLocalTools := map[string]bool{}
		for idx, bundled := range file.Tools {
			localTID := strings.TrimSpace(bundled.ID)
			if localTID == "" {
				http.Error(w, fmt.Sprintf("Included tool #%d is missing an id", idx+1), http.StatusBadRequest)
				return
			}
			if seenLocalTools[localTID] {
				http.Error(w, "Duplicate tool id in import file: "+localTID, http.StatusBadRequest)
				return
			}
			seenLocalTools[localTID] = true

			spec, argv, pinnedImg, verr := DecodeStrictCustomToolSpec(bundled.Spec)
			if verr != nil {
				http.Error(w, fmt.Sprintf("Invalid bundled tool %q: %s", localTID, verr.Error()), http.StatusBadRequest)
				return
			}

			contentKey := canonicalCustomToolContent(spec, pinnedImg)
			if ex, ok := existingByContent[contentKey]; ok {
				localToolToRealID[localTID] = ex.ID
				toolsReused = append(toolsReused, ex)
				continue
			}

			// New tool (never overwrites an existing tool; disambiguate name if same name has different content).
			spec.Name = disambiguateCustomToolName(spec.Name, usedToolNames)
			usedToolNames[strings.ToLower(strings.TrimSpace(spec.Name))] = true
			slug, serr := ensureUniqueCustomToolSlugTx(ctx, tx, spec.Name)
			if serr != nil {
				http.Error(w, "Failed allocating slug for imported tool", http.StatusInternalServerError)
				return
			}
			newToolID := uuid.New().String()
			specJSON, _ := json.Marshal(spec)
			argvJSON, _ := json.Marshal(argv)
			var createdAt, updatedAt time.Time
			if ierr := tx.QueryRow(ctx, `
				INSERT INTO custom_tools (id, slug, spec, argv, image, version, created_by)
				VALUES ($1::uuid, $2, $3::jsonb, $4::jsonb, $5, 1, $6)
				RETURNING created_at, updated_at`,
				newToolID, slug, string(specJSON), string(argvJSON), pinnedImg, createdBy,
			).Scan(&createdAt, &updatedAt); ierr != nil {
				log.Printf("[WORKFLOWS] import tool insert failed: %v", ierr)
				http.Error(w, "Failed saving imported custom tool", http.StatusInternalServerError)
				return
			}
			wfs, _ := CustomToolWorkflows(spec.Takes, spec.Gives)
			rec := CustomToolRecord{
				ID:        newToolID,
				Slug:      slug,
				Spec:      spec,
				Argv:      argv,
				Image:     pinnedImg,
				Version:   1,
				Workflows: wfs,
				CreatedAt: createdAt,
				UpdatedAt: updatedAt,
			}
			existingTools[newToolID] = rec
			existingByContent[contentKey] = rec
			localToolToRealID[localTID] = newToolID
			toolsCreated = append(toolsCreated, rec)
		}
	}

	remapToolRefs := func(refs []CustomStepToolRef, base string) ([]CustomStepToolRef, string) {
		if len(refs) == 0 {
			return nil, ""
		}
		out := make([]CustomStepToolRef, 0, len(refs))
		for _, ref := range refs {
			orig := strings.TrimSpace(ref.ToolID)
			realID := orig
			if mapped, ok := localToolToRealID[orig]; ok {
				realID = mapped
			} else if _, exists := existingTools[orig]; !exists {
				return nil, "Referenced custom tool is missing from import file: " + orig
			}
			toolRec := existingTools[realID]
			fits := false
			for _, w := range toolRec.Workflows {
				if strings.EqualFold(w, base) {
					fits = true
					break
				}
			}
			if !fits {
				return nil, fmt.Sprintf("Tool %q does not fit a %s workflow", toolRec.Spec.Name, base)
			}
			out = append(out, CustomStepToolRef{ToolID: realID, Settings: ref.Settings})
		}
		return out, ""
	}

	var droppedIDs []string
	var resetChildIDs []string
	overrides := make(map[string]CustomWorkflow, len(rawItems))
	orderedNew := make([]CustomWorkflow, 0, len(rawItems))

	for _, it := range rawItems {
		base := localBase[it.ID]
		knownBuiltIn := validBuiltIn[base]

		if it.Steps == nil {
			http.Error(w, "Workflow steps must be a JSON array", http.StatusBadRequest)
			return
		}

		// Pass 1: filter unknown built-in step IDs and track which step IDs remain in this workflow.
		keptSteps := make([]CustomWorkflowStep, 0, len(it.Steps))
		keptSet := map[string]bool{}
		for _, rawStep := range it.Steps {
			kind := strings.ToLower(strings.TrimSpace(rawStep.Kind))
			sid := strings.TrimSpace(rawStep.ID)

			if kind == "" && len(knownBuiltIn) > 0 && !knownBuiltIn[sid] {
				if sid != "" {
					droppedIDs = append(droppedIDs, sid)
				}
				continue
			}

			stepCopy := rawStep
			stepCopy.ID = sid
			stepCopy.Kind = kind

			if len(stepCopy.Tools) > 0 {
				remapped, rerr := remapToolRefs(stepCopy.Tools, base)
				if rerr != "" {
					http.Error(w, rerr, http.StatusBadRequest)
					return
				}
				stepCopy.Tools = remapped
			}
			if len(stepCopy.OwnTools) > 0 {
				remapped, rerr := remapToolRefs(stepCopy.OwnTools, base)
				if rerr != "" {
					http.Error(w, rerr, http.StatusBadRequest)
					return
				}
				stepCopy.OwnTools = remapped
			}
			if len(stepCopy.MovedTools) > 0 {
				filteredMoved := make([]string, 0, len(stepCopy.MovedTools))
				for _, mk := range stepCopy.MovedTools {
					if IsMovableBuiltinScanStep(base, mk) {
						filteredMoved = append(filteredMoved, strings.TrimSpace(mk))
					}
				}
				stepCopy.MovedTools = filteredMoved
			}

			if stepCopy.WorkflowID != nil && strings.TrimSpace(*stepCopy.WorkflowID) != "" {
				origRef := strings.TrimSpace(*stepCopy.WorkflowID)
				if remapped, inBundle := localToNewID[origRef]; inBundle {
					rCopy := remapped
					stepCopy.WorkflowID = &rCopy
				} else if kind == "workflow" {
					// Same-target nested workflow must exist either inside the bundle or on this install with matching base.
					if ex, ok := existingWfs[origRef]; ok && strings.EqualFold(ex.Base, base) {
						eCopy := ex.ID
						stepCopy.WorkflowID = &eCopy
					} else {
						http.Error(w, "Referenced workflow is missing from import file: "+origRef, http.StatusBadRequest)
						return
					}
				} else if kind == "" {
					expected := builtInNestedChildBase(base, sid)
					if ex, ok := existingWfs[origRef]; ok && expected != "" && strings.EqualFold(ex.Base, expected) {
						eCopy := ex.ID
						stepCopy.WorkflowID = &eCopy
					} else {
						stepCopy.WorkflowID = nil
						resetChildIDs = append(resetChildIDs, sid)
					}
				}
			}

			keptSet[sid] = true
			keptSteps = append(keptSteps, stepCopy)
		}

		// Pass 2: drop parent/after links pointing at dropped unknown step IDs.
		for i := range keptSteps {
			if keptSteps[i].Parent != nil {
				p := strings.TrimSpace(*keptSteps[i].Parent)
				if p == "" || !keptSet[p] {
					keptSteps[i].Parent = nil
				} else {
					pCopy := p
					keptSteps[i].Parent = &pCopy
				}
			}
			if len(keptSteps[i].After) > 0 {
				keptAfter := make([]string, 0, len(keptSteps[i].After))
				for _, a := range keptSteps[i].After {
					ac := strings.TrimSpace(a)
					if ac != "" && keptSet[ac] {
						keptAfter = append(keptAfter, ac)
					}
				}
				keptSteps[i].After = keptAfter
			}
		}

		name, validBase, cleanedSteps, valErr := validateCustomWorkflowPayload(&customWorkflowUpsertReq{
			Name:  it.Name,
			Base:  base,
			Steps: keptSteps,
		})
		if valErr != "" {
			http.Error(w, valErr, http.StatusBadRequest)
			return
		}
		stepsBytes, _ := json.Marshal(cleanedSteps)
		if len(stepsBytes) > maxCustomWorkflowBodyBytes {
			http.Error(w, "Imported workflow exceeds 64 KB step limit: "+name, http.StatusRequestEntityTooLarge)
			return
		}

		newID := localToNewID[it.ID]
		wf := CustomWorkflow{
			ID:    newID,
			Name:  name,
			Base:  validBase,
			Steps: cleanedSteps,
		}
		overrides[newID] = wf
		orderedNew = append(orderedNew, wf)
	}

	if gCode, gMsg := validateWorkflowGraphTx(ctx, tx, overrides, "", nil); gCode != 0 {
		http.Error(w, gMsg, gCode)
		return
	}

	createdList := make([]CustomWorkflow, 0, len(orderedNew))
	for _, wf := range orderedNew {
		stepsJSON, err := json.Marshal(wf.Steps)
		if err != nil {
			http.Error(w, "Failed to encode steps", http.StatusInternalServerError)
			return
		}
		var out CustomWorkflow
		var cb string
		err = tx.QueryRow(ctx, `
			INSERT INTO custom_workflows (id, name, base, steps, created_by)
			VALUES ($1::uuid, $2, $3, $4::jsonb, $5)
			RETURNING id::text, name, base, COALESCE(created_by::text, ''), created_at, updated_at`,
			wf.ID, wf.Name, wf.Base, string(stepsJSON), createdBy).
			Scan(&out.ID, &out.Name, &out.Base, &cb, &out.CreatedAt, &out.UpdatedAt)
		if err != nil {
			log.Printf("[WORKFLOWS] import insert failed: %v", err)
			http.Error(w, "Failed to save imported workflows", http.StatusInternalServerError)
			return
		}
		out.CreatedBy = cb
		out.Steps = wf.Steps
		out.CanEdit = true
		createdList = append(createdList, out)
	}

	if err := tx.Commit(ctx); err != nil {
		http.Error(w, "Failed to commit imported workflows", http.StatusInternalServerError)
		return
	}

	if user != nil && len(toolsCreated) > 0 {
		for _, tc := range toolsCreated {
			RecordSecurityAudit(ctx, user.ID, "custom_tool_imported", "custom_tool", tc.ID, ClientIPFromRequest(r), map[string]interface{}{
				"slug":  tc.Slug,
				"name":  tc.Spec.Name,
				"image": tc.Image,
			})
		}
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	_ = json.NewEncoder(w).Encode(map[string]interface{}{
		"workflow":        createdList[0],
		"workflows":       createdList,
		"tools_created":   toolsCreated,
		"tools_reused":    toolsReused,
		"dropped_ids":     droppedIDs,
		"reset_child_ids": resetChildIDs,
	})
}

// HandleSetScopeTargetWorkflow handles PUT /scopetarget/{id}/workflow.
// Assigns a matching custom workflow or clears back to default (workflow_id: null). Never deletes results.
func HandleSetScopeTargetWorkflow(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	targetID := strings.TrimSpace(mux.Vars(r)["id"])
	if _, err := uuid.Parse(targetID); err != nil {
		http.Error(w, "Invalid scope target ID", http.StatusBadRequest)
		return
	}

	var payload struct {
		WorkflowID *string `json:"workflow_id"`
	}
	if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
		http.Error(w, "Invalid request body", http.StatusBadRequest)
		return
	}

	tx, err := dbPool.Begin(ctx)
	if err != nil {
		http.Error(w, "Failed to start transaction", http.StatusInternalServerError)
		return
	}
	defer tx.Rollback(ctx)

	if err := lockWorkflowGraphTx(ctx, tx); err != nil {
		http.Error(w, "Failed to lock workflow graph", http.StatusInternalServerError)
		return
	}

	var targetType string
	err = tx.QueryRow(ctx, `SELECT type FROM scope_targets WHERE id = $1`, targetID).Scan(&targetType)
	if errors.Is(err, pgx.ErrNoRows) {
		http.Error(w, "Scope target not found", http.StatusNotFound)
		return
	}
	if err != nil {
		http.Error(w, "Failed to load scope target", http.StatusInternalServerError)
		return
	}

	var wfParam interface{}
	var outWfID *string
	if payload.WorkflowID != nil {
		wfID := strings.TrimSpace(*payload.WorkflowID)
		if wfID != "" {
			if _, perr := uuid.Parse(wfID); perr != nil {
				http.Error(w, "Invalid workflow_id", http.StatusBadRequest)
				return
			}
			var wfBase string
			err := tx.QueryRow(ctx, `SELECT base FROM custom_workflows WHERE id = $1`, wfID).Scan(&wfBase)
			if errors.Is(err, pgx.ErrNoRows) {
				http.Error(w, "Workflow not found", http.StatusNotFound)
				return
			}
			if err != nil {
				http.Error(w, "Failed to look up workflow", http.StatusInternalServerError)
				return
			}
			if !strings.EqualFold(wfBase, targetType) {
				http.Error(w, "Workflow base "+wfBase+" does not match target type "+targetType, http.StatusBadRequest)
				return
			}
			if gCode, gMsg := validateWorkflowGraphTx(ctx, tx, nil, targetID, &wfID); gCode != 0 {
				http.Error(w, gMsg, gCode)
				return
			}
			wfParam = wfID
			outWfID = &wfID
		}
	}

	if _, err := tx.Exec(ctx, `UPDATE scope_targets SET workflow_id = $1 WHERE id = $2`, wfParam, targetID); err != nil {
		log.Printf("[WORKFLOWS] assign target %s failed: %v", targetID, err)
		http.Error(w, "Failed to update target workflow", http.StatusInternalServerError)
		return
	}
	if err := tx.Commit(ctx); err != nil {
		http.Error(w, "Failed to save target workflow", http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(map[string]interface{}{
		"id":          targetID,
		"workflow_id": outWfID,
	})
}

// TargetWorkflowFilter summarizes which sections and tools a target's custom workflow keeps on.
// A nil pointer means the target uses the default workflow and nothing is filtered out.
type TargetWorkflowFilter struct {
	IncludedSections  map[string]bool
	OffToolsBySection map[string]map[string]bool
	// MovedTools are built-in tools that sit in another step now. They run even when the step they come
	// from is not in the workflow, and that step lists them as off.
	MovedTools map[string]map[string]bool
}

// ShouldSkip reports whether an Auto scan step belonging to sectionID (and optional toolKey)
// is excluded by the target's custom workflow.
func (f *TargetWorkflowFilter) ShouldSkip(sectionID, toolKey string) bool {
	if f == nil || sectionID == "" {
		return false
	}
	if toolKey != "" && f.MovedTools[sectionID][toolKey] {
		return false
	}
	if !f.IncludedSections[sectionID] {
		return true
	}
	if toolKey != "" {
		if offSet := f.OffToolsBySection[sectionID]; offSet != nil && offSet[toolKey] {
			return true
		}
	}
	return false
}

// LoadTargetWorkflowFilter reads a target's assigned custom workflow (and any nested same-base
// workflows up to level 5, stopping on repeats) for Auto scan filtering.
func LoadTargetWorkflowFilter(ctx context.Context, targetID string) (*TargetWorkflowFilter, error) {
	if dbPool == nil || strings.TrimSpace(targetID) == "" {
		return nil, nil
	}
	var rootWfID string
	var rootBase string
	var stepsRaw []byte
	err := dbPool.QueryRow(ctx, `
		SELECT cw.id::text, cw.base, cw.steps
		  FROM scope_targets st
		  JOIN custom_workflows cw ON cw.id = st.workflow_id
		 WHERE st.id = $1`, targetID).Scan(&rootWfID, &rootBase, &stepsRaw)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}

	var rootSteps []CustomWorkflowStep
	if err := json.Unmarshal(stepsRaw, &rootSteps); err != nil {
		return nil, err
	}

	filter := &TargetWorkflowFilter{
		IncludedSections:  map[string]bool{},
		OffToolsBySection: map[string]map[string]bool{},
		MovedTools:        map[string]map[string]bool{},
	}

	visited := map[string]bool{rootWfID: true}
	var collect func(steps []CustomWorkflowStep, depth int)
	collect = func(steps []CustomWorkflowStep, depth int) {
		if depth > maxWorkflowNestingLevels {
			return
		}
		for _, s := range steps {
			kind := strings.ToLower(strings.TrimSpace(s.Kind))
			if kind == "manual" {
				continue
			}
			for _, mk := range s.MovedTools {
				if sd, ok := LookupLessonStep(mk); ok && sd.Section != "" && sd.ToolKey != "" {
					if filter.MovedTools[sd.Section] == nil {
						filter.MovedTools[sd.Section] = map[string]bool{}
					}
					filter.MovedTools[sd.Section][sd.ToolKey] = true
				}
			}
			if kind == "custom" {
				continue
			}
			if kind == "workflow" {
				if depth >= maxWorkflowNestingLevels || s.WorkflowID == nil {
					continue
				}
				cid := strings.TrimSpace(*s.WorkflowID)
				if cid == "" || visited[cid] {
					continue
				}
				visited[cid] = true
				var cBase string
				var cRaw []byte
				if qerr := dbPool.QueryRow(ctx, `SELECT base, steps FROM custom_workflows WHERE id = $1`, cid).Scan(&cBase, &cRaw); qerr == nil && strings.EqualFold(cBase, rootBase) {
					var cSteps []CustomWorkflowStep
					if json.Unmarshal(cRaw, &cSteps) == nil {
						collect(cSteps, depth+1)
					}
				}
				continue
			}
			id := strings.TrimSpace(s.ID)
			if id == "" {
				continue
			}
			filter.IncludedSections[id] = true
			if len(s.OffTools) > 0 {
				m := filter.OffToolsBySection[id]
				if m == nil {
					m = make(map[string]bool, len(s.OffTools))
					filter.OffToolsBySection[id] = m
				}
				for _, tk := range s.OffTools {
					if t := strings.TrimSpace(tk); t != "" {
						m[t] = true
					}
				}
			}
		}
	}
	collect(rootSteps, 1)
	return filter, nil
}
