package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"testing"

	"ars0n-framework-v2-server/utils"

	"github.com/gorilla/mux"
)

type exportedAPIRoute struct {
	Method string `json:"method"`
	Path   string `json:"path"`
	Policy string `json:"policy"`
	Access string `json:"access"`
}

func policyKindName(k PolicyKind) string {
	switch k {
	case PolicyPublic:
		return "public"
	case PolicyAuth:
		return "auth"
	case PolicyAdmin:
		return "admin"
	case PolicyTargetParam:
		return "target_param"
	case PolicyTargetBody:
		return "target_body"
	case PolicyChildResource:
		return "child_resource"
	case PolicyToolScan:
		return "tool_scan"
	case PolicyReplayFlow:
		return "replay_flow"
	default:
		return "unclassified"
	}
}

func policyAccessDescription(p RoutePolicy, method string) string {
	write := isWriteMethod(method, p.Write)
	if p.SessionOnly {
		if p.Kind == PolicyAdmin {
			return "Admin only, from a signed-in browser"
		}
		return "Signed-in user, from a browser only"
	}
	switch p.Kind {
	case PolicyPublic:
		return "Public (no sign-in required)"
	case PolicyAdmin:
		return "Admin only"
	case PolicyAuth:
		if write {
			return "Signed-in user (api:write)"
		}
		return "Signed-in user (api:read)"
	case PolicyTargetParam, PolicyTargetBody, PolicyChildResource, PolicyToolScan, PolicyReplayFlow:
		if write {
			return "Target editor, owner, or admin (api:write)"
		}
		return "Target viewer, editor, owner, or admin (api:read)"
	default:
		return "Unclassified"
	}
}

type exportedOption struct {
	Key         string   `json:"key"`
	Label       string   `json:"label"`
	Group       string   `json:"group,omitempty"`
	Kind        string   `json:"kind"`
	Flag        string   `json:"flag,omitempty"`
	Unit        string   `json:"unit,omitempty"`
	Range       string   `json:"range,omitempty"`
	Choices     []string `json:"choices,omitempty"`
	Default     string   `json:"default,omitempty"`
	Help        string   `json:"help,omitempty"`
	Danger      string   `json:"danger,omitempty"`
	Placeholder string   `json:"placeholder,omitempty"`
}

type exportedToolSettings struct {
	Key             string           `json:"key"`
	Name            string           `json:"name"`
	Workflow        string           `json:"workflow"`
	Category        string           `json:"category,omitempty"`
	Container       string           `json:"container,omitempty"`
	InsertionPoints []string         `json:"insertion_points,omitempty"`
	Limitation      string           `json:"limitation,omitempty"`
	Options         []exportedOption `json:"options"`
}

func formatOptRange(o utils.WildcardOptionMeta) string {
	if len(o.Choices) > 0 {
		out := ""
		for i, c := range o.Choices {
			if i > 0 {
				out += ", "
			}
			out += c
		}
		return out
	}
	if o.Kind == "bool" {
		return "On or off"
	}
	if o.Min != nil && o.Max != nil {
		if o.Unit != "" {
			return fmt.Sprintf("%g to %g %s", *o.Min, *o.Max, o.Unit)
		}
		return fmt.Sprintf("%g to %g", *o.Min, *o.Max)
	}
	if o.Min != nil {
		return fmt.Sprintf("Min %g", *o.Min)
	}
	if o.Max != nil {
		return fmt.Sprintf("Max %g", *o.Max)
	}
	return o.Kind
}

func sortWildcardOptions(m map[string]utils.WildcardOptionMeta) []exportedOption {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([]exportedOption, 0, len(keys))
	for _, k := range keys {
		o := m[k]
		if o.Hidden {
			continue
		}
		out = append(out, exportedOption{
			Key:         k,
			Label:       o.Label,
			Group:       o.Group,
			Kind:        o.Kind,
			Flag:        o.Flag,
			Unit:        o.Unit,
			Range:       formatOptRange(o),
			Choices:     o.Choices,
			Default:     o.Placeholder,
			Help:        o.Why,
			Danger:      o.Danger,
			Placeholder: o.Placeholder,
		})
	}
	return out
}

func sortVectorOptions(m map[string]utils.VectorOptionMeta) []exportedOption {
	keys := make([]string, 0, len(m))
	for k, o := range m {
		if o.Hidden {
			continue
		}
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([]exportedOption, 0, len(keys))
	for _, k := range keys {
		o := m[k]
		rng := o.Kind
		if o.Kind == "bool" {
			rng = "On or off"
		} else if len(o.Choices) > 0 {
			rng = ""
			for i, c := range o.Choices {
				if i > 0 {
					rng += ", "
				}
				rng += c
			}
		}
		out = append(out, exportedOption{
			Key:         k,
			Label:       o.Label,
			Group:       o.Group,
			Kind:        o.Kind,
			Flag:        o.Flag,
			Range:       rng,
			Choices:     o.Choices,
			Default:     o.Placeholder,
			Help:        o.Help,
			Placeholder: o.Placeholder,
		})
	}
	return out
}

func writeOrCheckJSON(t *testing.T, relPath string, payload any) {
	t.Helper()
	buf, err := json.MarshalIndent(payload, "", "  ")
	if err != nil {
		t.Fatalf("marshal %s: %v", relPath, err)
	}
	buf = append(buf, '\n')
	abs := filepath.Join("docs", "_data", relPath)
	if os.Getenv("UPDATE_DOCS") == "1" {
		if err := os.MkdirAll(filepath.Dir(abs), 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", abs, err)
		}
		if err := os.WriteFile(abs, buf, 0o644); err != nil {
			t.Fatalf("write %s: %v", abs, err)
		}
		return
	}
	existing, err := os.ReadFile(abs)
	if err != nil {
		t.Fatalf("%s is missing (run UPDATE_DOCS=1 go test -run TestExportDocsData .): %v", abs, err)
	}
	if !bytes.Equal(bytes.ReplaceAll(existing, []byte("\r\n"), []byte("\n")), buf) {
		t.Fatalf("%s is out of date with Go code; run UPDATE_DOCS=1 go test -run TestExportDocsData . and node scripts/gen-docs.mjs", abs)
	}
}

func TestExportDocsData(t *testing.T) {
	r := buildRouter()
	routes := []exportedAPIRoute{}
	seen := map[string]bool{}
	err := r.Walk(func(route *mux.Route, router *mux.Router, ancestors []*mux.Route) error {
		tmpl, err := route.GetPathTemplate()
		if err != nil {
			return nil
		}
		methods, err := route.GetMethods()
		if err != nil || len(methods) == 0 {
			methods = []string{http.MethodGet}
		}
		for _, method := range methods {
			if method == http.MethodOptions {
				continue
			}
			key := method + " " + tmpl
			if seen[key] {
				continue
			}
			seen[key] = true
			policy, _ := LookupRoutePolicy(tmpl, method)
			routes = append(routes, exportedAPIRoute{
				Method: method,
				Path:   "/api" + tmpl,
				Policy: policyKindName(policy.Kind),
				Access: policyAccessDescription(policy, method),
			})
		}
		return nil
	})
	if err != nil {
		t.Fatalf("r.Walk: %v", err)
	}
	sort.Slice(routes, func(i, j int) bool {
		if routes[i].Path != routes[j].Path {
			return routes[i].Path < routes[j].Path
		}
		return routes[i].Method < routes[j].Method
	})

	writeOrCheckJSON(t, "api-routes.json", map[string]any{
		"total_routes": len(routes),
		"routes":       routes,
	})

	tools := []exportedToolSettings{}
	for _, ct := range utils.CompanyTools() {
		tools = append(tools, exportedToolSettings{
			Key:       ct.Key,
			Name:      ct.Name,
			Workflow:  "company",
			Container: ct.Container,
			Options:   sortWildcardOptions(ct.Options),
		})
	}
	for _, wt := range utils.WildcardTools() {
		tools = append(tools, exportedToolSettings{
			Key:       wt.Key,
			Name:      wt.Name,
			Workflow:  "wildcard",
			Container: wt.Container,
			Options:   sortWildcardOptions(wt.Options),
		})
	}
	for _, vt := range utils.VectorTools() {
		tools = append(tools, exportedToolSettings{
			Key:             vt.Key,
			Name:            vt.Name,
			Workflow:        "url",
			Category:        vt.Category,
			Container:       vt.Container,
			InsertionPoints: vt.InsertionPoints,
			Limitation:      vt.Limitation,
			Options:         sortVectorOptions(vt.Options),
		})
	}
	sort.Slice(tools, func(i, j int) bool {
		if tools[i].Workflow != tools[j].Workflow {
			return tools[i].Workflow < tools[j].Workflow
		}
		return tools[i].Key < tools[j].Key
	})

	writeOrCheckJSON(t, "tool-settings.json", map[string]any{
		"tools": tools,
		"crawler_defaults": map[string]any{
			"katana":     utils.DefaultKatanaURLConfig(),
			"gospider":   utils.DefaultGoSpiderURLConfig(),
			"linkfinder": utils.DefaultLinkFinderURLConfig(),
		},
	})
}
