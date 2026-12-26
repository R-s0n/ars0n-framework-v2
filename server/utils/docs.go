package utils

import (
	"encoding/json"
	"io/fs"
	"net/http"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
)

// Embedded documentation reader for server/docs/, serving GET /docs, GET /docs/file,
// GET /docs/search, and GET /docs/image. Follows the same embedded allowlist and size-capping
// design as knowledgeBase.go so the Docs tab, right help panel, and MCP tools share one source.

const (
	docsCharCap          = 20000
	docsSearchDefaultMax = 40
	docsSearchHardMax    = 200
	docsSearchScanCap    = 5000
)

type DocsHeading struct {
	ID    string `json:"id"`
	Text  string `json:"text"`
	Level int    `json:"level"`
}

type DocsPageMeta struct {
	Path      string        `json:"path"`
	Title     string        `json:"title"`
	Type      string        `json:"type"`
	Summary   string        `json:"summary"`
	Section   string        `json:"section"`
	SectionID string        `json:"section_id"`
	Group     string        `json:"group,omitempty"`
	Headings  []DocsHeading `json:"headings"`
	Keywords  []string      `json:"keywords,omitempty"`
	Lesson    bool          `json:"lesson,omitempty"`
	SizeBytes int           `json:"size_bytes"`
	Lines     int           `json:"lines"`
}

type DocsContentsPage struct {
	Path    string `json:"path"`
	Title   string `json:"title"`
	Type    string `json:"type"`
	Summary string `json:"summary"`
}

type DocsContentsGroup struct {
	Title string             `json:"title"`
	Pages []DocsContentsPage `json:"pages"`
}

type DocsContentsSection struct {
	ID     string              `json:"id"`
	Title  string              `json:"title"`
	Groups []DocsContentsGroup `json:"groups"`
}

type DocsContents struct {
	Sections []DocsContentsSection `json:"sections"`
}

type DocsErrorEntry struct {
	ID          string   `json:"id"`
	Match       string   `json:"match"`
	Area        string   `json:"area"`
	WhatYouSee  string   `json:"what_you_see"`
	Why         string   `json:"why"`
	Fix         string   `json:"fix"`
	Code        string   `json:"code,omitempty"`
	Tools       []string `json:"tools"`
	SettingsTab string   `json:"settings_tab,omitempty"`
}

type DocsHit struct {
	Path       string `json:"path"`
	Title      string `json:"title"`
	Section    string `json:"section"`
	Group      string `json:"group,omitempty"`
	Type       string `json:"type"`
	LineNumber int    `json:"line_number"`
	Line       string `json:"line"`
	Heading    string `json:"heading"`
	HeadingID  string `json:"heading_id,omitempty"`
	Score      int    `json:"score"`
}

type docsStore struct {
	mu          sync.RWMutex
	fsys        fs.FS
	version     string
	contents    DocsContents
	pages       []DocsPageMeta
	byPath      map[string]DocsPageMeta
	images      map[string]string // filename -> mime type
	errors      []DocsErrorEntry
	rawContents map[string]string // normalized path -> raw markdown without frontmatter
}

var appDocs = &docsStore{}

// SetDocsFS installs the embedded server/docs FS and builds the docs index once at startup
// (or in tests with a synthetic FS). Returns the number of indexed markdown pages (including lessons).
func SetDocsFS(fsys fs.FS, version string) int {
	contents, pages, byPath, images, errs := buildDocsIndex(fsys)
	appDocs.mu.Lock()
	defer appDocs.mu.Unlock()
	appDocs.fsys = fsys
	if strings.TrimSpace(version) != "" {
		appDocs.version = strings.TrimSpace(version)
	} else {
		appDocs.version = "2.0.0-rc.1"
	}
	appDocs.contents = contents
	appDocs.pages = pages
	appDocs.byPath = byPath
	appDocs.images = images
	appDocs.errors = errs
	return len(pages)
}

func docsSnapshot() (fs.FS, string, DocsContents, []DocsPageMeta, map[string]DocsPageMeta, map[string]string, []DocsErrorEntry) {
	appDocs.mu.RLock()
	defer appDocs.mu.RUnlock()
	return appDocs.fsys, appDocs.version, appDocs.contents, appDocs.pages, appDocs.byPath, appDocs.images, appDocs.errors
}

var docsSlugUnsafe = regexp.MustCompile(`[^a-z0-9]+`)

func docsSlugify(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	s = docsSlugUnsafe.ReplaceAllString(s, "-")
	return strings.Trim(s, "-")
}

// parseDocsFrontmatter strips leading YAML-style "---" frontmatter and returns key/value fields
// plus the remaining markdown body.
func parseDocsFrontmatter(raw string) (map[string]string, string) {
	norm := strings.ReplaceAll(raw, "\r\n", "\n")
	fields := map[string]string{}
	if !strings.HasPrefix(norm, "---\n") {
		return fields, norm
	}
	rest := norm[4:]
	idx := strings.Index(rest, "\n---\n")
	endLen := 5
	if idx < 0 {
		if strings.HasSuffix(rest, "\n---") {
			idx = len(rest) - 4
			endLen = 4
		} else {
			return fields, norm
		}
	}
	header := rest[:idx]
	body := strings.TrimPrefix(rest[idx+endLen:], "\n")
	for _, line := range strings.Split(header, "\n") {
		colon := strings.Index(line, ":")
		if colon <= 0 {
			continue
		}
		k := strings.ToLower(strings.TrimSpace(line[:colon]))
		v := strings.TrimSpace(line[colon+1:])
		v = strings.Trim(v, `"'`)
		fields[k] = v
	}
	return fields, body
}

func extractDocsHeadings(body string) []DocsHeading {
	headings := []DocsHeading{}
	inCode := false
	seen := map[string]int{}
	for _, line := range splitKnowledgeLines(body) {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "```") {
			inCode = !inCode
			continue
		}
		if inCode {
			continue
		}
		if !strings.HasPrefix(trimmed, "#") {
			continue
		}
		level := 0
		for level < len(trimmed) && trimmed[level] == '#' {
			level++
		}
		if level < 1 || level > 6 || level >= len(trimmed) || trimmed[level] != ' ' {
			continue
		}
		text := strings.TrimSpace(strings.TrimRight(trimmed[level+1:], "# "))
		if text == "" {
			continue
		}
		base := docsSlugify(text)
		if base == "" {
			base = "section"
		}
		id := base
		if n := seen[base]; n > 0 {
			id = base + "-" + strconv.Itoa(n+1)
		}
		seen[base]++
		headings = append(headings, DocsHeading{ID: id, Text: text, Level: level})
	}
	return headings
}

func buildDocsIndex(fsys fs.FS) (DocsContents, []DocsPageMeta, map[string]DocsPageMeta, map[string]string, []DocsErrorEntry) {
	var contents DocsContents
	pages := []DocsPageMeta{}
	byPath := map[string]DocsPageMeta{}
	images := map[string]string{}
	errs := []DocsErrorEntry{}
	if fsys == nil {
		return contents, pages, byPath, images, errs
	}

	if raw, err := fs.ReadFile(fsys, "contents.json"); err == nil {
		_ = json.Unmarshal(raw, &contents)
	}
	if raw, err := fs.ReadFile(fsys, "_data/errors.json"); err == nil {
		_ = json.Unmarshal(raw, &errs)
	}

	type contentsPlacement struct {
		Section   string
		SectionID string
		Group     string
		Order     int
		Meta      DocsContentsPage
	}
	placed := map[string]contentsPlacement{}
	order := 0
	for _, sec := range contents.Sections {
		for _, grp := range sec.Groups {
			for _, p := range grp.Pages {
				norm := strings.TrimSuffix(strings.TrimPrefix(p.Path, "/"), ".md")
				placed[norm] = contentsPlacement{
					Section:   sec.Title,
					SectionID: sec.ID,
					Group:     grp.Title,
					Order:     order,
					Meta:      p,
				}
				order++
			}
		}
	}

	_ = fs.WalkDir(fsys, ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d == nil || d.IsDir() {
			return nil
		}
		if strings.HasPrefix(p, "_data/") {
			return nil
		}
		if strings.HasPrefix(p, "images/") {
			base := path.Base(p)
			if path.Dir(p) == "images" {
				ext := strings.ToLower(path.Ext(base))
				if ext == ".png" {
					images[base] = "image/png"
				} else if ext == ".webp" {
					images[base] = "image/webp"
				}
			}
			return nil
		}
		if !strings.EqualFold(path.Ext(p), ".md") {
			return nil
		}
		data, readErr := fs.ReadFile(fsys, p)
		if readErr != nil {
			return nil
		}
		normPath := strings.TrimSuffix(p, ".md")
		fm, body := parseDocsFrontmatter(string(data))
		headings := extractDocsHeadings(body)
		pl, inContents := placed[normPath]

		title := fm["title"]
		if title == "" && inContents {
			title = pl.Meta.Title
		}
		if title == "" {
			title = knowledgeTitle(body, p)
		}
		docType := fm["type"]
		if docType == "" && inContents {
			docType = pl.Meta.Type
		}
		if docType == "" && strings.HasPrefix(normPath, "lessons/") {
			docType = "lesson"
		}
		summary := fm["summary"]
		if summary == "" && inContents {
			summary = pl.Meta.Summary
		}

		sectionTitle := pl.Section
		sectionID := pl.SectionID
		groupTitle := pl.Group
		isLesson := strings.HasPrefix(normPath, "lessons/")
		if isLesson && sectionTitle == "" {
			sectionTitle = "Lessons"
			sectionID = "lessons"
		}

		var keywords []string
		if rawKw := fm["keywords"]; rawKw != "" {
			for _, kw := range strings.Split(rawKw, ",") {
				if t := strings.TrimSpace(kw); t != "" {
					keywords = append(keywords, t)
				}
			}
		}

		meta := DocsPageMeta{
			Path:      normPath,
			Title:     title,
			Type:      docType,
			Summary:   summary,
			Section:   sectionTitle,
			SectionID: sectionID,
			Group:     groupTitle,
			Headings:  headings,
			Keywords:  keywords,
			Lesson:    isLesson,
			SizeBytes: len(data),
			Lines:     len(splitKnowledgeLines(body)),
		}
		pages = append(pages, meta)
		byPath[normPath] = meta
		return nil
	})

	sort.Slice(pages, func(i, j int) bool {
		pi, oki := placed[pages[i].Path]
		pj, okj := placed[pages[j].Path]
		if oki && okj {
			return pi.Order < pj.Order
		}
		if oki != okj {
			return oki
		}
		return pages[i].Path < pages[j].Path
	})

	return contents, pages, byPath, images, errs
}

func docsUnavailable(w http.ResponseWriter) {
	writeJSONError(w, http.StatusServiceUnavailable, "docs_unavailable",
		"The documentation set is not loaded in this process. The api binary embeds server/docs at build time.")
}

func resolveDocsPath(raw string) (DocsPageMeta, string, bool) {
	p := strings.TrimSpace(raw)
	if p == "" {
		return DocsPageMeta{}, "missing_path", false
	}
	if strings.ContainsAny(p, "\\\x00") {
		return DocsPageMeta{}, "invalid_path", false
	}
	if strings.HasPrefix(p, "/") || strings.HasPrefix(p, "./") {
		return DocsPageMeta{}, "invalid_path", false
	}
	p = strings.TrimSuffix(p, ".md")
	for _, seg := range strings.Split(p, "/") {
		if seg == ".." || seg == "." || seg == "" {
			return DocsPageMeta{}, "invalid_path", false
		}
	}
	_, _, _, _, byPath, _, _ := docsSnapshot()
	entry, ok := byPath[p]
	if !ok {
		return DocsPageMeta{}, "unknown_file", false
	}
	return entry, "", true
}

// GetDocsIndex answers GET /docs with version, contents, per-page metadata, and errors catalog.
func GetDocsIndex(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	fsys, version, contents, pages, _, _, errs := docsSnapshot()
	if fsys == nil {
		docsUnavailable(w)
		return
	}
	nonLessonCount := 0
	for _, p := range pages {
		if !p.Lesson {
			nonLessonCount++
		}
	}
	json.NewEncoder(w).Encode(map[string]any{
		"version":     version,
		"contents":    contents,
		"pages":       pages,
		"errors":      errs,
		"total_pages": nonLessonCount,
		"total_files": len(pages),
	})
}

// GetDocsFile answers GET /docs/file?path=<p> with Markdown body (frontmatter stripped) and metadata.
func GetDocsFile(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	fsys, version, _, _, _, _, _ := docsSnapshot()
	if fsys == nil {
		docsUnavailable(w)
		return
	}

	q := r.URL.Query()
	entry, failure, ok := resolveDocsPath(q.Get("path"))
	if !ok {
		switch failure {
		case "missing_path":
			writeJSONError(w, http.StatusBadRequest, "missing_path",
				"Pass path=<page> as listed by /docs.")
		case "unknown_file":
			writeJSONError(w, http.StatusNotFound, "unknown_file",
				"No documentation page at that path. Call /docs for the list.")
		default:
			writeJSONError(w, http.StatusBadRequest, "invalid_path",
				"Path must be a plain relative page path as listed by /docs, with no .. segments.")
		}
		return
	}

	raw, err := fs.ReadFile(fsys, entry.Path+".md")
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "read_failed",
			"The documentation page is indexed but could not be read: "+err.Error())
		return
	}
	_, body := parseDocsFrontmatter(string(raw))
	lines := splitKnowledgeLines(body)
	totalLines := len(lines)

	full := knowledgeBoolParam(q.Get("full"))
	offset := knowledgeIntParam(q.Get("offset"), 0)
	if offset < 0 {
		offset = 0
	}
	limit := knowledgeIntParam(q.Get("limit"), 0)
	if limit < 0 {
		limit = 0
	}
	start := offset - 1
	if start < 0 {
		start = 0
	}
	if start > totalLines {
		start = totalLines
	}
	end := totalLines
	if limit > 0 && start+limit < end {
		end = start + limit
	}
	selected := lines[start:end]
	truncated := false
	if !full {
		kept, used := 0, 0
		for _, line := range selected {
			cost := len(line)
			if kept > 0 {
				cost++
			}
			if used+cost > docsCharCap {
				break
			}
			used += cost
			kept++
		}
		switch {
		case kept == 0 && len(selected) > 0:
			selected = []string{knowledgeCutRunes(selected[0], docsCharCap)}
			truncated = true
		case kept < len(selected):
			selected = selected[:kept]
			truncated = true
		}
	}
	content := strings.Join(selected, "\n")
	returnedLines := len(selected)

	resp := map[string]any{
		"version":        version,
		"path":           entry.Path,
		"title":          entry.Title,
		"type":           entry.Type,
		"summary":        entry.Summary,
		"section":        entry.Section,
		"section_id":     entry.SectionID,
		"group":          entry.Group,
		"lesson":         entry.Lesson,
		"headings":       entry.Headings,
		"size_bytes":     entry.SizeBytes,
		"total_lines":    totalLines,
		"offset":         start + 1,
		"returned_lines": returnedLines,
		"returned_bytes": len(content),
		"truncated":      truncated,
		"content":        content,
	}
	if next := start + returnedLines; next < totalLines {
		resp["next_offset"] = next + 1
	}
	json.NewEncoder(w).Encode(resp)
}

// SearchDocs answers GET /docs/search?q=<q>&max=<n> across all documentation pages and lessons.
func SearchDocs(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	fsys, _, _, pages, _, _, _ := docsSnapshot()
	if fsys == nil {
		docsUnavailable(w)
		return
	}

	q := r.URL.Query()
	query := strings.TrimSpace(q.Get("q"))
	if query == "" {
		writeJSONError(w, http.StatusBadRequest, "missing_query",
			"Pass q=<text> to search the documentation.")
		return
	}

	max := knowledgeIntParam(q.Get("max"), docsSearchDefaultMax)
	if max <= 0 {
		max = docsSearchDefaultMax
	}
	if max > docsSearchHardMax {
		max = docsSearchHardMax
	}

	sectionFilter := strings.ToLower(strings.TrimSpace(q.Get("section")))
	needle := strings.ToLower(query)
	words := strings.Fields(needle)

	hits := []DocsHit{}
	total := 0
	capped := false

	for _, p := range pages {
		if sectionFilter != "" && strings.ToLower(p.SectionID) != sectionFilter && strings.ToLower(p.Section) != sectionFilter {
			continue
		}
		raw, err := fs.ReadFile(fsys, p.Path+".md")
		if err != nil {
			continue
		}
		_, body := parseDocsFrontmatter(string(raw))
		// A page about exactly this comes first. Its title lives in the frontmatter, so the line
		// scan below never sees it.
		if strings.Contains(strings.ToLower(p.Title), needle) {
			total++
			if len(hits) < docsSearchScanCap {
				score := 1000
				if p.Lesson {
					score = 900
				}
				if strings.EqualFold(p.Title, query) {
					score += 50
				}
				hits = append(hits, DocsHit{
					Path:       p.Path,
					Title:      p.Title,
					Section:    p.Section,
					Group:      p.Group,
					Type:       p.Type,
					LineNumber: 1,
					Line:       p.Summary,
					Score:      score,
				})
			}
		}
		heading := ""
		headingID := ""
		headingSeen := map[string]int{}
		for i, line := range splitKnowledgeLines(body) {
			trimmed := strings.TrimSpace(line)
			if isKnowledgeHeading(trimmed) {
				heading = knowledgeHeadingText(trimmed)
				base := docsSlugify(heading)
				if base == "" {
					base = "section"
				}
				if n := headingSeen[base]; n > 0 {
					headingID = base + "-" + strconv.Itoa(n+1)
				} else {
					headingID = base
				}
				headingSeen[base]++
			}
			lower := strings.ToLower(line)
			idx := strings.Index(lower, needle)
			if idx < 0 && len(words) > 1 {
				allWords := true
				firstIdx := -1
				for _, w := range words {
					wi := strings.Index(lower, w)
					if wi < 0 {
						allWords = false
						break
					}
					if firstIdx < 0 || wi < firstIdx {
						firstIdx = wi
					}
				}
				if allWords {
					idx = firstIdx
				}
			}
			if idx < 0 {
				continue
			}
			total++
			if len(hits) >= docsSearchScanCap {
				capped = true
				continue
			}
			score := knowledgeScore(line, heading, needle, idx)
			if strings.Contains(strings.ToLower(p.Title), needle) {
				score += 20
			}
			if !p.Lesson {
				score += 10
			}
			hits = append(hits, DocsHit{
				Path:       p.Path,
				Title:      p.Title,
				Section:    p.Section,
				Group:      p.Group,
				Type:       p.Type,
				LineNumber: i + 1,
				Line:       knowledgeWindow(line, idx, len(needle)),
				Heading:    heading,
				HeadingID:  headingID,
				Score:      score,
			})
		}
	}

	sort.SliceStable(hits, func(i, j int) bool {
		if hits[i].Score != hits[j].Score {
			return hits[i].Score > hits[j].Score
		}
		if hits[i].Path != hits[j].Path {
			return hits[i].Path < hits[j].Path
		}
		return hits[i].LineNumber < hits[j].LineNumber
	})

	// Keep at most 3 hits per page so one dense page does not crowd out the rest.
	selected := make([]DocsHit, 0, min(len(hits), max))
	perPage := map[string]int{}
	for _, h := range hits {
		if len(selected) >= max {
			break
		}
		if perPage[h.Path] >= 3 {
			continue
		}
		perPage[h.Path]++
		selected = append(selected, h)
	}

	json.NewEncoder(w).Encode(map[string]any{
		"query":         query,
		"hits":          selected,
		"returned":      len(selected),
		"total_matches": total,
		"capped":        capped,
	})
}

// GetDocsImage answers GET /docs/image?name=<file> serving PNG or WebP from server/docs/images/ only.
func GetDocsImage(w http.ResponseWriter, r *http.Request) {
	fsys, _, _, _, _, images, _ := docsSnapshot()
	if fsys == nil {
		w.Header().Set("Content-Type", "application/json")
		docsUnavailable(w)
		return
	}

	name := strings.TrimSpace(r.URL.Query().Get("name"))
	if name == "" || strings.ContainsAny(name, "/\\\x00") || name == "." || name == ".." {
		w.Header().Set("Content-Type", "application/json")
		writeJSONError(w, http.StatusBadRequest, "invalid_image_name",
			"name must be a PNG or WebP filename inside server/docs/images/.")
		return
	}
	mime, ok := images[name]
	if !ok {
		w.Header().Set("Content-Type", "application/json")
		writeJSONError(w, http.StatusNotFound, "unknown_image",
			"No documentation image with that name.")
		return
	}
	data, err := fs.ReadFile(fsys, "images/"+name)
	if err != nil {
		w.Header().Set("Content-Type", "application/json")
		writeJSONError(w, http.StatusInternalServerError, "read_failed",
			"Image could not be read: "+err.Error())
		return
	}
	w.Header().Set("Content-Type", mime)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cache-Control", "private, max-age=3600")
	_, _ = w.Write(data)
}
