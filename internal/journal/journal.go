// Copyright (c) 2026 nullchalant - ARAH (https://github.com/nullchalant/arah)
// SPDX-License-Identifier: MIT

// Package journal persists unfamiliar observations (unmatched tech, unclassified
// findings, unusual headers) so they can be reviewed after the run and promoted
// into signatures, wordlists or report classes by a human. It never edits the
// tool's databases automatically.
package journal

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// Entry is one deduped unfamiliar observation.
type Entry struct {
	Kind       string    `json:"kind"`
	Value      string    `json:"value"`
	Evidence   string    `json:"evidence,omitempty"`
	Phase      string    `json:"phase,omitempty"`
	Host       string    `json:"host,omitempty"`
	Suggestion string    `json:"suggestion,omitempty"`
	FirstSeen  time.Time `json:"first_seen"`
	LastSeen   time.Time `json:"last_seen"`
	Count      int       `json:"count"`
}

// Store is the persisted journal plus per-run counters.
type Store struct {
	Path     string   `json:"-"`
	Max      int      `json:"-"`
	Entries  []*Entry `json:"entries"`
	index    map[string]*Entry
	New      int `json:"-"`
	Overflow int `json:"-"`
}

// New returns an empty store writing to path.
func New(path string, max int) *Store {
	if max < 10 {
		max = 10
	}
	if max > 2000 {
		max = 2000
	}
	return &Store{Path: path, Max: max, index: map[string]*Entry{}}
}

// Load reads an existing journal; a missing file is an empty journal.
func Load(path string, max int) (*Store, error) {
	s := New(path, max)
	b, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return s, nil
		}
		return nil, err
	}
	if len(b) == 0 {
		return s, nil
	}
	if err := json.Unmarshal(b, s); err != nil {
		return nil, err
	}
	s.index = map[string]*Entry{}
	for _, e := range s.Entries {
		if e != nil {
			s.index[strings.ToLower(e.Kind+"|"+e.Value)] = e
		}
	}
	return s, nil
}

// Add records one observation. Duplicates increment Count/LastSeen and do not
// count as new. Returns true when the entry was first seen in this process.
func (s *Store) Add(kind, value, evidence, phase, host string) bool {
	kind = strings.TrimSpace(kind)
	value = strings.TrimSpace(value)
	if kind == "" || value == "" {
		return false
	}
	if len(value) > 300 {
		value = value[:300] + "…"
	}
	if len(evidence) > 800 {
		evidence = evidence[:800] + "…"
	}
	now := time.Now()
	key := strings.ToLower(kind + "|" + value)
	if e, ok := s.index[key]; ok {
		e.LastSeen = now
		e.Count++
		if e.Host == "" {
			e.Host = host
		}
		if e.Evidence == "" {
			e.Evidence = evidence
		}
		return false
	}
	if len(s.Entries) >= s.Max {
		s.Overflow++
		return false
	}
	e := &Entry{
		Kind:       kind,
		Value:      value,
		Evidence:   evidence,
		Phase:      phase,
		Host:       host,
		Suggestion: suggest(kind),
		FirstSeen:  now,
		LastSeen:   now,
		Count:      1,
	}
	s.Entries = append(s.Entries, e)
	s.index[key] = e
	s.New++
	return true
}

// Save writes the JSON journal and a grouped Markdown summary. It returns the
// Markdown path.
func (s *Store) Save() (string, error) {
	if s.Path == "" {
		return "", fmt.Errorf("journal path is empty")
	}
	if err := os.MkdirAll(filepath.Dir(s.Path), 0o755); err != nil {
		return "", err
	}
	sort.SliceStable(s.Entries, func(i, j int) bool {
		if s.Entries[i].Kind != s.Entries[j].Kind {
			return s.Entries[i].Kind < s.Entries[j].Kind
		}
		return s.Entries[i].LastSeen.After(s.Entries[j].LastSeen)
	})
	jb, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return "", err
	}
	if err := os.WriteFile(s.Path, jb, 0o644); err != nil {
		return "", err
	}
	mdPath := strings.TrimSuffix(s.Path, filepath.Ext(s.Path)) + ".md"
	if err := os.WriteFile(mdPath, []byte(s.Markdown()), 0o644); err != nil {
		return "", err
	}
	return mdPath, nil
}

// Markdown renders the journal for human review.
func (s *Store) Markdown() string {
	var b strings.Builder
	b.WriteString("# ARAH journal — unfamiliar observations\n\n")
	fmt.Fprintf(&b, "Last updated: %s · entries: %d · new this run: %d\n\n",
		time.Now().Format(time.RFC3339), len(s.Entries), s.New)
	if s.Overflow > 0 {
		fmt.Fprintf(&b, "_%d observation(s) were not stored because the journal reached its cap._\n\n", s.Overflow)
	}
	if len(s.Entries) == 0 {
		b.WriteString("_No unfamiliar observations._\n")
		return b.String()
	}
	byKind := map[string][]*Entry{}
	for _, e := range s.Entries {
		byKind[e.Kind] = append(byKind[e.Kind], e)
	}
	kinds := make([]string, 0, len(byKind))
	for k := range byKind {
		kinds = append(kinds, k)
	}
	sort.Strings(kinds)
	for _, kind := range kinds {
		fmt.Fprintf(&b, "## %s (%d)\n\n", kind, len(byKind[kind]))
		for _, e := range byKind[kind] {
			fmt.Fprintf(&b, "- `%s`", e.Value)
			if e.Host != "" {
				fmt.Fprintf(&b, " — host `%s`", e.Host)
			}
			fmt.Fprintf(&b, " — seen %d× (first %s, last %s)\n",
				e.Count, e.FirstSeen.Format("2006-01-02"), e.LastSeen.Format("2006-01-02"))
			if e.Suggestion != "" {
				fmt.Fprintf(&b, "  - suggestion: %s\n", e.Suggestion)
			}
			if e.Evidence != "" {
				fmt.Fprintf(&b, "  - evidence: %s\n", strings.ReplaceAll(e.Evidence, "\n", " "))
			}
		}
		b.WriteString("\n")
	}
	b.WriteString("_Review before promoting anything into signatures, wordlists or report classes._\n")
	return b.String()
}

func suggest(kind string) string {
	switch kind {
	case "tech-unmatched":
		return "Add a signature in internal/tech/tech.go and probe paths in internal/wordlists."
	case "unclassified-finding":
		return "Add a class in internal/report/enrich.go (CWE/impact/remediation)."
	case "interesting-header":
		return "Consider adding to checks.interestingHeader or a tech signature."
	case "js-surface":
		return "Review the bundle marker; add a tech signature or JS rule."
	}
	return "Review and decide whether to add detection support."
}
