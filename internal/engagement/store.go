package engagement

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// Store persists engagements as one JSON file each under <dataDir>/engagements/.
type Store struct {
	dir string
}

// NewStore returns a store rooted at <dataDir>/engagements. dataDir "" uses a
// relative "engagements" directory (useful in tests).
func NewStore(dataDir string) *Store {
	d := "engagements"
	if dataDir != "" {
		d = filepath.Join(dataDir, "engagements")
	}
	return &Store{dir: d}
}

// Create assigns timestamps and an initial Draft status (keeping any id the
// caller set, else deriving one from the name + time) and writes the record. It
// refuses an engagement with no name.
func (s *Store) Create(e *Engagement) error {
	if e == nil {
		return fmt.Errorf("engagement: nil")
	}
	if strings.TrimSpace(e.Name) == "" {
		return fmt.Errorf("engagement: name is required")
	}
	now := time.Now()
	if strings.TrimSpace(e.ID) == "" {
		e.ID = deriveID(e.Name, now)
	}
	if e.Status == "" {
		e.Status = StatusDraft
	}
	e.CreatedAt = now
	e.UpdatedAt = now
	return s.Save(e)
}

// Save writes the engagement atomically (temp file + rename).
func (s *Store) Save(e *Engagement) error {
	if e == nil || strings.TrimSpace(e.ID) == "" {
		return fmt.Errorf("engagement: cannot save without an id")
	}
	if err := os.MkdirAll(s.dir, 0o755); err != nil {
		return err
	}
	e.UpdatedAt = time.Now()
	b, err := json.MarshalIndent(e, "", "  ")
	if err != nil {
		return err
	}
	path := s.path(e.ID)
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// Get loads an engagement by id.
func (s *Store) Get(id string) (*Engagement, error) {
	b, err := os.ReadFile(s.path(id))
	if err != nil {
		return nil, err
	}
	var e Engagement
	if err := json.Unmarshal(b, &e); err != nil {
		return nil, fmt.Errorf("engagement: parse %s: %w", id, err)
	}
	return &e, nil
}

// List returns all engagements, newest first. A missing directory yields an
// empty list (not an error).
func (s *Store) List() ([]*Engagement, error) {
	entries, err := os.ReadDir(s.dir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	var out []*Engagement
	for _, ent := range entries {
		if ent.IsDir() || !strings.HasSuffix(ent.Name(), ".json") {
			continue
		}
		id := strings.TrimSuffix(ent.Name(), ".json")
		e, err := s.Get(id)
		if err != nil {
			continue // skip unreadable/partial records rather than failing the list
		}
		out = append(out, e)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.After(out[j].CreatedAt) })
	return out, nil
}

func (s *Store) path(id string) string { return filepath.Join(s.dir, sanitizeID(id)+".json") }

// deriveID builds a filesystem-safe id from the name and time.
func deriveID(name string, t time.Time) string {
	return fmt.Sprintf("eng-%s-%d", sanitizeID(name), t.UnixNano())
}

// sanitizeID keeps the id safe as a filename: lowercase alnum and dashes only.
func sanitizeID(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	var b strings.Builder
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9':
			b.WriteRune(r)
		case r == '-' || r == '_':
			b.WriteByte('-')
		case r == ' ':
			b.WriteByte('-')
		}
	}
	out := strings.Trim(b.String(), "-")
	if out == "" {
		out = "engagement"
	}
	if len(out) > 60 {
		out = out[:60]
	}
	return out
}
