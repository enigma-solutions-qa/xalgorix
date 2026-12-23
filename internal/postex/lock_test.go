package postex

import (
	"context"
	"path/filepath"
	"sync"
	"testing"
)

// TestStore_CrossInstanceNoLostUpdate simulates two processes (two independent
// Store instances over the same file) each adding a credential concurrently.
// The sentinel flock + reload-before-write must ensure neither write is lost.
func TestStore_CrossInstanceNoLostUpdate(t *testing.T) {
	path := filepath.Join(t.TempDir(), StoreFileName)

	s1, err := OpenStore(path, testKey())
	if err != nil {
		t.Fatalf("open s1: %v", err)
	}
	s2, err := OpenStore(path, testKey())
	if err != nil {
		t.Fatalf("open s2: %v", err)
	}

	var wg sync.WaitGroup
	for i, st := range []*Store{s1, s2} {
		wg.Add(1)
		go func(i int, st *Store) {
			defer wg.Done()
			c := validCred()
			c.Host = "host-" + string(rune('a'+i))
			c.Username = "u" + string(rune('a'+i))
			if _, err := st.Put(context.Background(), c); err != nil {
				t.Errorf("instance %d Put: %v", i, err)
			}
		}(i, st)
	}
	wg.Wait()

	// A third instance reads fresh from disk: both records must be present.
	s3, err := OpenStore(path, testKey())
	if err != nil {
		t.Fatalf("open s3: %v", err)
	}
	if s3.Len() != 2 {
		t.Fatalf("expected 2 records after concurrent writers, got %d", s3.Len())
	}
	if len(s3.ListForHost("host-a")) != 1 || len(s3.ListForHost("host-b")) != 1 {
		t.Fatalf("a record was lost: %+v", s3.List())
	}
}

// TestStore_ReloadSeesPeerWrite proves Reload surfaces a credential another
// instance added after this one was opened.
func TestStore_ReloadSeesPeerWrite(t *testing.T) {
	path := filepath.Join(t.TempDir(), StoreFileName)
	reader, _ := OpenStore(path, testKey())
	writer, _ := OpenStore(path, testKey())

	id, err := writer.Put(context.Background(), validCred())
	if err != nil {
		t.Fatalf("Put: %v", err)
	}

	if _, ok := reader.Get(id); ok {
		t.Fatal("reader should not see the write before Reload (stale snapshot expected)")
	}
	if err := reader.Reload(); err != nil {
		t.Fatalf("Reload: %v", err)
	}
	if _, ok := reader.Get(id); !ok {
		t.Fatal("reader should see the peer's write after Reload")
	}
}

// TestStore_ManyConcurrentWritesSameInstance stresses the in-process path:
// every write must land and the file stay decryptable.
func TestStore_ManyConcurrentWritesSameInstance(t *testing.T) {
	path := filepath.Join(t.TempDir(), StoreFileName)
	st, _ := OpenStore(path, testKey())

	const n = 25
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			c := validCred()
			c.Username = "user"
			c.Host = "h"
			c.Notes = string(rune('A' + (i % 26)))
			if _, err := st.Put(context.Background(), c); err != nil {
				t.Errorf("Put %d: %v", i, err)
			}
		}(i)
	}
	wg.Wait()

	fresh, err := OpenStore(path, testKey())
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	if fresh.Len() != n {
		t.Fatalf("expected %d records, got %d", n, fresh.Len())
	}
}
