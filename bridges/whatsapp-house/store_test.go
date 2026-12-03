package main

import (
	"github.com/google/uuid"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestAppendOnlyAndSeq(t *testing.T) {
	path := filepath.Join(t.TempDir(), "events.db")
	s, err := OpenStore(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	now := time.Unix(123, 0)
	for range 2 {
		if err := s.Append(Event{Kind: "message", MsgID: "same", Source: "live"}, now); err != nil {
			t.Fatal(err)
		}
	}
	var count, min, max int
	var received, mode string
	var timeout int
	if err = s.db.QueryRow("SELECT COUNT(*),MIN(seq),MAX(seq),MIN(received_at) FROM events WHERE msg_id='same'").Scan(&count, &min, &max, &received); err != nil {
		t.Fatal(err)
	}
	if count != 2 || min != 1 || max != 2 || received != now.UTC().Format(time.RFC3339Nano) {
		t.Fatal(count, min, max, received)
	}
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatal(info, err)
	}
	if err = s.db.QueryRow("PRAGMA journal_mode").Scan(&mode); err != nil || mode != "wal" {
		t.Fatal(mode, err)
	}
	if err = s.db.QueryRow("PRAGMA busy_timeout").Scan(&timeout); err != nil || timeout != 5000 {
		t.Fatal(timeout, err)
	}
}
func TestStoreIDStableAndNewOnRecreate(t *testing.T) {
	id := func(path string) string {
		s, err := OpenStore(path)
		if err != nil {
			t.Fatal(err)
		}
		defer s.Close()
		return s.StoreID()
	}
	path := filepath.Join(t.TempDir(), "events.db")
	first := id(path)
	u, err := uuid.Parse(first)
	if err != nil || u.Version() != 4 || first != id(path) {
		t.Fatal(first, err)
	}
	if err = os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if first == id(path) {
		t.Fatal("ID reused")
	}
}
