package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestWriteStatus(t *testing.T) {
	dir := t.TempDir()
	if err := WriteStatus(dir, Status{State: "connected"}); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, "status.json")
	info, _ := os.Stat(p)
	data, _ := os.ReadFile(p)
	var parsed map[string]any
	if info.Mode().Perm() != 0600 || json.Unmarshal(data, &parsed) != nil || parsed["state"] != "connected" {
		t.Fatal(string(data), info.Mode())
	}
	if _, err := os.Stat(p + ".tmp"); !os.IsNotExist(err) {
		t.Fatal(err)
	}
}
