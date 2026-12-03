package main

import (
	"bytes"
	"context"
	"errors"
	"go.mau.fi/whatsmeow"
	"go.mau.fi/whatsmeow/proto/waHistorySync"
	"go.mau.fi/whatsmeow/types"
	"go.mau.fi/whatsmeow/types/events"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type overflowDL struct {
	calls int
	op    string
	size  int
}

func (d *overflowDL) DownloadToFile(_ context.Context, _ whatsmeow.DownloadableMessage, f whatsmeow.File) error {
	d.calls++
	if _, ok := f.(*os.File); ok {
		return errors.New("unbounded preallocation")
	}
	switch d.op {
	case "ioCopy":
		if _, ok := f.(io.ReaderFrom); ok {
			return errors.New("unexpected ReaderFrom")
		}
		_, _ = io.Copy(f, io.TeeReader(bytes.NewReader(make([]byte, d.size)), io.Discard))
	case "write":
		_, _ = f.Write(make([]byte, d.size))
	case "writeat":
		_, _ = f.WriteAt([]byte("a"), int64(d.size))
	case "truncate":
		_ = f.Truncate(int64(d.size))
	case "plain":
		_, err := f.Write(make([]byte, d.size))
		return err
	}
	return errors.New("download failed")
}
func TestMediaActualLimit(t *testing.T) {
	for _, op := range []string{"ioCopy", "write", "writeat", "truncate", "plain"} {
		size := 4096
		if op == "plain" {
			size = 110
		}
		dl := &overflowDL{op: op, size: size}
		dir := t.TempDir()
		e := pendingEvent()
		e.MediaBytes = 1
		r := downloadMedia(context.Background(), dl, e, dir, 100, func() uint64 { return 1 << 30 }, []time.Duration{0, 0, 0})
		files, _ := filepath.Glob(filepath.Join(dir, "media", "*", "*"))
		if r.MediaStatus != "too_large" || dl.calls != 1 || len(files) != 0 {
			t.Fatal(op, r.MediaStatus, dl.calls, files)
		}
	}
}
func TestPairQuietBoundary(t *testing.T) {
	b, _ := testBridge(t)
	input := make(chan any, 2)
	input <- &events.HistorySync{Data: &waHistorySync.HistorySync{}}
	event, result := quietBoundary(context.Background(), b, input)
	if _, ok := event.(*events.HistorySync); !ok || result != -1 {
		t.Fatal(event, result)
	}
	timer := time.NewTimer(time.Millisecond)
	<-timer.C
	start := time.Now()
	if dispatch(b, event, timer, 20*time.Millisecond, nil) != -1 {
		t.Fatal("history dispatch failed")
	}
	select {
	case tick := <-timer.C:
		if tick.Sub(start) < 20*time.Millisecond {
			t.Fatal("history did not extend quiet period")
		}
	case <-time.After(time.Second):
		t.Fatal("missing quiet timer")
	}
	b.status.MediaPending = 1
	if _, result = quietBoundary(context.Background(), b, input); result != -1 {
		t.Fatal(result)
	}
	for _, e := range []any{&events.LoggedOut{}, &events.StreamReplaced{}} {
		input <- e
		event, _ = quietBoundary(context.Background(), b, input)
		code := dispatch(b, event, nil, 0, nil)
		if code != 10 && code != 12 {
			t.Fatal(code)
		}
	}
	b.status.MediaPending = 0
	if _, result = quietBoundary(context.Background(), b, input); result != 0 {
		t.Fatal(result)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, result = quietBoundary(ctx, b, input); result == 0 || cancelCode("pair") == 0 || cancelCode("run") != 0 {
		t.Fatal("canceled pairing succeeded")
	}
}

type groupClient struct{ groups []*types.GroupInfo }

func (c groupClient) GetJoinedGroups(context.Context) ([]*types.GroupInfo, error) {
	return c.groups, nil
}
func TestRecoverAmbiguousSession(t *testing.T) {
	dir := t.TempDir()
	o := options{mode: "pair", dir: dir, name: "дом", qr: true}
	l, c := prepare(o)
	if c != 0 {
		t.Fatal(c)
	}
	s := filepath.Join(dir, "bridge", "session.db")
	if err := os.WriteFile(s, []byte("linked"), 0600); err != nil {
		t.Fatal(err)
	}
	var cli groupClient
	for _, id := range []string{"a", "b"} {
		g := &types.GroupInfo{}
		g.JID = types.NewJID(id, "g.us")
		g.Name = "Дом"
		cli.groups = append(cli.groups, g)
	}
	if _, c = resolveGroup(context.Background(), cli, o); c != 2 {
		t.Fatal(c)
	}
	l.Close()
	o.name = ""
	o.jid = "b@g.us"
	o.qr = false
	l, c = prepare(o)
	if c != 0 {
		t.Fatal(c)
	}
	defer l.Close()
	cfg, c := resolveGroup(context.Background(), cli, o)
	if c != 0 || cfg.JID != "b@g.us" {
		t.Fatal(cfg, c)
	}
	if !usesExistingSession(o, true, true) || usesExistingSession(o, true, false) {
		t.Fatal("invalid recovery dispatch")
	}
	if err := writeJSON(filepath.Join(dir, "config.json"), cfg); err != nil {
		t.Fatal(err)
	}
	l.Close()
	if _, c = prepare(o); c != 4 {
		t.Fatal(c)
	}
}
func TestConnectionScopeAndLog(t *testing.T) {
	b, _ := testBridge(t)
	b.conn("disconnected", nil)
	var jid string
	if err := b.store.db.QueryRow("select chat_jid from events where kind='conn'").Scan(&jid); err != nil || jid != "" {
		t.Fatal(jid, err)
	}
	var out bytes.Buffer
	l := libraryLogger(&out)
	l.Infof("silent")
	l.Sub("child").Warnf("warn %d", 2)
	l.Errorf("error")
	if strings.Contains(out.String(), "silent") || !strings.Contains(out.String(), "warn 2") || !strings.Contains(out.String(), "error") {
		t.Fatal(out.String())
	}
	if bridgeLog.Flags() != 0 || bridgeLog.Prefix() != "[bridge] " {
		t.Fatal(bridgeLog.Flags(), bridgeLog.Prefix())
	}
}
