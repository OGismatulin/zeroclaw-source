package main

import (
	"bytes"
	"context"
	"errors"
	"go.mau.fi/whatsmeow"
	w "go.mau.fi/whatsmeow/proto/waE2E"
	"go.mau.fi/whatsmeow/types"
	"google.golang.org/protobuf/proto"

	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type fakeDL struct {
	calls int
	bad   bool
}

func (f *fakeDL) DownloadToFile(ctx context.Context, m whatsmeow.DownloadableMessage, file whatsmeow.File) error {
	f.calls++
	if f.bad {
		return errors.New("bad")
	}
	_, err := file.Write([]byte("abc"))
	return err
}
func pendingEvent() Event {
	e, _ := MessageEvent(msg(&w.Message{ImageMessage: &w.ImageMessage{Mimetype: proto.String("image/jpeg")}}), "live")
	e.SentAt = time.Now().UTC().Format(time.RFC3339Nano)
	return e
}

type clockDL struct {
	calls int
	bad   bool
	then  func()
}

func (f *clockDL) DownloadToFile(ctx context.Context, m whatsmeow.DownloadableMessage, file whatsmeow.File) error {
	f.calls++
	_, err := file.Write([]byte("abc"))
	f.then()
	if f.bad {
		return errors.New("bad")
	}
	return err
}
func TestMediaExpiry(t *testing.T) {
	sentAt := "2026-01-01T00:00:00.123456789+06:00"
	sent, err := time.Parse(time.RFC3339, sentAt)
	if err != nil {
		t.Fatal(err)
	}
	limit := sent.Add(90 * 24 * time.Hour)
	for _, tc := range []struct {
		name, sent, status string
		start, after       time.Time
		bad                bool
		calls              int
	}{
		{"boundary", sentAt, "saved", limit, limit, false, 1},
		{"past", sentAt, "expired", limit.Add(1), limit.Add(1), false, 0},
		{"bad date", "yesterday", "failed", limit, limit, false, 0},
		{"expired during retry wait", sentAt, "expired", limit, limit.Add(1), true, 1},
		{"expired during download", sentAt, "expired", limit, limit.Add(1), false, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			clock := tc.start
			dl := &clockDL{bad: tc.bad, then: func() { clock = tc.after }}
			e := pendingEvent()
			e.SentAt = tc.sent
			free := func() uint64 { return 1 << 30 }
			now := func() time.Time { return clock }
			// An original saved earlier sits at the target path and must survive.
			first := downloadMediaAt(context.Background(), &fakeDL{}, e, dir, 100, free, []time.Duration{0}, func() time.Time { return sent })
			if first.MediaStatus == "saved" {
				if err := os.WriteFile(filepath.Join(dir, first.MediaPath), []byte("old"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			out := downloadMediaAt(context.Background(), dl, e, dir, 100, free, []time.Duration{0, 0}, now)
			if out.MediaStatus != tc.status || dl.calls != tc.calls || (tc.status == "saved") != (out.MediaPath != "") {
				t.Fatal(out, dl.calls)
			}
			if tc.status == "expired" {
				// The age wins over the early refusals: a full disk must not mask it.
				full := downloadMediaAt(context.Background(), dl, e, dir, 100, func() uint64 { return 0 }, []time.Duration{0}, now)
				if full.MediaStatus != "expired" {
					t.Fatal(full)
				}
			}
			leftovers, _ := filepath.Glob(filepath.Join(dir, "media", "*", ".download-*"))
			if len(leftovers) != 0 {
				t.Fatal(leftovers)
			}
			if tc.status == "expired" {
				data, err := os.ReadFile(filepath.Join(dir, first.MediaPath))
				if err != nil || string(data) != "old" {
					t.Fatal(string(data), err)
				}
			}
		})
	}
}
func TestResumeMediaExpiry(t *testing.T) {
	b, dl := testBridge(t)
	old, fresh := pendingEvent(), pendingEvent()
	old.MsgID, fresh.MsgID = "old", "fresh"
	old.SentAt = time.Now().UTC().Add(-91 * 24 * time.Hour).Format(time.RFC3339Nano)
	for _, e := range []Event{old, fresh} {
		if err := b.store.Append(e, time.Now()); err != nil {
			t.Fatal(err)
		}
	}
	for range 2 {
		if err := b.resume(); err != nil {
			t.Fatal(err)
		}
		b.jobs.Wait()
	}
	rows, err := b.store.db.Query("select target_id,media_status,media_path from events where kind='media' order by target_id")
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var got []string
	for rows.Next() {
		var id, status, path string
		if err := rows.Scan(&id, &status, &path); err != nil {
			t.Fatal(err)
		}
		if status == "saved" {
			data, err := os.ReadFile(filepath.Join(b.dir, path))
			if err != nil || string(data) != "abc" {
				t.Fatal(string(data), err)
			}
			path = "file"
		}
		got = append(got, id+" "+status+" "+path)
	}
	if strings.Join(got, ";") != "fresh saved file;old expired " || dl.calls != 1 {
		t.Fatal(got, dl.calls)
	}
}
func TestMediaOutcomes(t *testing.T) {
	for _, tc := range []struct {
		out   string
		size  int64
		free  uint64
		bad   bool
		calls int
	}{{"saved", 1, 1 << 30, false, 1}, {"too_large", 101, 1 << 30, false, 0}, {"no_space", 1, 1, false, 0}, {"failed", 1, 1 << 30, true, 3}} {
		t.Run(tc.out, func(t *testing.T) {
			dir := t.TempDir()
			dl := &fakeDL{bad: tc.bad}
			e := pendingEvent()
			e.MediaBytes = tc.size
			out := downloadMedia(context.Background(), dl, e, dir, 100, func() uint64 { return tc.free }, []time.Duration{0, 0, 0})
			if out.Kind != "media" || out.TargetID != e.MsgID || out.MediaStatus != tc.out || dl.calls != tc.calls {
				t.Fatal(out, dl)
			}
			if tc.out == "saved" {
				info, err := os.Stat(filepath.Join(dir, out.MediaPath))
				if err != nil || info.Mode().Perm() != 0600 || info.Size() != 3 {
					t.Fatal(info, err)
				}
			}
		})
	}
}
func testBridge(t *testing.T) (*bridge, *fakeDL) {
	dir := t.TempDir()
	s, err := OpenStore(filepath.Join(dir, "events.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	dl := &fakeDL{}
	b := newBridge(context.Background(), dir, s, nil, dl, "1@g.us", "дом", 100)
	return b, dl
}
func TestPendingMediaResumedOnStart(t *testing.T) {
	b, dl := testBridge(t)
	if err := b.store.Append(pendingEvent(), time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := b.resume(); err != nil {
		t.Fatal(err)
	}
	b.jobs.Wait()
	if err := b.resume(); err != nil {
		t.Fatal(err)
	}
	b.jobs.Wait()
	if dl.calls != 1 {
		t.Fatal(dl.calls)
	}
}
func TestHandlerFiltersBeforeIO(t *testing.T) {
	b, dl := testBridge(t)
	var logs bytes.Buffer
	orig := bridgeLog.Writer()
	bridgeLog.SetOutput(&logs)
	defer bridgeLog.SetOutput(orig)
	foreign := msg(&w.Message{ImageMessage: &w.ImageMessage{Caption: proto.String("secret-foreign")}})
	foreign.Info.Chat = types.NewJID("other", "g.us")
	b.handle(foreign)
	b.handle(msg(&w.Message{Conversation: proto.String("allowed")}))
	b.jobs.Wait()
	var n int
	if err := b.store.db.QueryRow("select count(*) from events").Scan(&n); err != nil || n != 1 || dl.calls != 0 || b.filter.Dropped() != 1 || strings.Contains(logs.String(), "secret-foreign") {
		t.Fatal(n, dl.calls, b.filter.Dropped(), logs.String(), err)
	}
	if _, err := os.Stat(filepath.Join(b.dir, "media")); !os.IsNotExist(err) {
		t.Fatal(err)
	}
}
