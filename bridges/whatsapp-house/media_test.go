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
	return e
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
