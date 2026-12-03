package main

import (
	"go.mau.fi/whatsmeow/proto/waHistorySync"
	"go.mau.fi/whatsmeow/types"
	"go.mau.fi/whatsmeow/types/events"
	"google.golang.org/protobuf/proto"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestCommandArguments(t *testing.T) {
	o, err := parse([]string{"pair", "--data", t.TempDir(), "--phone", "000000", "--group-name", "Дом"})
	if err != nil || o.settle != 300*time.Second {
		t.Fatal(o, err)
	}
	if _, err = parse([]string{"pair", "--data", t.TempDir(), "--phone", "000000", "--qr", "--group-name", "Дом"}); err == nil {
		t.Fatal("accepted both")
	}
}
func TestSessionLockAndRotation(t *testing.T) {
	dir := t.TempDir()
	o := options{mode: "pair", dir: dir}
	l, c := prepare(o)
	if c != 0 {
		t.Fatal(c)
	}
	if _, c := prepare(o); c != 3 {
		t.Fatal(c)
	}
	s := filepath.Join(dir, "bridge", "session.db")
	if err := os.WriteFile(s, []byte("old session"), 0600); err != nil {
		t.Fatal(err)
	}
	l.Close()
	if _, c := prepare(o); c != 4 {
		t.Fatal(c)
	}
	o.fresh = true
	l, c = prepare(o)
	if c != 0 {
		t.Fatal(c)
	}
	defer l.Close()
	arch, _ := filepath.Glob(filepath.Join(dir, "bridge.old-*", "session.db"))
	if len(arch) != 1 {
		t.Fatal(arch)
	}
	d, _ := os.ReadFile(arch[0])
	if string(d) != "old session" {
		t.Fatal(string(d))
	}
}
func TestGroupResolution(t *testing.T) {
	var groups []*types.GroupInfo
	for i, n := range []string{"«Дом»  55", "ДОМ 55", "other"} {
		g := &types.GroupInfo{}
		g.JID = types.NewJID(string(rune('a'+i)), "g.us")
		g.Name = n
		groups = append(groups, g)
	}
	if len(matches(groups, options{name: "“дом” 55"})) != 2 || len(matches(groups, options{jid: "b@g.us"})) != 1 {
		t.Fatal(groups)
	}
}
func TestHistoryFiltersConversations(t *testing.T) {
	b, _ := testBridge(t)
	b.handle(&events.HistorySync{Data: &waHistorySync.HistorySync{Conversations: []*waHistorySync.Conversation{{ID: proto.String("foreign@g.us")}, {ID: proto.String("1@g.us")}}}})
	if b.filter.Dropped() != 1 {
		t.Fatal(b.filter.Dropped())
	}
	var kind string
	if err := b.store.db.QueryRow("select msg_type from events where kind='conn'").Scan(&kind); err != nil || kind != "history_sync_done" {
		t.Fatal(kind, err)
	}
}
func TestTerminalConnectionEvents(t *testing.T) {
	for _, tc := range []struct {
		event any
		code  int
		state string
	}{{&events.LoggedOut{}, 10, "logged_out"}, {&events.StreamReplaced{}, 12, "stream_replaced"}} {
		b, _ := testBridge(t)
		_, code := b.handle(tc.event)
		if code != tc.code || b.status.State != tc.state {
			t.Fatal(code, b.status)
		}
	}
}
