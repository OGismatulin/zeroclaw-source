package main

import (
	"context"
	"go.mau.fi/whatsmeow"
	"go.mau.fi/whatsmeow/proto/waCommon"
	w "go.mau.fi/whatsmeow/proto/waE2E"
	"go.mau.fi/whatsmeow/proto/waHistorySync"
	"go.mau.fi/whatsmeow/proto/waWeb"
	"go.mau.fi/whatsmeow/types"
	"go.mau.fi/whatsmeow/types/events"
	"google.golang.org/protobuf/proto"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func historyNotice(n *w.HistorySyncNotification) *events.Message {
	m := msg(&w.Message{ProtocolMessage: &w.ProtocolMessage{HistorySyncNotification: n}})
	m.Info.IsFromMe = true
	return m
}
func TestAmbiguousHistorySurvivesRetry(t *testing.T) {
	for _, inline := range []bool{false, true} {
		dir := t.TempDir()
		p := filepath.Join(dir, "session.db")
		j, err := openPendingHistory(p)
		if err != nil {
			t.Fatal(err)
		}
		n := &w.HistorySyncNotification{DirectPath: proto.String("/history"), MediaKey: []byte("key")}
		if inline {
			n.DirectPath = nil
			n.InitialHistBootstrapInlinePayload = []byte("FOREIGN-BODY")
		}
		if used, err := j.capture(historyNotice(n)); !used || err != nil {
			t.Fatal(used, err)
		}
		g := &types.GroupInfo{}
		g.Name = "Дом"
		g.JID = types.NewJID("1", "g.us")
		other := &types.GroupInfo{}
		other.Name = "Дом"
		other.JID = types.NewJID("2", "g.us")
		cli := groupClient{[]*types.GroupInfo{g, other}}
		if _, c := resolveGroup(context.Background(), cli, options{name: "Дом"}); c != 2 {
			t.Fatal(c)
		}
		j.db.Close()
		file, err := os.ReadFile(p)
		if err != nil || strings.Contains(string(file), "FOREIGN-BODY") {
			t.Fatal("foreign payload persisted", err)
		}
		j, err = openPendingHistory(p)
		if err != nil {
			t.Fatal(err)
		}
		defer j.db.Close()
		cfg, c := resolveGroup(context.Background(), cli, options{jid: "1@g.us"})
		if c != 0 || cfg.JID != "1@g.us" {
			t.Fatal(cfg, c)
		}
		b, _ := testBridge(t)
		b.client = &whatsmeow.Client{}
		calls := 0
		err = j.replay(func(e any) error {
			m := e.(*events.Message)
			if m.Message.GetProtocolMessage().GetHistorySyncNotification().GetDirectPath() != "/history" {
				t.Fatal(m)
			}
			live := msg(&w.Message{Conversation: proto.String("доставка воды")})
			web := &waWeb.WebMessageInfo{Participant: proto.String(live.Info.Sender.String()), Key: &waCommon.MessageKey{ID: &live.Info.ID}, MessageTimestamp: proto.Uint64(10), Message: live.Message}
			conversations := []*waHistorySync.Conversation{}
			for _, chat := range []string{cfg.JID, "2@g.us"} {
				conversations = append(conversations, &waHistorySync.Conversation{ID: proto.String(chat), Messages: []*waHistorySync.HistorySyncMsg{{Message: web}}})
			}
			b.handle(&events.HistorySync{Data: &waHistorySync.HistorySync{Conversations: conversations}})
			calls++
			return nil
		})
		if inline {
			if err == nil || calls != 0 {
				t.Fatal("silent loss", err, calls)
			}
		} else if err == nil && calls == 1 {
			var count int
			var chat, body string
			if err := b.store.db.QueryRow("select count(*),chat_jid,text from events where source='history' and kind='message'").Scan(&count, &chat, &body); err != nil || count != 1 || chat != cfg.JID || body != "доставка воды" || b.filter.Dropped() != 1 {
				t.Fatal(count, chat, body, err)
			}
		} else {
			t.Fatal("history not replayed", err, calls)
		}
	}
}

type blockedLookup struct {
	started chan struct{}
	release chan struct{}
}

func (g blockedLookup) GetJoinedGroups(context.Context) ([]*types.GroupInfo, error) {
	close(g.started)
	<-g.release
	a := &types.GroupInfo{}
	a.Name = "Дом"
	return []*types.GroupInfo{a, a}, nil
}
func TestFailedCaptureDuringLookupBlocksNextPair(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "session.db")
	j, err := openPendingHistory(p)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = j.beginAttempt("pair"); err != nil {
		t.Fatal(err)
	}
	if _, err = j.db.Exec("CREATE TRIGGER fail_capture BEFORE INSERT ON bridge_pending_history BEGIN SELECT RAISE(FAIL,'disk write failed'); END"); err != nil {
		t.Fatal(err)
	}
	lookup := blockedLookup{make(chan struct{}), make(chan struct{})}
	result := make(chan int, 1)
	go func() { _, c := resolveGroup(context.Background(), lookup, options{name: "Дом"}); result <- c }()
	<-lookup.started
	_, err = j.capture(historyNotice(&w.HistorySyncNotification{DirectPath: proto.String("/lost")}))
	close(lookup.release)
	selectorCode := <-result
	if selectorCode != 2 {
		t.Fatal(selectorCode)
	}
	if err == nil {
		t.Fatal("missing write failure")
	}
	if c := j.finishAttempt("pair", selectorCode, func() error { return writeJSON(filepath.Join(dir, "config.json"), config{}) }); c == 0 {
		t.Fatal(c)
	}
	j.db.Close()
	j, err = openPendingHistory(p)
	if err != nil {
		t.Fatal(err)
	}
	defer j.db.Close()
	if _, err = j.beginAttempt("pair"); err == nil {
		t.Fatal("ambiguous retry accepted without history")
	}
	if _, err = os.Stat(filepath.Join(dir, "config.json")); !os.IsNotExist(err) {
		t.Fatal(err)
	}
}
func TestInterruptedRunRetainsUnknownHistory(t *testing.T) {
	p := filepath.Join(t.TempDir(), "session.db")
	j, err := openPendingHistory(p)
	if err != nil {
		t.Fatal(err)
	}
	defer j.db.Close()
	if unknown, err := j.beginAttempt("run"); err != nil || unknown {
		t.Fatal(unknown, err)
	}
	// The process received a notification but terminated before the handler finished.
	broken := historyNotice(&w.HistorySyncNotification{InitialHistBootstrapInlinePayload: []byte("invalid compressed history")})
	used, err := j.capture(broken)
	if used || err != nil {
		t.Fatal(used, err)
	}
	b, _ := testBridge(t)
	b.client = &whatsmeow.Client{}
	if code := dispatch(b, broken, nil, 0, j); code != 1 {
		t.Fatal("download failure not reported", code)
	}
	if c := j.finishAttempt("run", 0, nil); c != 1 {
		t.Fatal(c)
	}
	j.db.Close()
	j, err = openPendingHistory(p)
	if err != nil {
		t.Fatal(err)
	}
	defer j.db.Close()
	if unknown, err := j.beginAttempt("run"); err != nil || !unknown {
		t.Fatal("missing history gap", unknown, err)
	}
	if c := j.finishAttempt("run", 0, nil); c != 0 {
		t.Fatal(c)
	}
	if unknown, err := j.beginAttempt("run"); err != nil || !unknown {
		t.Fatal("history gap erased", unknown, err)
	}
}
