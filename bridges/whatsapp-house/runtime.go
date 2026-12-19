package main

import (
	"context"
	"encoding/json"
	"errors"
	"go.mau.fi/whatsmeow"
	"go.mau.fi/whatsmeow/proto/waHistorySync"
	"go.mau.fi/whatsmeow/types"
	"go.mau.fi/whatsmeow/types/events"

	"os"
	"sync"
	"syscall"
	"time"
)

type bridge struct {
	ctx    context.Context
	dir    string
	store  *Store
	client *whatsmeow.Client
	dl     Downloader
	filter Filter
	max    int64
	mu     sync.Mutex
	status Status
	jobs   sync.WaitGroup
	active map[string]bool
	slots  chan struct{}
	failed chan struct{}
}

func newBridge(ctx context.Context, dir string, s *Store, c *whatsmeow.Client, dl Downloader, jid, name string, max int64) *bridge {
	return &bridge{ctx: ctx, dir: dir, store: s, client: c, dl: dl, filter: Filter{Group: jid}, max: max, status: Status{PID: os.Getpid(), Version: version, GroupName: name, State: "connecting"}, active: map[string]bool{}, slots: make(chan struct{}, 3), failed: make(chan struct{}, 1)}
}
func stamp() string { return time.Now().UTC().Format(time.RFC3339Nano) }
func (b *bridge) fail() {
	bridgeLog.Print("storage operation failed")
	select {
	case b.failed <- struct{}{}:
	default:
	}
}
func (b *bridge) heartbeat() {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.status.OtherChatDropped = b.filter.Dropped()
	b.status.HeartbeatAt = stamp()
	if WriteStatus(b.dir, b.status) != nil {
		b.fail()
	}
}
func (b *bridge) append(e Event) bool {
	now := time.Now()
	if b.store.Append(e, now) != nil {
		b.fail()
		return false
	}
	b.mu.Lock()
	b.status.LastEventAt = now.UTC().Format(time.RFC3339Nano)
	b.status.EventsWritten++
	b.mu.Unlock()
	return true
}
func (b *bridge) queue(e Event) {
	b.mu.Lock()
	if b.active[e.MsgID] {
		b.mu.Unlock()
		return
	}
	b.active[e.MsgID] = true
	b.status.MediaPending++
	b.mu.Unlock()
	b.jobs.Add(1)
	go func() {
		defer b.jobs.Done()
		defer func() { b.mu.Lock(); delete(b.active, e.MsgID); b.status.MediaPending--; b.mu.Unlock() }()
		select {
		case b.slots <- struct{}{}:
		case <-b.ctx.Done():
			return
		}
		defer func() { <-b.slots }()
		out := DownloadMedia(b.ctx, b.dl, e, b.dir, b.max, func() uint64 {
			var fs syscall.Statfs_t
			if syscall.Statfs(b.dir, &fs) != nil {
				return 0
			}
			return uint64(fs.Bavail) * uint64(fs.Bsize)
		})
		if b.ctx.Err() == nil {
			b.append(out)
		}
	}()
}
func (b *bridge) record(e Event) {
	if b.append(e) && e.MediaStatus == "pending" {
		b.queue(e)
	}
}
func (b *bridge) resume() error {
	rows, err := b.store.db.Query(`select m.chat_jid,m.msg_id,m.sent_at,m.media_mime,m.media_bytes,m.source,m.raw_json from events m where m.kind='message' and m.chat_jid=? and m.media_status='pending' and not exists(select 1 from events r where r.kind='media' and r.target_id=m.msg_id and r.chat_jid=m.chat_jid) group by m.chat_jid,m.msg_id`, b.filter.Group)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var e Event
		if err = rows.Scan(&e.ChatJID, &e.MsgID, &e.SentAt, &e.MediaMime, &e.MediaBytes, &e.Source, &e.RawJSON); err != nil {
			return err
		}
		b.queue(e)
	}
	return rows.Err()
}
func (b *bridge) conn(kind string, detail any) {
	raw, _ := json.Marshal(detail)
	b.append(Event{Kind: "conn", ChatJID: "", MsgType: kind, Text: kind, SentAt: stamp(), Source: "live", RawJSON: string(raw)})
	b.mu.Lock()
	switch kind {
	case "connected":
		b.status.ConnectedSince = stamp()
		b.status.State = kind
	case "disconnected", "logged_out", "stream_replaced":
		b.status.ConnectedSince = ""
		b.status.State = kind
	}
	b.mu.Unlock()
	b.heartbeat()
}
func (b *bridge) members() error {
	jid, err := types.ParseJID(b.filter.Group)
	if err != nil {
		return err
	}
	g, err := b.client.GetGroupInfo(b.ctx, jid)
	if err != nil {
		return err
	}
	members := make([]map[string]string, 0, len(g.Participants))
	for _, p := range g.Participants {
		members = append(members, map[string]string{"member_jid": p.JID.String(), "phone": p.PhoneNumber.String(), "name": p.DisplayName})
	}
	raw, err := json.Marshal(members)
	if err != nil {
		return err
	}
	if !b.append(Event{Kind: "members", ChatJID: b.filter.Group, Source: "live", SentAt: stamp(), RawJSON: string(raw)}) {
		return errors.New("snapshot write failed")
	}
	return nil
}
func (b *bridge) secretDecrypter() secretDecrypter {
	return clientDecrypter(b.ctx, b.client)
}

type undecryptableDetails struct {
	IsUnavailable   bool   `json:"is_unavailable"`
	UnavailableType string `json:"unavailable_type"`
	DecryptFailMode string `json:"decrypt_fail_mode"`
}

func undecryptableEvent(e *events.UndecryptableMessage) Event {
	class := "decrypt_failed"
	switch {
	case e.UnavailableType == events.UnavailableTypeViewOnce:
		class = "view_once"
	case e.UnavailableType == events.UnavailableTypeSenderDrop:
		class = "sender_drop"
	case e.IsUnavailable:
		class = "unavailable"
	case e.DecryptFailMode == events.DecryptFailHide:
		class = "hidden"
	}
	raw, _ := json.Marshal(undecryptableDetails{IsUnavailable: e.IsUnavailable, UnavailableType: string(e.UnavailableType), DecryptFailMode: string(e.DecryptFailMode)})
	return Event{Kind: "undecryptable", ChatJID: e.Info.Chat.String(), MsgID: e.Info.ID, SentAt: e.Info.Timestamp.UTC().Format(time.RFC3339), SenderJID: e.Info.Sender.String(), Source: "live", MsgType: class, RawJSON: string(raw)}
}
func (b *bridge) history(h *waHistorySync.HistorySync) {
	for _, c := range h.GetConversations() {
		if !b.filter.Accept(c.GetID()) {
			continue
		}
		for _, e := range historyEvents(b.ctx, b.client, c, b.filter.Group, b.secretDecrypter()) {
			b.record(e)
		}
	}
	b.conn("history_sync_done", map[string]string{"at": stamp()})
}
func (b *bridge) handle(event any) (history bool, exit int) {
	switch e := event.(type) {
	case *events.Message:
		if n := e.Message.GetProtocolMessage().GetHistorySyncNotification(); e.Info.IsFromMe && n != nil {
			h, err := b.client.DownloadHistorySync(b.ctx, n, true)
			if err != nil {
				bridgeLog.Print("history download failed")
				return true, 1
			}
			b.history(h)
			return true, 0
		}
		if !b.filter.Accept(e.Info.Chat.String()) {
			return false, 0
		}
		if v, ok := messageEvent(e, "live", b.secretDecrypter()); ok {
			b.record(v)
		}
	case *events.UndecryptableMessage:
		if !b.filter.Accept(e.Info.Chat.String()) {
			return false, 0
		}
		b.append(undecryptableEvent(e))
	case *events.HistorySync:
		b.history(e.Data)
		return true, 0
	case *events.Connected:
		b.conn("connected", nil)
		if b.members() != nil {
			bridgeLog.Print("member snapshot unavailable")
		}
		if b.resume() != nil {
			b.fail()
		}
	case *events.Disconnected:
		b.conn("disconnected", nil)
	case *events.LoggedOut:
		b.conn("logged_out", nil)
		return false, 10
	case *events.StreamReplaced:
		b.conn("stream_replaced", nil)
		return false, 12
	case *events.KeepAliveTimeout:
		b.conn("keepalive_timeout", nil)
	case *events.TemporaryBan:
		b.conn("temporary_ban", map[string]any{"code": e.Code, "duration": e.Expire.String()})
	case *events.ConnectFailure:
		b.conn("connect_failure", map[string]any{"reason": e.Reason})
	}
	return false, 0
}
