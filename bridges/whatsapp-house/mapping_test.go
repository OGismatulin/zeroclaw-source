package main

import (
	"go.mau.fi/whatsmeow"
	"go.mau.fi/whatsmeow/proto/waCommon"
	w "go.mau.fi/whatsmeow/proto/waE2E"
	"go.mau.fi/whatsmeow/proto/waHistorySync"
	"go.mau.fi/whatsmeow/proto/waWeb"
	"go.mau.fi/whatsmeow/types"
	"go.mau.fi/whatsmeow/types/events"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
	"testing"
	"time"
)

func msg(body *w.Message) *events.Message {
	return &events.Message{Info: types.MessageInfo{MessageSource: types.MessageSource{Chat: types.NewJID("1", "g.us"), Sender: types.NewJID("2", "lid"), SenderAlt: types.NewJID("3", "s.whatsapp.net")}, ID: "id", PushName: "Имя", Timestamp: time.Unix(10, 0)}, Message: body}
}
func TestMessageMapping(t *testing.T) {
	str := proto.String
	key := &waCommon.MessageKey{ID: str("orig")}
	poll := &w.PollCreationMessage{Name: str("Q"), Options: []*w.PollCreationMessage_Option{{OptionName: str("A")}}}
	for _, tc := range []struct {
		name string
		body *w.Message
		want Event
		once bool
	}{
		{"text", &w.Message{Conversation: str("abc")}, Event{MsgType: "text", Text: "abc"}, false},
		{"quoted", &w.Message{ExtendedTextMessage: &w.ExtendedTextMessage{Text: str("reply"), ContextInfo: &w.ContextInfo{StanzaID: str("orig")}}}, Event{MsgType: "text", Text: "reply", QuotedID: "orig"}, false},
		{"voice", &w.Message{AudioMessage: &w.AudioMessage{PTT: proto.Bool(true), Seconds: proto.Uint32(8)}}, Event{MsgType: "voice", MediaStatus: "pending", MediaSecs: 8}, false},
		{"audio", &w.Message{AudioMessage: &w.AudioMessage{}}, Event{MsgType: "audio", MediaStatus: "pending"}, false},
		{"image", &w.Message{ImageMessage: &w.ImageMessage{Caption: str("pic"), Mimetype: str("image/jpeg"), FileLength: proto.Uint64(123)}}, Event{MsgType: "image", Text: "pic", MediaStatus: "pending", MediaMime: "image/jpeg", MediaBytes: 123}, false},
		{"video", &w.Message{VideoMessage: &w.VideoMessage{Caption: str("clip")}}, Event{MsgType: "video", Text: "clip", MediaStatus: "pending"}, false},
		{"document", &w.Message{DocumentMessage: &w.DocumentMessage{FileName: str("abc.pdf")}}, Event{MsgType: "document", Text: "abc.pdf", MediaStatus: "pending"}, false},
		{"sticker", &w.Message{StickerMessage: &w.StickerMessage{}}, Event{MsgType: "sticker"}, false},
		{"location", &w.Message{LocationMessage: &w.LocationMessage{Name: str("place")}}, Event{MsgType: "location", Text: "place"}, false},
		{"contact", &w.Message{ContactMessage: &w.ContactMessage{DisplayName: str("А"), Vcard: str("TEL:123")}}, Event{MsgType: "contact", Text: "А"}, false},
		{"poll", &w.Message{PollCreationMessage: poll}, Event{MsgType: "poll", Text: "Q\nA"}, false},
		{"reaction", &w.Message{ReactionMessage: &w.ReactionMessage{Key: key, Text: str("👍")}}, Event{Kind: "reaction", TargetID: "orig", Text: "👍"}, false},
		{"vote", &w.Message{PollUpdateMessage: &w.PollUpdateMessage{PollCreationMessageKey: key}}, Event{Kind: "poll_vote", TargetID: "orig"}, false},
		{"revoke", &w.Message{ProtocolMessage: &w.ProtocolMessage{Type: w.ProtocolMessage_REVOKE.Enum(), Key: key}}, Event{Kind: "revoke", TargetID: "orig"}, false},
		{"edit", &w.Message{ProtocolMessage: &w.ProtocolMessage{Type: w.ProtocolMessage_MESSAGE_EDIT.Enum(), Key: key, EditedMessage: &w.Message{Conversation: str("new")}}}, Event{Kind: "edit", TargetID: "orig", Text: "new"}, false},
		{"image_flag", &w.Message{ImageMessage: &w.ImageMessage{ViewOnce: proto.Bool(true)}}, Event{MsgType: "image", MediaStatus: "view_once"}, false},
		{"video_flag", &w.Message{VideoMessage: &w.VideoMessage{ViewOnce: proto.Bool(true)}}, Event{MsgType: "video", MediaStatus: "view_once"}, false},
		{"audio_flag", &w.Message{AudioMessage: &w.AudioMessage{ViewOnce: proto.Bool(true)}}, Event{MsgType: "audio", MediaStatus: "view_once"}, false},
		{"ptv", &w.Message{PtvMessage: &w.VideoMessage{Seconds: proto.Uint32(14), Mimetype: str("video/mp4")}}, Event{MsgType: "video", MediaSecs: 14, MediaMime: "video/mp4", MediaStatus: "pending"}, false},
		{"ptv_flag", &w.Message{PtvMessage: &w.VideoMessage{ViewOnce: proto.Bool(true)}}, Event{MsgType: "video", MediaStatus: "view_once"}, false},
		{"once", &w.Message{ImageMessage: &w.ImageMessage{}}, Event{MsgType: "image", MediaStatus: "view_once"}, true},
		{"other", &w.Message{Call: &w.Call{}}, Event{MsgType: "other"}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := msg(tc.body)
			m.IsViewOnce = tc.once
			got, ok := MessageEvent(m, "live")
			want := tc.want
			if want.Kind == "" {
				want.Kind = "message"
			}
			want.ChatJID = "1@g.us"
			want.SenderJID = "2@lid"
			want.SenderPN = "3@s.whatsapp.net"
			want.PushName = "Имя"
			want.MsgID = "id"
			want.SentAt = "1970-01-01T00:00:10Z"
			want.Source = "live"
			raw, _ := protojson.Marshal(tc.body)
			want.RawJSON = string(raw)
			if !ok || got != want {
				t.Fatalf("got %+v want %+v", got, want)
			}
		})
	}
	if _, ok := MessageEvent(msg(&w.Message{ProtocolMessage: &w.ProtocolMessage{Type: w.ProtocolMessage_HISTORY_SYNC_NOTIFICATION.Enum()}}), "live"); ok {
		t.Fatal("service message")
	}
}
func TestHistoryMessageSenderMatchesLive(t *testing.T) {
	live := msg(&w.Message{Conversation: proto.String("привет")})
	web := &waWeb.WebMessageInfo{Participant: proto.String(live.Info.Sender.String()), Key: &waCommon.MessageKey{ID: &live.Info.ID}, MessageTimestamp: proto.Uint64(10), Message: live.Message}
	conv := &waHistorySync.Conversation{ID: proto.String("1@g.us"), Messages: []*waHistorySync.HistorySyncMsg{{Message: web}}}
	cli := &whatsmeow.Client{}
	got := HistoryEvents(cli, conv, "1@g.us")
	l, _ := MessageEvent(live, "live")
	if len(got) != 1 || got[0].SenderJID != l.SenderJID || got[0].MsgID != l.MsgID || got[0].SentAt != l.SentAt || got[0].Source != "history" || got[0].SenderPN != "" {
		t.Fatal(got)
	}
	if len(HistoryEvents(cli, conv, "9@g.us")) != 0 {
		t.Fatal("foreign history")
	}
	web.Message = &w.Message{ProtocolMessage: &w.ProtocolMessage{Type: w.ProtocolMessage_MESSAGE_EDIT.Enum(), Key: &waCommon.MessageKey{ID: proto.String("orig")}, EditedMessage: &w.Message{Conversation: proto.String("new")}}}
	got = HistoryEvents(cli, conv, "1@g.us")
	if len(got) != 1 || got[0].MsgID != "id" || got[0].Kind != "edit" || got[0].TargetID != "orig" || got[0].Text != "new" {
		t.Fatal(got)
	}
}
