package main

import (
	"bytes"
	"context"
	"errors"
	"go.mau.fi/whatsmeow"
	"go.mau.fi/whatsmeow/proto/waCommon"
	w "go.mau.fi/whatsmeow/proto/waE2E"
	"go.mau.fi/whatsmeow/proto/waHistorySync"
	"go.mau.fi/whatsmeow/proto/waWeb"
	"go.mau.fi/whatsmeow/types"
	"go.mau.fi/whatsmeow/types/events"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
	"strings"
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

func secretEditEnvelope(typ w.SecretEncryptedMessage_SecretEncType, target string) *w.Message {
	key := &waCommon.MessageKey{}
	if target != "" {
		key.ID = proto.String(target)
	}
	return &w.Message{SecretEncryptedMessage: &w.SecretEncryptedMessage{SecretEncType: typ.Enum(), TargetMessageKey: key, EncPayload: []byte("ciphertext"), EncIV: []byte("iv")}}
}

func secretEditEvent(t *testing.T, want Event, body *w.Message) Event {
	t.Helper()
	if want.Kind == "" {
		want.Kind = "message"
	}
	want.ChatJID = "1@g.us"
	want.SenderJID = "2@lid"
	want.SenderPN = "3@s.whatsapp.net"
	want.PushName = "Имя"
	want.MsgID = "id"
	want.SentAt = "1970-01-01T00:00:10Z"
	raw, err := protojson.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	want.RawJSON = string(raw)
	return want
}

func TestSecretEncryptedMessageEdit(t *testing.T) {
	for _, tc := range []struct {
		name      string
		body      *w.Message
		decrypted *w.Message
		text      string
	}{
		{"conversation", nil, &w.Message{Conversation: proto.String("new")}, "new"},
		{"caption", nil, &w.Message{ImageMessage: &w.ImageMessage{Caption: proto.String("new caption")}}, "new caption"},
		{"extended", nil, &w.Message{ExtendedTextMessage: &w.ExtendedTextMessage{Text: proto.String("new text")}}, "new text"},
		{"decrypted wrapper", nil, &w.Message{EphemeralMessage: &w.FutureProofMessage{Message: &w.Message{Conversation: proto.String("new")}}}, "new"},
		{"decrypted edit protocol", nil, &w.Message{ProtocolMessage: &w.ProtocolMessage{Type: w.ProtocolMessage_MESSAGE_EDIT.Enum(), Key: &waCommon.MessageKey{ID: proto.String("orig")}, EditedMessage: &w.Message{Conversation: proto.String("new")}}}, "new"},
		{"outer wrapper", &w.Message{EphemeralMessage: &w.FutureProofMessage{Message: secretEditEnvelope(w.SecretEncryptedMessage_MESSAGE_EDIT, "orig")}}, &w.Message{Conversation: proto.String("new")}, "new"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			body := tc.body
			if body == nil {
				body = secretEditEnvelope(w.SecretEncryptedMessage_MESSAGE_EDIT, "orig")
			}
			m := msg(body)
			calls := 0
			decrypt := func(evt *events.Message) (*w.Message, error) {
				calls++
				if evt.Message.GetSecretEncryptedMessage() == nil {
					t.Fatal("decrypter received no secret envelope")
				}
				return tc.decrypted, nil
			}
			got, ok := messageEvent(m, "live", decrypt)
			want := secretEditEvent(t, Event{Kind: "edit", TargetID: "orig", Text: tc.text, Source: "live"}, body)
			if !ok || got != want || calls != 1 {
				t.Fatalf("got %+v want %+v calls=%d", got, want, calls)
			}
		})
	}
}

func TestSecretEncryptedMessageEditDecryptFailure(t *testing.T) {
	for _, tc := range []struct {
		name string
		msg  *w.Message
		err  error
	}{
		{"error", nil, errors.New("decrypt failed")},
		{"nil message", nil, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			body := secretEditEnvelope(w.SecretEncryptedMessage_MESSAGE_EDIT, "orig")
			m := msg(body)
			var logs bytes.Buffer
			orig := bridgeLog.Writer()
			bridgeLog.SetOutput(&logs)
			defer bridgeLog.SetOutput(orig)
			decrypt := func(*events.Message) (*w.Message, error) { return tc.msg, tc.err }
			got, ok := messageEvent(m, "live", decrypt)
			want := secretEditEvent(t, Event{Source: "live", MsgType: "other"}, body)
			if !ok || got != want {
				t.Fatalf("got %+v want %+v", got, want)
			}
			if logs.String() != "[bridge] secret message edit decrypt failed\n" {
				t.Fatalf("unsafe log %q", logs.String())
			}
		})
	}
}

func TestSecretEncryptedMessageEditWithoutDecrypterOrTarget(t *testing.T) {
	for _, tc := range []struct {
		name string
		body *w.Message
	}{
		{"nil decrypter", secretEditEnvelope(w.SecretEncryptedMessage_MESSAGE_EDIT, "orig")},
		{"empty target", secretEditEnvelope(w.SecretEncryptedMessage_MESSAGE_EDIT, "")},
		{"missing key", &w.Message{SecretEncryptedMessage: &w.SecretEncryptedMessage{SecretEncType: w.SecretEncryptedMessage_MESSAGE_EDIT.Enum()}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := msg(tc.body)
			calls := 0
			var decrypt secretDecrypter
			if tc.name != "nil decrypter" {
				decrypt = func(*events.Message) (*w.Message, error) {
					calls++
					return &w.Message{Conversation: proto.String("new")}, nil
				}
			}
			got, ok := messageEvent(m, "live", decrypt)
			want := secretEditEvent(t, Event{Source: "live", MsgType: "other"}, tc.body)
			if !ok || got != want || calls != 0 {
				t.Fatalf("got %+v want %+v calls=%d", got, want, calls)
			}
		})
	}
}

func TestSecretEncryptedMessageUnsupportedTypes(t *testing.T) {
	for _, typ := range []w.SecretEncryptedMessage_SecretEncType{
		w.SecretEncryptedMessage_UNKNOWN,
		w.SecretEncryptedMessage_EVENT_EDIT,
		w.SecretEncryptedMessage_POLL_EDIT,
		w.SecretEncryptedMessage_POLL_ADD_OPTION,
		w.SecretEncryptedMessage_MESSAGE_SCHEDULE,
	} {
		t.Run(typ.String(), func(t *testing.T) {
			body := secretEditEnvelope(typ, "orig")
			m := msg(body)
			calls := 0
			decrypt := func(*events.Message) (*w.Message, error) {
				calls++
				return &w.Message{Conversation: proto.String("new")}, nil
			}
			got, ok := messageEvent(m, "live", decrypt)
			want := secretEditEvent(t, Event{Source: "live", MsgType: "other"}, body)
			if !ok || got != want || calls != 0 {
				t.Fatalf("got %+v want %+v calls=%d", got, want, calls)
			}
		})
	}
}

func TestHistorySecretEncryptedMessageEdit(t *testing.T) {
	body := secretEditEnvelope(w.SecretEncryptedMessage_MESSAGE_EDIT, "orig")
	web := &waWeb.WebMessageInfo{Participant: proto.String("2@lid"), Key: &waCommon.MessageKey{ID: proto.String("id")}, MessageTimestamp: proto.Uint64(10), Message: body}
	conv := &waHistorySync.Conversation{ID: proto.String("1@g.us"), Messages: []*waHistorySync.HistorySyncMsg{{Message: web}}}
	calls := 0
	decrypt := func(evt *events.Message) (*w.Message, error) {
		calls++
		if evt.Message.GetSecretEncryptedMessage() == nil {
			t.Fatal("decrypter received no secret envelope")
		}
		return &w.Message{Conversation: proto.String("new")}, nil
	}
	got := historyEvents(context.Background(), &whatsmeow.Client{}, conv, "1@g.us", decrypt)
	if len(got) != 1 || got[0].Kind != "edit" || got[0].TargetID != "orig" || got[0].Text != "new" || got[0].MsgType != "" || got[0].Source != "history" || calls != 1 {
		t.Fatalf("got %+v calls=%d", got, calls)
	}
	if !strings.Contains(got[0].RawJSON, `"secretEncType":"MESSAGE_EDIT"`) {
		t.Fatal(got[0].RawJSON)
	}
}
