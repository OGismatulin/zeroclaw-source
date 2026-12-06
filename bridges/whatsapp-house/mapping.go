package main

import (
	"context"
	"go.mau.fi/whatsmeow"
	w "go.mau.fi/whatsmeow/proto/waE2E"
	"go.mau.fi/whatsmeow/proto/waHistorySync"
	"go.mau.fi/whatsmeow/types"
	"go.mau.fi/whatsmeow/types/events"
	"google.golang.org/protobuf/encoding/protojson"
	"strings"
	"time"
)

type secretDecrypter func(*events.Message) (*w.Message, error)

func clientDecrypter(ctx context.Context, cli *whatsmeow.Client) secretDecrypter {
	if cli == nil || cli.Store == nil {
		return nil
	}
	return func(m *events.Message) (*w.Message, error) {
		return cli.DecryptSecretEncryptedMessage(ctx, m)
	}
}

type mediaMetadata interface {
	GetMimetype() string
	GetFileLength() uint64
	GetContextInfo() *w.ContextInfo
}

func (e *Event) media(kind, caption string, secs uint32, m mediaMetadata) {
	e.MsgType = kind
	e.Text = caption
	e.MediaStatus = "pending"
	if media, ok := m.(interface{ GetViewOnce() bool }); ok && media.GetViewOnce() {
		e.MediaStatus = "view_once"
	}
	e.MediaMime = m.GetMimetype()
	e.MediaBytes = int64(m.GetFileLength())
	e.MediaSecs = int64(secs)
	e.QuotedID = m.GetContextInfo().GetStanzaID()
}
func pollBody(b *w.Message) *w.PollCreationMessage {
	for _, p := range []*w.PollCreationMessage{b.GetPollCreationMessage(), b.GetPollCreationMessageV2(), b.GetPollCreationMessageV3(), b.GetPollCreationMessageV5(), b.GetPollCreationMessageV6()} {
		if p != nil {
			return p
		}
	}
	if inner := b.GetPollCreationMessageV4().GetMessage(); inner != nil {
		return pollBody(inner)
	}
	return nil
}
func (e *Event) mapBody(b *w.Message) {
	switch {
	case b.Conversation != nil:
		e.MsgType = "text"
		e.Text = b.GetConversation()
	case b.ExtendedTextMessage != nil:
		m := b.ExtendedTextMessage
		e.MsgType = "text"
		e.Text = m.GetText()
		e.QuotedID = m.GetContextInfo().GetStanzaID()
	case b.AudioMessage != nil:
		m := b.AudioMessage
		kind := "audio"
		if m.GetPTT() {
			kind = "voice"
		}
		e.media(kind, "", m.GetSeconds(), m)
	case b.ImageMessage != nil:
		m := b.ImageMessage
		e.media("image", m.GetCaption(), 0, m)
	case b.VideoMessage != nil || b.PtvMessage != nil:
		m := b.VideoMessage
		if m == nil {
			m = b.PtvMessage
		}
		e.media("video", m.GetCaption(), m.GetSeconds(), m)
	case b.DocumentMessage != nil:
		m := b.DocumentMessage
		caption := m.GetCaption()
		if caption == "" {
			caption = m.GetFileName()
		}
		e.media("document", caption, 0, m)
	case b.StickerMessage != nil:
		e.MsgType = "sticker"
	case b.LocationMessage != nil:
		e.MsgType = "location"
		e.Text = b.LocationMessage.GetName()
	case b.ContactMessage != nil:
		e.MsgType = "contact"
		e.Text = b.ContactMessage.GetDisplayName()
	case b.ReactionMessage != nil:
		m := b.ReactionMessage
		e.Kind = "reaction"
		e.TargetID = m.GetKey().GetID()
		e.Text = m.GetText()
	case b.PollUpdateMessage != nil:
		e.Kind = "poll_vote"
		e.TargetID = b.PollUpdateMessage.GetPollCreationMessageKey().GetID()
	default:
		if poll := pollBody(b); poll != nil {
			lines := []string{poll.GetName()}
			for _, opt := range poll.GetOptions() {
				lines = append(lines, opt.GetOptionName())
			}
			e.MsgType = "poll"
			e.Text = strings.Join(lines, "\n")
		} else {
			e.MsgType = "other"
		}
	}
}
func MessageEvent(m *events.Message, source string) (Event, bool) {
	return messageEvent(m, source, nil)
}
func messageEvent(m *events.Message, source string, decrypt secretDecrypter) (Event, bool) {
	if m == nil || m.Message == nil {
		return Event{}, false
	}
	original := m.SourceWebMsg.GetMessage()
	if original == nil {
		original = m.RawMessage
	}
	if original == nil {
		original = m.Message
	}
	normalized := events.Message{RawMessage: original}
	normalized.UnwrapRaw()
	body := normalized.Message
	if body == nil {
		return Event{}, false
	}
	raw, err := protojson.Marshal(original)
	if err != nil {
		return Event{}, false
	}
	e := Event{Kind: "message", ChatJID: m.Info.Chat.String(), MsgID: m.Info.ID, SentAt: m.Info.Timestamp.UTC().Format(time.RFC3339), SenderJID: m.Info.Sender.String(), PushName: m.Info.PushName, FromMe: m.Info.IsFromMe, Source: source, RawJSON: string(raw)}
	for _, j := range []types.JID{m.Info.Sender, m.Info.SenderAlt} {
		if j.Server == types.DefaultUserServer {
			e.SenderPN = j.ToNonAD().String()
			break
		}
	}
	if id := m.SourceWebMsg.GetKey().GetID(); id != "" {
		e.MsgID = id
	}
	if p := body.GetProtocolMessage(); p != nil {
		e.TargetID = p.GetKey().GetID()
		switch p.GetType() {
		case w.ProtocolMessage_REVOKE:
			if p.Type == nil || e.TargetID == "" {
				return Event{}, false
			}
			e.Kind = "revoke"
		case w.ProtocolMessage_MESSAGE_EDIT:
			e.Kind = "edit"
			if edited := p.GetEditedMessage(); edited != nil {
				var edit Event
				edit.mapBody(edited)
				e.Text = edit.Text
			}
		default:
			return Event{}, false
		}
		return e, true
	}
	if secret := body.GetSecretEncryptedMessage(); secret != nil {
		targetID := secret.GetTargetMessageKey().GetID()
		if secret.GetSecretEncType() == w.SecretEncryptedMessage_MESSAGE_EDIT && targetID != "" && decrypt != nil {
			evt := *m
			evt.Message = body
			decrypted, err := decrypt(&evt)
			if err == nil && decrypted != nil {
				inner := events.Message{RawMessage: decrypted}
				inner.UnwrapRaw()
				innerBody := inner.Message
				if innerBody == nil {
					innerBody = decrypted
				}
				if p := innerBody.GetProtocolMessage(); p != nil && p.GetType() == w.ProtocolMessage_MESSAGE_EDIT && p.GetEditedMessage() != nil {
					innerBody = p.GetEditedMessage()
				}
				var edit Event
				edit.mapBody(innerBody)
				e.Kind = "edit"
				e.TargetID = targetID
				e.Text = edit.Text
				e.MsgType = ""
				return e, true
			}
			bridgeLog.Print("secret message edit decrypt failed")
		}
		e.Kind = "message"
		e.MsgType = "other"
		e.TargetID = ""
		e.Text = ""
		return e, true
	}
	e.mapBody(body)
	if m.IsEdit || normalized.IsEdit {
		e.Kind = "edit"
		e.TargetID = m.Info.ID
		e.MsgType = ""
	}
	if m.IsViewOnce || normalized.IsViewOnce {
		e.MediaStatus = "view_once"
	}
	return e, true
}
func HistoryEvents(cli *whatsmeow.Client, conv *waHistorySync.Conversation, group string) []Event {
	return historyEvents(context.Background(), cli, conv, group, clientDecrypter(context.Background(), cli))
}
func historyEvents(ctx context.Context, cli *whatsmeow.Client, conv *waHistorySync.Conversation, group string, decrypt secretDecrypter) []Event {
	if group == "" || conv.GetID() != group {
		return nil
	}
	jid, err := types.ParseJID(group)
	if err != nil {
		return nil
	}
	var result []Event
	for _, item := range conv.GetMessages() {
		web := item.GetMessage()
		if web.GetMessage() == nil {
			continue
		}
		m, err := cli.ParseWebMessage(jid, web)
		if err != nil {
			continue
		}
		if e, ok := messageEvent(m, "history", decrypt); ok {
			result = append(result, e)
		}
	}
	return result
}
