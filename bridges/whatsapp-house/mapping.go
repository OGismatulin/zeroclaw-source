package main

import (
	"context"
	"go.mau.fi/whatsmeow"
	w "go.mau.fi/whatsmeow/proto/waE2E"
	"go.mau.fi/whatsmeow/proto/waHistorySync"
	"go.mau.fi/whatsmeow/proto/waWeb"
	"go.mau.fi/whatsmeow/types"
	"go.mau.fi/whatsmeow/types/events"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
	"strings"
	"time"
	"unicode/utf8"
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

func baseMessageEvent(m *events.Message, source string) Event {
	e := Event{Kind: "message", ChatJID: m.Info.Chat.String(), MsgID: m.Info.ID, SentAt: m.Info.Timestamp.UTC().Format(time.RFC3339), SenderJID: m.Info.Sender.String(), PushName: m.Info.PushName, FromMe: m.Info.IsFromMe, Source: source}
	for _, j := range []types.JID{m.Info.Sender, m.Info.SenderAlt} {
		if j.Server == types.DefaultUserServer {
			e.SenderPN = j.ToNonAD().String()
			break
		}
	}
	if id := m.SourceWebMsg.GetKey().GetID(); id != "" {
		e.MsgID = id
	}
	return e
}

func parseFailedEvent(m *events.Message, source string) Event {
	e := Event{Kind: "undecryptable", MsgType: "parse_failed", Source: source}
	if m == nil {
		sanitizeEvent(&e)
		return e
	}
	e.ChatJID = m.Info.Chat.String()
	e.MsgID = m.Info.ID
	e.SentAt = m.Info.Timestamp.UTC().Format(time.RFC3339)
	e.SenderJID = m.Info.Sender.String()
	if id := m.SourceWebMsg.GetKey().GetID(); id != "" {
		e.MsgID = id
	}
	sanitizeEvent(&e)
	return e
}

func parseFailedEventWithRaw(m *events.Message, source string, original, body *w.Message) Event {
	e := parseFailedEvent(m, source)
	if raw, ok := strictRaw(original, body); ok {
		e.RawJSON = raw
	} else {
		e.RawJSON = sanitizedRaw(original, body)
	}
	return e
}

func validEditTarget(target string) bool {
	return strings.TrimSpace(target) != "" && utf8.ValidString(target)
}

func editText(m *w.Message) (string, bool) {
	if m == nil {
		return "", false
	}
	unwrapped := normalizedMessage(m).Message
	if unwrapped == nil {
		return "", false
	}
	var text string
	switch {
	case unwrapped.Conversation != nil:
		text = unwrapped.GetConversation()
	case unwrapped.ExtendedTextMessage != nil:
		text = unwrapped.ExtendedTextMessage.GetText()
	case unwrapped.ImageMessage != nil:
		text = unwrapped.ImageMessage.GetCaption()
	case unwrapped.VideoMessage != nil:
		text = unwrapped.VideoMessage.GetCaption()
	case unwrapped.PtvMessage != nil:
		text = unwrapped.PtvMessage.GetCaption()
	case unwrapped.DocumentMessage != nil:
		text = unwrapped.DocumentMessage.GetCaption()
	default:
		return "", false
	}
	if strings.TrimSpace(text) == "" || !utf8.ValidString(text) {
		return "", false
	}
	return text, true
}

func normalizedMessage(raw *w.Message) events.Message {
	if clone, ok := proto.Clone(raw).(*w.Message); ok {
		raw = clone
	}
	normalized := events.Message{RawMessage: raw}
	normalized.UnwrapRaw()
	return normalized
}

func strictRaw(original, body *w.Message) (string, bool) {
	if original != nil {
		if raw, err := protojson.Marshal(original); err == nil {
			return string(raw), true
		}
	}
	if body != nil && body != original {
		if raw, err := protojson.Marshal(body); err == nil {
			return string(raw), true
		}
	}
	return "", false
}

func sanitizeProto(m protoreflect.Message) {
	m.Range(func(fd protoreflect.FieldDescriptor, v protoreflect.Value) bool {
		switch {
		case fd.IsMap():
			mp := v.Map()
			var updates []struct {
				k protoreflect.MapKey
				v protoreflect.Value
			}
			mp.Range(func(k protoreflect.MapKey, mv protoreflect.Value) bool {
				if fd.MapKey().Kind() == protoreflect.StringKind && !utf8.ValidString(k.String()) {
					return true
				}
				if fd.MapValue().Kind() == protoreflect.StringKind {
					s := mv.String()
					if !utf8.ValidString(s) {
						updates = append(updates, struct {
							k protoreflect.MapKey
							v protoreflect.Value
						}{k, protoreflect.ValueOfString(strings.ToValidUTF8(s, "\uFFFD"))})
					}
				} else if fd.MapValue().Message() != nil {
					sanitizeProto(mv.Message())
				}
				return true
			})
			for _, u := range updates {
				mp.Set(u.k, u.v)
			}
		case fd.IsList():
			list := v.List()
			for i := 0; i < list.Len(); i++ {
				if fd.Kind() == protoreflect.StringKind {
					s := list.Get(i).String()
					if !utf8.ValidString(s) {
						list.Set(i, protoreflect.ValueOfString(strings.ToValidUTF8(s, "\uFFFD")))
					}
				} else if fd.Message() != nil {
					sanitizeProto(list.Get(i).Message())
				}
			}
		default:
			if fd.Kind() == protoreflect.StringKind {
				s := v.String()
				if !utf8.ValidString(s) {
					m.Set(fd, protoreflect.ValueOfString(strings.ToValidUTF8(s, "\uFFFD")))
				}
			} else if fd.Message() != nil {
				sanitizeProto(v.Message())
			}
		}
		return true
	})
}

func sanitizedRaw(original, body *w.Message) string {
	seen := map[*w.Message]bool{}
	for _, source := range []*w.Message{original, body} {
		if source == nil || seen[source] {
			continue
		}
		seen[source] = true
		clone, ok := proto.Clone(source).(*w.Message)
		if !ok {
			continue
		}
		sanitizeProto(clone.ProtoReflect())
		if raw, err := protojson.Marshal(clone); err == nil {
			return string(raw)
		}
	}
	return ""
}

func sanitizeText(s string) string {
	if utf8.ValidString(s) {
		return s
	}
	return strings.ToValidUTF8(s, "\uFFFD")
}

func sanitizeEvent(e *Event) {
	e.Kind = sanitizeText(e.Kind)
	e.ChatJID = sanitizeText(e.ChatJID)
	e.MsgID = sanitizeText(e.MsgID)
	e.TargetID = sanitizeText(e.TargetID)
	e.SentAt = sanitizeText(e.SentAt)
	e.SenderJID = sanitizeText(e.SenderJID)
	e.SenderPN = sanitizeText(e.SenderPN)
	e.PushName = sanitizeText(e.PushName)
	e.MsgType = sanitizeText(e.MsgType)
	e.Text = sanitizeText(e.Text)
	e.QuotedID = sanitizeText(e.QuotedID)
	e.MediaStatus = sanitizeText(e.MediaStatus)
	e.MediaPath = sanitizeText(e.MediaPath)
	e.MediaMime = sanitizeText(e.MediaMime)
	e.Source = sanitizeText(e.Source)
	e.RawJSON = sanitizeText(e.RawJSON)
}

func eventReadable(e Event) bool {
	if !utf8.ValidString(e.MsgType) || !utf8.ValidString(e.Kind) {
		return false
	}
	switch {
	case e.Kind == "edit":
		return e.TargetID != "" && utf8.ValidString(e.TargetID) && e.Text != "" && utf8.ValidString(e.Text)
	case e.Kind == "revoke":
		return e.TargetID != "" && utf8.ValidString(e.TargetID)
	case e.MsgType == "text":
		return e.Text != "" && utf8.ValidString(e.Text)
	case e.MsgType == "image" || e.MsgType == "video" || e.MsgType == "audio" || e.MsgType == "voice" || e.MsgType == "document":
		return (e.Text != "" && utf8.ValidString(e.Text)) || (e.MediaStatus != "" && utf8.ValidString(e.MediaMime))
	case e.MsgType == "reaction" || e.MsgType == "poll_vote":
		return e.TargetID != "" && utf8.ValidString(e.TargetID)
	case e.MsgType == "sticker" || e.MsgType == "location" || e.MsgType == "contact" || e.MsgType == "poll":
		return e.Text == "" || utf8.ValidString(e.Text)
	case e.MsgType != "" && e.MsgType != "other":
		return true
	default:
		return (e.Text != "" && utf8.ValidString(e.Text)) || (e.TargetID != "" && utf8.ValidString(e.TargetID)) || e.MediaStatus != ""
	}
}

func messageEvent(m *events.Message, source string, decrypt secretDecrypter) (Event, bool) {
	if m == nil {
		return Event{}, false
	}
	original := m.SourceWebMsg.GetMessage()
	if original == nil {
		original = m.RawMessage
	}
	if original == nil {
		original = m.Message
	}
	if original == nil {
		return Event{}, false
	}
	normalized := normalizedMessage(original)
	body := normalized.Message
	if body == nil {
		return Event{}, false
	}
	e := baseMessageEvent(m, source)
	if p := body.GetProtocolMessage(); p != nil {
		targetID := p.GetKey().GetID()
		switch p.GetType() {
		case w.ProtocolMessage_REVOKE:
			if p.Type == nil || targetID == "" {
				return Event{}, false
			}
			e.Kind = "revoke"
			e.TargetID = targetID
		case w.ProtocolMessage_MESSAGE_EDIT:
			edited := p.GetEditedMessage()
			text, contentOK := editText(edited)
			if !validEditTarget(targetID) || !contentOK {
				return parseFailedEventWithRaw(m, source, original, body), true
			}
			e.Kind = "edit"
			e.TargetID = targetID
			e.Text = text
		default:
			return Event{}, false
		}
		raw, ok := strictRaw(original, body)
		if !ok {
			if !eventReadable(e) {
				return parseFailedEventWithRaw(m, source, original, body), true
			}
			raw = sanitizedRaw(original, body)
		}
		e.RawJSON = raw
		sanitizeEvent(&e)
		return e, true
	}
	if secret := body.GetSecretEncryptedMessage(); secret != nil {
		targetID := secret.GetTargetMessageKey().GetID()
		if secret.GetSecretEncType() == w.SecretEncryptedMessage_MESSAGE_EDIT && validEditTarget(targetID) && decrypt != nil {
			evt := *m
			evt.Message = body
			decrypted, err := decrypt(&evt)
			if err == nil && decrypted != nil {
				inner := normalizedMessage(decrypted)
				innerBody := inner.Message
				if innerBody == nil {
					innerBody = decrypted
				}
				content := innerBody
				consistent := true
				if p := innerBody.GetProtocolMessage(); p != nil {
					if p.GetType() != w.ProtocolMessage_MESSAGE_EDIT || p.GetEditedMessage() == nil {
						consistent = false
					} else {
						innerTarget := p.GetKey().GetID()
						if !validEditTarget(innerTarget) || innerTarget != targetID {
							consistent = false
						} else {
							content = p.GetEditedMessage()
						}
					}
				}
				if consistent {
					if text, contentOK := editText(content); contentOK {
						e.Kind = "edit"
						e.TargetID = targetID
						e.Text = text
						e.MsgType = ""
						raw, ok := strictRaw(original, body)
						if !ok {
							raw = sanitizedRaw(original, body)
						}
						e.RawJSON = raw
						sanitizeEvent(&e)
						return e, true
					}
				}
			} else {
				bridgeLog.Print("secret message edit decrypt failed")
			}
		}
		e.Kind = "message"
		e.MsgType = "other"
		e.TargetID = ""
		e.Text = ""
		raw, ok := strictRaw(original, body)
		if !ok {
			raw = sanitizedRaw(original, body)
		}
		e.RawJSON = raw
		sanitizeEvent(&e)
		return e, true
	}
	if m.IsEdit || normalized.IsEdit {
		targetID := m.Info.ID
		text, contentOK := editText(body)
		if !validEditTarget(targetID) || !contentOK {
			return parseFailedEventWithRaw(m, source, original, body), true
		}
		var mapped Event
		mapped.mapBody(body)
		e.Kind = "edit"
		e.TargetID = targetID
		e.MsgType = ""
		e.Text = text
		e.QuotedID = mapped.QuotedID
		raw, ok := strictRaw(original, body)
		if !ok {
			raw = sanitizedRaw(original, body)
		}
		e.RawJSON = raw
		sanitizeEvent(&e)
		return e, true
	}
	e.mapBody(body)
	if m.IsViewOnce || normalized.IsViewOnce {
		e.MediaStatus = "view_once"
	}
	raw, ok := strictRaw(original, body)
	if !ok {
		if !eventReadable(e) {
			return parseFailedEvent(m, source), true
		}
		raw = sanitizedRaw(original, body)
	}
	e.RawJSON = raw
	sanitizeEvent(&e)
	return e, true
}

func normallySkippedBody(body *w.Message) bool {
	if body == nil || proto.Size(body) == 0 {
		return true
	}
	unwrapped := normalizedMessage(body).Message
	if unwrapped == nil || proto.Size(unwrapped) == 0 {
		return true
	}
	if p := unwrapped.GetProtocolMessage(); p != nil {
		switch p.GetType() {
		case w.ProtocolMessage_REVOKE:
			return p.Type == nil || p.GetKey().GetID() == ""
		case w.ProtocolMessage_MESSAGE_EDIT:
			return false
		default:
			return true
		}
	}
	return false
}

func historyParseFailed(group string, web *waWeb.WebMessageInfo) Event {
	e := Event{Kind: "undecryptable", MsgType: "parse_failed", ChatJID: group, Source: "history"}
	if web == nil {
		return e
	}
	if key := web.GetKey(); key != nil {
		e.MsgID = key.GetID()
	}
	if web.MessageTimestamp != nil {
		e.SentAt = time.Unix(int64(web.GetMessageTimestamp()), 0).UTC().Format(time.RFC3339)
	}
	participant := web.GetParticipant()
	if participant == "" {
		participant = web.GetKey().GetParticipant()
	}
	if participant != "" {
		if sender, err := types.ParseJID(participant); err == nil {
			e.SenderJID = sender.String()
		}
	}
	if body := web.GetMessage(); body != nil {
		if raw, err := protojson.Marshal(body); err == nil {
			e.RawJSON = string(raw)
		} else {
			e.RawJSON = sanitizedRaw(body, body)
		}
	}
	sanitizeEvent(&e)
	return e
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
		if web == nil || web.GetMessage() == nil {
			continue
		}
		if cli == nil {
			if normallySkippedBody(web.GetMessage()) {
				continue
			}
			result = append(result, historyParseFailed(group, web))
			continue
		}
		var parsedWeb = web
		if clone, ok := proto.Clone(web).(*waWeb.WebMessageInfo); ok {
			parsedWeb = clone
		}
		m, err := cli.ParseWebMessage(jid, parsedWeb)
		if err != nil {
			if normallySkippedBody(web.GetMessage()) {
				continue
			}
			result = append(result, historyParseFailed(group, web))
			continue
		}
		if e, ok := messageEvent(m, "history", decrypt); ok {
			result = append(result, e)
		}
	}
	return result
}
