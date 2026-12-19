package main

import (
	"encoding/json"
	"fmt"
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
	"unicode/utf8"
)

type undecryptableJournalRow struct {
	kind, chat, msgID, targetID, sentAt, sender, source, msgType, text, quotedID, mediaStatus, rawJSON string
}

func readUndecryptableJournalRow(b *bridge, msgID string) (undecryptableJournalRow, error) {
	var r undecryptableJournalRow
	err := b.store.db.QueryRow(`SELECT kind,chat_jid,msg_id,target_id,sent_at,sender_jid,source,msg_type,text,quoted_id,media_status,raw_json FROM events WHERE msg_id=? ORDER BY seq DESC LIMIT 1`, msgID).Scan(&r.kind, &r.chat, &r.msgID, &r.targetID, &r.sentAt, &r.sender, &r.source, &r.msgType, &r.text, &r.quotedID, &r.mediaStatus, &r.rawJSON)
	return r, err
}

func TestUndecryptableEventJournal(t *testing.T) {
	b, dl := testBridge(t)
	ts := time.Date(2026, 12, 20, 6, 30, 0, 0, time.FixedZone("KGT", 6*3600))
	wantSent := "2026-12-20T00:30:00Z"
	info := types.MessageInfo{MessageSource: types.MessageSource{Chat: types.NewJID("1", "g.us"), Sender: types.NewJID("2", "lid")}, Timestamp: ts}
	for _, tc := range []struct {
		name          string
		isUnavailable bool
		uType         events.UnavailableType
		mode          events.DecryptFailMode
		want          string
	}{
		{"view_once", true, events.UnavailableTypeViewOnce, events.DecryptFailShow, "view_once"},
		{"sender_drop", true, events.UnavailableTypeSenderDrop, events.DecryptFailShow, "sender_drop"},
		{"unavailable", true, events.UnavailableTypeUnknown, events.DecryptFailShow, "unavailable"},
		{"hidden", false, events.UnavailableTypeUnknown, events.DecryptFailHide, "hidden"},
		{"decrypt_failed", false, events.UnavailableTypeUnknown, events.DecryptFailShow, "decrypt_failed"},
		{"unavailable_before_hidden", true, events.UnavailableTypeUnknown, events.DecryptFailHide, "unavailable"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			id := "u-" + tc.name
			ev := &events.UndecryptableMessage{Info: info, IsUnavailable: tc.isUnavailable, UnavailableType: tc.uType, DecryptFailMode: tc.mode}
			ev.Info.ID = id
			history, code := b.handle(ev)
			if history || code != 0 {
				t.Fatal(history, code)
			}
			r, err := readUndecryptableJournalRow(b, id)
			if err != nil {
				t.Fatal(err)
			}
			wantRaw := fmt.Sprintf(`{"is_unavailable":%t,"unavailable_type":%q,"decrypt_fail_mode":%q}`, tc.isUnavailable, string(tc.uType), string(tc.mode))
			if r.kind != "undecryptable" || r.chat != "1@g.us" || r.msgID != id || r.targetID != "" || r.sentAt != wantSent || r.sender != "2@lid" || r.source != "live" || r.msgType != tc.want || r.text != "" || r.quotedID != "" || r.mediaStatus != "" || r.rawJSON != wantRaw {
				t.Fatalf("row %+v want type %s raw %s", r, tc.want, wantRaw)
			}
			var raw map[string]any
			if err := json.Unmarshal([]byte(r.rawJSON), &raw); err != nil || len(raw) != 3 {
				t.Fatal(raw, err)
			}
			if _, ok := raw["text"]; ok {
				t.Fatal(r.rawJSON)
			}
			if dl.calls != 0 {
				t.Fatal(dl.calls)
			}
		})
	}
	repeatInfo := info
	repeatInfo.ID = "u-view_once"
	repeat := &events.UndecryptableMessage{Info: repeatInfo, IsUnavailable: true, UnavailableType: events.UnavailableTypeViewOnce}
	if _, code := b.handle(repeat); code != 0 {
		t.Fatal(code)
	}
	var repeats int
	if err := b.store.db.QueryRow("SELECT COUNT(*) FROM events WHERE msg_id=?", repeatInfo.ID).Scan(&repeats); err != nil || repeats != 2 {
		t.Fatal(repeats, err)
	}
	if r, err := readUndecryptableJournalRow(b, repeatInfo.ID); err != nil || r.msgType != "view_once" || r.text != "" {
		t.Fatal(r, err)
	}
	if _, code := b.handle(&events.Message{Info: repeatInfo, Message: &w.Message{Conversation: proto.String("поздний оригинал")}}); code != 0 {
		t.Fatal(code)
	}
	rows, err := b.store.db.Query("SELECT kind,msg_type,text,source FROM events WHERE msg_id=? ORDER BY seq", repeatInfo.ID)
	if err != nil {
		t.Fatal(err)
	}
	var got []undecryptableJournalRow
	for rows.Next() {
		var r undecryptableJournalRow
		if err := rows.Scan(&r.kind, &r.msgType, &r.text, &r.source); err != nil {
			t.Fatal(err)
		}
		got = append(got, r)
	}
	if err := rows.Close(); err != nil {
		t.Fatal(err)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	if len(got) != 3 || got[0].kind != "undecryptable" || got[1].kind != "undecryptable" || got[2].kind != "message" || got[2].msgType != "text" || got[2].text != "поздний оригинал" || got[2].source != "live" {
		t.Fatal(got)
	}
	var before, after int
	if err := b.store.db.QueryRow("SELECT COUNT(*) FROM events").Scan(&before); err != nil {
		t.Fatal(err)
	}
	dropped := b.filter.Dropped()
	foreignInfo := info
	foreignInfo.Chat = types.NewJID("9", "g.us")
	foreignInfo.ID = "u-foreign"
	history, code := b.handle(&events.UndecryptableMessage{Info: foreignInfo, IsUnavailable: true, UnavailableType: events.UnavailableTypeViewOnce})
	if history || code != 0 {
		t.Fatal(history, code)
	}
	if err := b.store.db.QueryRow("SELECT COUNT(*) FROM events").Scan(&after); err != nil {
		t.Fatal(err)
	}
	if after != before || b.filter.Dropped() != dropped+1 {
		t.Fatal(before, after, dropped, b.filter.Dropped())
	}
	var foreignCount int
	if err := b.store.db.QueryRow("SELECT COUNT(*) FROM events WHERE msg_id=?", foreignInfo.ID).Scan(&foreignCount); err != nil || foreignCount != 0 {
		t.Fatal(foreignCount, err)
	}
	if dl.calls != 0 {
		t.Fatal(dl.calls)
	}
	select {
	case <-b.failed:
		t.Fatal("unexpected storage failure")
	default:
	}
}

func TestMessageMappingFailureJournal(t *testing.T) {
	t.Run("live_parse_failed", func(t *testing.T) {
		b, dl := testBridge(t)
		ts := time.Unix(200, 0).UTC()
		info := types.MessageInfo{MessageSource: types.MessageSource{Chat: types.NewJID("1", "g.us"), Sender: types.NewJID("2", "lid")}, ID: "bad-live", Timestamp: ts}
		body := &w.Message{Conversation: proto.String(string([]byte{0xff, 0xfe}))}
		if _, err := protojson.Marshal(body); err == nil {
			t.Fatal("expected serialization failure")
		}
		history, code := b.handle(&events.Message{Info: info, Message: body})
		if history || code != 0 {
			t.Fatal(history, code)
		}
		r, err := readUndecryptableJournalRow(b, info.ID)
		if err != nil {
			t.Fatal(err)
		}
		if r.kind != "undecryptable" || r.chat != "1@g.us" || r.msgID != "bad-live" || r.targetID != "" || r.sentAt != "1970-01-01T00:03:20Z" || r.sender != "2@lid" || r.source != "live" || r.msgType != "parse_failed" || r.text != "" || r.quotedID != "" || r.mediaStatus != "" || r.rawJSON != "" {
			t.Fatalf("row %+v", r)
		}
		if dl.calls != 0 {
			t.Fatal(dl.calls)
		}
	})
	t.Run("live_readable_with_unserializable_field", func(t *testing.T) {
		b, dl := testBridge(t)
		ts := time.Unix(200, 0).UTC()
		info := types.MessageInfo{MessageSource: types.MessageSource{Chat: types.NewJID("1", "g.us"), Sender: types.NewJID("2", "lid")}, ID: "keep-live", Timestamp: ts}
		body := &w.Message{Conversation: proto.String("доступный текст"), ExtendedTextMessage: &w.ExtendedTextMessage{Text: proto.String(string([]byte{0xff}))}}
		if _, err := protojson.Marshal(body); err == nil {
			t.Fatal("expected serialization failure")
		}
		if _, code := b.handle(&events.Message{Info: info, Message: body}); code != 0 {
			t.Fatal(code)
		}
		r, err := readUndecryptableJournalRow(b, info.ID)
		if err != nil {
			t.Fatal(err)
		}
		if r.kind != "message" || r.chat != "1@g.us" || r.sentAt != "1970-01-01T00:03:20Z" || r.sender != "2@lid" || r.source != "live" || r.msgType != "text" || r.text != "доступный текст" || r.rawJSON == "" || !json.Valid([]byte(r.rawJSON)) {
			t.Fatalf("row %+v", r)
		}
		var raw map[string]any
		if err := json.Unmarshal([]byte(r.rawJSON), &raw); err != nil || raw["conversation"] != "доступный текст" {
			t.Fatal(raw, err)
		}
		if dl.calls != 0 {
			t.Fatal(dl.calls)
		}
	})
	t.Run("history_parse_failed", func(t *testing.T) {
		b, dl := testBridge(t)
		b.client = &whatsmeow.Client{}
		bad := &waWeb.WebMessageInfo{Participant: nil, Key: &waCommon.MessageKey{ID: proto.String("bad-history")}, MessageTimestamp: proto.Uint64(30), Message: &w.Message{Conversation: proto.String("история доступна")}}
		empty := &waWeb.WebMessageInfo{Key: &waCommon.MessageKey{ID: proto.String("empty-history")}, MessageTimestamp: proto.Uint64(31)}
		conv := &waHistorySync.Conversation{ID: proto.String("1@g.us"), Messages: []*waHistorySync.HistorySyncMsg{{Message: bad}, {Message: empty}}}
		history, code := b.handle(&events.HistorySync{Data: &waHistorySync.HistorySync{Conversations: []*waHistorySync.Conversation{conv}}})
		if !history || code != 0 {
			t.Fatal(history, code)
		}
		r, err := readUndecryptableJournalRow(b, "bad-history")
		if err != nil {
			t.Fatal(err)
		}
		if r.kind != "undecryptable" || r.chat != "1@g.us" || r.msgID != "bad-history" || r.sentAt != "1970-01-01T00:00:30Z" || r.source != "history" || r.msgType != "parse_failed" || r.text != "" || r.rawJSON == "" || !json.Valid([]byte(r.rawJSON)) {
			t.Fatalf("row %+v", r)
		}
		var raw map[string]any
		if err := json.Unmarshal([]byte(r.rawJSON), &raw); err != nil || raw["conversation"] != "история доступна" {
			t.Fatal(raw, err)
		}
		var emptyCount int
		if err := b.store.db.QueryRow("SELECT COUNT(*) FROM events WHERE msg_id='empty-history'").Scan(&emptyCount); err != nil || emptyCount != 0 {
			t.Fatal(emptyCount, err)
		}
		if dl.calls != 0 {
			t.Fatal(dl.calls)
		}
		select {
		case <-b.failed:
			t.Fatal("unexpected storage failure")
		default:
		}
	})
	t.Run("protocol_skip", func(t *testing.T) {
		b, dl := testBridge(t)
		info := types.MessageInfo{MessageSource: types.MessageSource{Chat: types.NewJID("1", "g.us"), Sender: types.NewJID("2", "lid")}, ID: "proto-skip", Timestamp: time.Unix(200, 0).UTC()}
		skip := &events.Message{Info: info, Message: &w.Message{ProtocolMessage: &w.ProtocolMessage{Type: w.ProtocolMessage_HISTORY_SYNC_NOTIFICATION.Enum()}}}
		revoke := &events.Message{Info: info, Message: &w.Message{ProtocolMessage: &w.ProtocolMessage{Type: w.ProtocolMessage_REVOKE.Enum()}}}
		revoke.Info.ID = "proto-revoke-skip"
		for _, ev := range []*events.Message{skip, revoke} {
			history, code := b.handle(ev)
			if history || code != 0 {
				t.Fatal(history, code)
			}
		}
		var count int
		if err := b.store.db.QueryRow("SELECT COUNT(*) FROM events WHERE msg_id IN ('proto-skip','proto-revoke-skip')").Scan(&count); err != nil || count != 0 {
			t.Fatal(count, err)
		}
		if dl.calls != 0 {
			t.Fatal(dl.calls)
		}
		select {
		case <-b.failed:
			t.Fatal("unexpected storage failure")
		default:
		}
	})
	t.Run("live_extended_text_bad_context_info", func(t *testing.T) {
		b, dl := testBridge(t)
		info := types.MessageInfo{MessageSource: types.MessageSource{Chat: types.NewJID("1", "g.us"), Sender: types.NewJID("2", "lid")}, ID: "ext-bad-ctx", Timestamp: time.Unix(201, 0).UTC()}
		badStanza := string([]byte{0xff})
		body := &w.Message{ExtendedTextMessage: &w.ExtendedTextMessage{Text: proto.String("читаемый текст"), ContextInfo: &w.ContextInfo{StanzaID: proto.String(badStanza)}}}
		if _, err := protojson.Marshal(body); err == nil {
			t.Fatal("expected serialization failure")
		}
		if _, code := b.handle(&events.Message{Info: info, Message: body}); code != 0 {
			t.Fatal(code)
		}
		r, err := readUndecryptableJournalRow(b, info.ID)
		if err != nil {
			t.Fatal(err)
		}
		if r.kind != "message" || r.chat != "1@g.us" || r.sentAt != "1970-01-01T00:03:21Z" || r.sender != "2@lid" || r.source != "live" || r.msgType != "text" || r.text != "читаемый текст" || r.rawJSON == "" || !json.Valid([]byte(r.rawJSON)) || !utf8.ValidString(r.quotedID) {
			t.Fatalf("row %+v", r)
		}
		var raw map[string]any
		if err := json.Unmarshal([]byte(r.rawJSON), &raw); err != nil {
			t.Fatal(err)
		}
		ext, ok := raw["extendedTextMessage"].(map[string]any)
		if !ok || ext["text"] != "читаемый текст" {
			t.Fatal(raw)
		}
		if got := body.GetExtendedTextMessage().GetContextInfo().GetStanzaID(); got != badStanza {
			t.Fatal("library object mutated", []byte(got))
		}
		if dl.calls != 0 {
			t.Fatal(dl.calls)
		}
	})
	t.Run("history_extended_text_bad_context_info", func(t *testing.T) {
		b, dl := testBridge(t)
		b.client = &whatsmeow.Client{}
		badStanza := string([]byte{0xff})
		body := &w.Message{ExtendedTextMessage: &w.ExtendedTextMessage{Text: proto.String("история текст"), ContextInfo: &w.ContextInfo{StanzaID: proto.String(badStanza)}}}
		web := &waWeb.WebMessageInfo{Participant: proto.String("2@lid"), Key: &waCommon.MessageKey{ID: proto.String("ext-hist")}, MessageTimestamp: proto.Uint64(40), Message: body}
		conv := &waHistorySync.Conversation{ID: proto.String("1@g.us"), Messages: []*waHistorySync.HistorySyncMsg{{Message: web}}}
		if history, code := b.handle(&events.HistorySync{Data: &waHistorySync.HistorySync{Conversations: []*waHistorySync.Conversation{conv}}}); !history || code != 0 {
			t.Fatal(history, code)
		}
		r, err := readUndecryptableJournalRow(b, "ext-hist")
		if err != nil {
			t.Fatal(err)
		}
		if r.kind != "message" || r.chat != "1@g.us" || r.sentAt != "1970-01-01T00:00:40Z" || r.sender != "2@lid" || r.source != "history" || r.msgType != "text" || r.text != "история текст" || r.rawJSON == "" || !json.Valid([]byte(r.rawJSON)) || !utf8.ValidString(r.quotedID) {
			t.Fatalf("row %+v", r)
		}
		var raw map[string]any
		if err := json.Unmarshal([]byte(r.rawJSON), &raw); err != nil {
			t.Fatal(err)
		}
		ext, ok := raw["extendedTextMessage"].(map[string]any)
		if !ok || ext["text"] != "история текст" {
			t.Fatal(raw)
		}
		if got := body.GetExtendedTextMessage().GetContextInfo().GetStanzaID(); got != badStanza {
			t.Fatal("library object mutated", []byte(got))
		}
		if dl.calls != 0 {
			t.Fatal(dl.calls)
		}
	})
	t.Run("live_edit_without_content", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			body *w.Message
		}{
			{"missing_edited_message", &w.Message{ProtocolMessage: &w.ProtocolMessage{Type: w.ProtocolMessage_MESSAGE_EDIT.Enum(), Key: &waCommon.MessageKey{ID: proto.String("orig")}}}},
			{"missing_target", &w.Message{ProtocolMessage: &w.ProtocolMessage{Type: w.ProtocolMessage_MESSAGE_EDIT.Enum(), EditedMessage: &w.Message{Conversation: proto.String("новый")}}}},
			{"empty_edited_message", &w.Message{ProtocolMessage: &w.ProtocolMessage{Type: w.ProtocolMessage_MESSAGE_EDIT.Enum(), Key: &waCommon.MessageKey{ID: proto.String("orig")}, EditedMessage: &w.Message{}}}},
			{"empty_text", &w.Message{ProtocolMessage: &w.ProtocolMessage{Type: w.ProtocolMessage_MESSAGE_EDIT.Enum(), Key: &waCommon.MessageKey{ID: proto.String("orig")}, EditedMessage: &w.Message{Conversation: proto.String("")}}}},
			{"whitespace_text", &w.Message{ProtocolMessage: &w.ProtocolMessage{Type: w.ProtocolMessage_MESSAGE_EDIT.Enum(), Key: &waCommon.MessageKey{ID: proto.String("orig")}, EditedMessage: &w.Message{Conversation: proto.String(" \t\n ")}}}},
			{"reaction_text", &w.Message{ProtocolMessage: &w.ProtocolMessage{Type: w.ProtocolMessage_MESSAGE_EDIT.Enum(), Key: &waCommon.MessageKey{ID: proto.String("orig")}, EditedMessage: &w.Message{ReactionMessage: &w.ReactionMessage{Key: &waCommon.MessageKey{ID: proto.String("other")}, Text: proto.String("👍")}}}}},
			{"document_filename_only", &w.Message{ProtocolMessage: &w.ProtocolMessage{Type: w.ProtocolMessage_MESSAGE_EDIT.Enum(), Key: &waCommon.MessageKey{ID: proto.String("orig")}, EditedMessage: &w.Message{DocumentMessage: &w.DocumentMessage{FileName: proto.String("file.pdf")}}}}},
			{"service_field_only", &w.Message{ProtocolMessage: &w.ProtocolMessage{Type: w.ProtocolMessage_MESSAGE_EDIT.Enum(), Key: &waCommon.MessageKey{ID: proto.String("orig")}, EditedMessage: &w.Message{MessageContextInfo: &w.MessageContextInfo{}}}}},
		} {
			t.Run(tc.name, func(t *testing.T) {
				b, dl := testBridge(t)
				id := "edit-bad-" + tc.name
				info := types.MessageInfo{MessageSource: types.MessageSource{Chat: types.NewJID("1", "g.us"), Sender: types.NewJID("2", "lid")}, ID: id, Timestamp: time.Unix(202, 0).UTC()}
				if history, code := b.handle(&events.Message{Info: info, Message: tc.body}); history || code != 0 {
					t.Fatal(history, code)
				}
				r, err := readUndecryptableJournalRow(b, id)
				if err != nil {
					t.Fatal(err)
				}
				if r.kind != "undecryptable" || r.chat != "1@g.us" || r.msgType != "parse_failed" || r.targetID != "" || r.text != "" || r.source != "live" || r.rawJSON == "" || !json.Valid([]byte(r.rawJSON)) {
					t.Fatalf("row %+v", r)
				}
				var raw map[string]any
				if err := json.Unmarshal([]byte(r.rawJSON), &raw); err != nil {
					t.Fatal(err)
				}
				protoRaw, ok := raw["protocolMessage"].(map[string]any)
				if !ok {
					t.Fatal(raw)
				}
				if tc.name != "missing_target" {
					key, ok := protoRaw["key"].(map[string]any)
					if !ok || key["ID"] != "orig" {
						t.Fatal(raw)
					}
				}
				if dl.calls != 0 {
					t.Fatal(dl.calls)
				}
			})
		}
	})
	t.Run("live_edit_valid_content", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			body *w.Message
			text string
		}{
			{"conversation", &w.Message{ProtocolMessage: &w.ProtocolMessage{Type: w.ProtocolMessage_MESSAGE_EDIT.Enum(), Key: &waCommon.MessageKey{ID: proto.String("orig-text")}, EditedMessage: &w.Message{Conversation: proto.String("новый текст")}}}, "новый текст"},
			{"image_caption", &w.Message{ProtocolMessage: &w.ProtocolMessage{Type: w.ProtocolMessage_MESSAGE_EDIT.Enum(), Key: &waCommon.MessageKey{ID: proto.String("orig-caption")}, EditedMessage: &w.Message{ImageMessage: &w.ImageMessage{Caption: proto.String("новая подпись")}}}}, "новая подпись"},
			{"document_caption", &w.Message{ProtocolMessage: &w.ProtocolMessage{Type: w.ProtocolMessage_MESSAGE_EDIT.Enum(), Key: &waCommon.MessageKey{ID: proto.String("orig-doc-caption")}, EditedMessage: &w.Message{DocumentMessage: &w.DocumentMessage{Caption: proto.String("новая подпись документа")}}}}, "новая подпись документа"},
			{"extended_bad_context", &w.Message{ProtocolMessage: &w.ProtocolMessage{Type: w.ProtocolMessage_MESSAGE_EDIT.Enum(), Key: &waCommon.MessageKey{ID: proto.String("orig-ctx")}, EditedMessage: &w.Message{ExtendedTextMessage: &w.ExtendedTextMessage{Text: proto.String("правка с контекстом"), ContextInfo: &w.ContextInfo{StanzaID: proto.String(string([]byte{0xff}))}}}}}, "правка с контекстом"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				b, dl := testBridge(t)
				id := "edit-ok-" + tc.name
				info := types.MessageInfo{MessageSource: types.MessageSource{Chat: types.NewJID("1", "g.us"), Sender: types.NewJID("2", "lid")}, ID: id, Timestamp: time.Unix(203, 0).UTC()}
				if history, code := b.handle(&events.Message{Info: info, Message: tc.body}); history || code != 0 {
					t.Fatal(history, code)
				}
				r, err := readUndecryptableJournalRow(b, id)
				if err != nil {
					t.Fatal(err)
				}
				if r.kind != "edit" || r.msgType != "" || r.targetID != tc.body.GetProtocolMessage().GetKey().GetID() || r.text != tc.text || r.source != "live" || r.rawJSON == "" || !json.Valid([]byte(r.rawJSON)) {
					t.Fatalf("row %+v", r)
				}
				if dl.calls != 0 {
					t.Fatal(dl.calls)
				}
			})
		}
	})
	t.Run("live_edit_wrapper_and_flags", func(t *testing.T) {
		b, dl := testBridge(t)
		infoFor := func(id string) types.MessageInfo {
			return types.MessageInfo{MessageSource: types.MessageSource{Chat: types.NewJID("1", "g.us"), Sender: types.NewJID("2", "lid")}, ID: id, Timestamp: time.Unix(205, 0).UTC()}
		}
		emptyWrapper := &w.Message{EditedMessage: &w.FutureProofMessage{Message: &w.Message{}}}
		if history, code := b.handle(&events.Message{Info: infoFor("edit-wrap-empty"), Message: emptyWrapper}); history || code != 0 {
			t.Fatal(history, code)
		}
		r, err := readUndecryptableJournalRow(b, "edit-wrap-empty")
		if err != nil {
			t.Fatal(err)
		}
		if r.kind != "undecryptable" || r.msgType != "parse_failed" || r.targetID != "" || r.text != "" || r.rawJSON == "" || !json.Valid([]byte(r.rawJSON)) {
			t.Fatalf("empty wrapper row %+v", r)
		}
		flagReaction := &events.Message{Info: infoFor("edit-flag-reaction"), IsEdit: true, Message: &w.Message{ReactionMessage: &w.ReactionMessage{Key: &waCommon.MessageKey{ID: proto.String("other")}, Text: proto.String("🔥")}}}
		if history, code := b.handle(flagReaction); history || code != 0 {
			t.Fatal(history, code)
		}
		r, err = readUndecryptableJournalRow(b, "edit-flag-reaction")
		if err != nil {
			t.Fatal(err)
		}
		if r.kind != "undecryptable" || r.msgType != "parse_failed" || r.targetID != "" || r.text != "" || r.rawJSON == "" || !json.Valid([]byte(r.rawJSON)) {
			t.Fatalf("reaction edit row %+v", r)
		}
		badStanza := string([]byte{0xff})
		validWrapper := &w.Message{EditedMessage: &w.FutureProofMessage{Message: &w.Message{ExtendedTextMessage: &w.ExtendedTextMessage{Text: proto.String("правка обёртки"), ContextInfo: &w.ContextInfo{StanzaID: proto.String(badStanza)}}}}}
		if history, code := b.handle(&events.Message{Info: infoFor("edit-wrap-ok"), Message: validWrapper}); history || code != 0 {
			t.Fatal(history, code)
		}
		r, err = readUndecryptableJournalRow(b, "edit-wrap-ok")
		if err != nil {
			t.Fatal(err)
		}
		if r.kind != "edit" || r.targetID != "edit-wrap-ok" || r.text != "правка обёртки" || r.rawJSON == "" || !json.Valid([]byte(r.rawJSON)) {
			t.Fatalf("valid wrapper row %+v", r)
		}
		if got := validWrapper.GetEditedMessage().GetMessage().GetExtendedTextMessage().GetContextInfo().GetStanzaID(); got != badStanza {
			t.Fatal("library object mutated", []byte(got))
		}
		if dl.calls != 0 {
			t.Fatal(dl.calls)
		}
	})
	t.Run("secret_edit_target_consistency", func(t *testing.T) {
		info := types.MessageInfo{MessageSource: types.MessageSource{Chat: types.NewJID("1", "g.us"), Sender: types.NewJID("2", "lid")}, ID: "secret-msg", Timestamp: time.Unix(206, 0).UTC()}
		rawOf := func(body *w.Message) string {
			raw, err := protojson.Marshal(body)
			if err != nil {
				t.Fatal(err)
			}
			return string(raw)
		}
		innerProtocol := func(target, text string) *w.Message {
			return &w.Message{ProtocolMessage: &w.ProtocolMessage{Type: w.ProtocolMessage_MESSAGE_EDIT.Enum(), Key: &waCommon.MessageKey{ID: proto.String(target)}, EditedMessage: &w.Message{Conversation: proto.String(text)}}}
		}
		outer := secretEditEnvelope(w.SecretEncryptedMessage_MESSAGE_EDIT, "outer")
		got, ok := messageEvent(&events.Message{Info: info, Message: outer}, "live", func(*events.Message) (*w.Message, error) { return innerProtocol("inner", "чужой текст"), nil })
		if !ok || got.Kind != "message" || got.MsgType != "other" || got.TargetID != "" || got.Text != "" || got.RawJSON != rawOf(outer) {
			t.Fatalf("mismatched target must stay other, got %+v", got)
		}
		got, ok = messageEvent(&events.Message{Info: info, Message: outer}, "live", func(*events.Message) (*w.Message, error) {
			return innerProtocol("outer", "совпадающая правка"), nil
		})
		if !ok || got.Kind != "edit" || got.TargetID != "outer" || got.Text != "совпадающая правка" || got.RawJSON != rawOf(outer) {
			t.Fatalf("matching target edit got %+v", got)
		}
		got, ok = messageEvent(&events.Message{Info: info, Message: outer}, "live", func(*events.Message) (*w.Message, error) {
			return &w.Message{Conversation: proto.String("текст без протокола")}, nil
		})
		if !ok || got.Kind != "edit" || got.TargetID != "outer" || got.Text != "текст без протокола" || got.RawJSON != rawOf(outer) {
			t.Fatalf("plain decrypted text got %+v", got)
		}
		got, ok = messageEvent(&events.Message{Info: info, Message: outer}, "live", func(*events.Message) (*w.Message, error) {
			return &w.Message{ProtocolMessage: &w.ProtocolMessage{Type: w.ProtocolMessage_MESSAGE_EDIT.Enum(), Key: &waCommon.MessageKey{ID: proto.String("outer")}, EditedMessage: &w.Message{ReactionMessage: &w.ReactionMessage{Key: &waCommon.MessageKey{ID: proto.String("other")}, Text: proto.String("👍")}}}}, nil
		})
		if !ok || got.Kind != "message" || got.MsgType != "other" || got.TargetID != "" || got.Text != "" || got.RawJSON != rawOf(outer) {
			t.Fatalf("invalid decrypted content must stay other, got %+v", got)
		}
		wrapped := &w.Message{EphemeralMessage: &w.FutureProofMessage{Message: outer}}
		got, ok = messageEvent(&events.Message{Info: info, Message: wrapped}, "live", func(*events.Message) (*w.Message, error) { return innerProtocol("inner", "чужой текст"), nil })
		if !ok || got.Kind != "message" || got.MsgType != "other" || got.TargetID != "" || got.Text != "" || got.RawJSON != rawOf(wrapped) {
			t.Fatalf("wrapped mismatched target must preserve wrapper, got %+v", got)
		}
	})
	t.Run("secret_edit_wrapper_failure_keeps_other", func(t *testing.T) {
		b, dl := testBridge(t)
		body := &w.Message{EphemeralMessage: &w.FutureProofMessage{Message: secretEditEnvelope(w.SecretEncryptedMessage_MESSAGE_EDIT, "orig")}}
		wantRaw, err := protojson.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		info := types.MessageInfo{MessageSource: types.MessageSource{Chat: types.NewJID("1", "g.us"), Sender: types.NewJID("2", "lid")}, ID: "secret-wrap", Timestamp: time.Unix(204, 0).UTC()}
		if history, code := b.handle(&events.Message{Info: info, Message: body}); history || code != 0 {
			t.Fatal(history, code)
		}
		r, err := readUndecryptableJournalRow(b, info.ID)
		if err != nil {
			t.Fatal(err)
		}
		if r.kind != "message" || r.msgType != "other" || r.targetID != "" || r.text != "" || r.source != "live" || r.rawJSON != string(wantRaw) {
			t.Fatalf("row %+v want raw %s", r, wantRaw)
		}
		if dl.calls != 0 {
			t.Fatal(dl.calls)
		}
	})
	t.Run("history_protocol_and_empty_skipped", func(t *testing.T) {
		b, dl := testBridge(t)
		b.client = &whatsmeow.Client{}
		protoWeb := &waWeb.WebMessageInfo{Key: &waCommon.MessageKey{ID: proto.String("hist-proto")}, MessageTimestamp: proto.Uint64(50), Message: &w.Message{ProtocolMessage: &w.ProtocolMessage{Type: w.ProtocolMessage_HISTORY_SYNC_NOTIFICATION.Enum()}}}
		emptyWeb := &waWeb.WebMessageInfo{Key: &waCommon.MessageKey{ID: proto.String("hist-empty")}, MessageTimestamp: proto.Uint64(51), Message: &w.Message{}}
		contentWeb := &waWeb.WebMessageInfo{Key: &waCommon.MessageKey{ID: proto.String("hist-content")}, MessageTimestamp: proto.Uint64(52), Message: &w.Message{Conversation: proto.String("содержательное сообщение")}}
		conv := &waHistorySync.Conversation{ID: proto.String("1@g.us"), Messages: []*waHistorySync.HistorySyncMsg{{Message: protoWeb}, {Message: emptyWeb}, {Message: contentWeb}}}
		if history, code := b.handle(&events.HistorySync{Data: &waHistorySync.HistorySync{Conversations: []*waHistorySync.Conversation{conv}}}); !history || code != 0 {
			t.Fatal(history, code)
		}
		var skipped int
		if err := b.store.db.QueryRow("SELECT COUNT(*) FROM events WHERE msg_id IN ('hist-proto','hist-empty')").Scan(&skipped); err != nil || skipped != 0 {
			t.Fatal(skipped, err)
		}
		r, err := readUndecryptableJournalRow(b, "hist-content")
		if err != nil {
			t.Fatal(err)
		}
		if r.kind != "undecryptable" || r.msgType != "parse_failed" || r.source != "history" || r.sentAt != "1970-01-01T00:00:52Z" || r.text != "" || r.rawJSON == "" || !json.Valid([]byte(r.rawJSON)) {
			t.Fatalf("row %+v", r)
		}
		if dl.calls != 0 {
			t.Fatal(dl.calls)
		}
		select {
		case <-b.failed:
			t.Fatal("unexpected storage failure")
		default:
		}
	})
	t.Run("closed_store_failure", func(t *testing.T) {
		b, _ := testBridge(t)
		if err := b.store.Close(); err != nil {
			t.Fatal(err)
		}
		info := types.MessageInfo{MessageSource: types.MessageSource{Chat: types.NewJID("1", "g.us"), Sender: types.NewJID("2", "lid")}, ID: "closed-live", Timestamp: time.Unix(200, 0).UTC()}
		history, code := b.handle(&events.Message{Info: info, Message: &w.Message{Conversation: proto.String("потеряно")}})
		if history || code != 0 {
			t.Fatal(history, code)
		}
		select {
		case <-b.failed:
		case <-time.After(time.Second):
			t.Fatal("message write failure not signalled")
		}
		if b.status.EventsWritten != 0 {
			t.Fatal(b.status.EventsWritten)
		}
		_, code = b.handle(&events.UndecryptableMessage{Info: info, IsUnavailable: true})
		if code != 0 {
			t.Fatal(code)
		}
		select {
		case <-b.failed:
		case <-time.After(time.Second):
			t.Fatal("undecryptable write failure not signalled")
		}
	})
}
