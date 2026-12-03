package main

import (
	"database/sql"
	"errors"
	w "go.mau.fi/whatsmeow/proto/waE2E"
	"go.mau.fi/whatsmeow/types/events"
	"google.golang.org/protobuf/proto"
	"sync"
)

type pendingHistory struct {
	mu       sync.Mutex
	db       *sql.DB
	resolved bool
	inline   map[int64]any
}

func openPendingHistory(path string) (*pendingHistory, error) {
	db, err := sql.Open(sqliteDriver, path)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	if _, err = db.Exec("PRAGMA busy_timeout=5000"); err == nil {
		_, err = db.Exec("CREATE TABLE IF NOT EXISTS bridge_pending_history(seq INTEGER PRIMARY KEY, download BLOB)")
	}
	if err != nil {
		db.Close()
		return nil, err
	}
	return &pendingHistory{db: db, inline: map[int64]any{}}, nil
}
func (j *pendingHistory) capture(e any) (bool, error) {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.resolved {
		return false, nil
	}
	var data []byte
	switch v := e.(type) {
	case *events.Message:
		n := v.Message.GetProtocolMessage().GetHistorySyncNotification()
		if !v.Info.IsFromMe || n == nil {
			return false, nil
		}
		if n.GetDirectPath() != "" {
			// Persist only fields used to fetch and authenticate the remote attachment.
			ref := &w.HistorySyncNotification{DirectPath: n.DirectPath, MediaKey: n.MediaKey, FileSHA256: n.FileSHA256, FileEncSHA256: n.FileEncSHA256, FileLength: n.FileLength}
			var err error
			data, err = proto.Marshal(ref)
			if err != nil {
				return true, err
			}
		}
	case *events.HistorySync:
	default:
		return false, nil
	}
	res, err := j.db.Exec("INSERT INTO bridge_pending_history(download) VALUES(?)", data)
	if err != nil {
		return true, err
	}
	id, err := res.LastInsertId()
	if err != nil {
		return true, err
	}
	if len(j.inline) < 10000 {
		switch v := e.(type) {
		case *events.HistorySync:
			j.inline[id] = v
		case *events.Message:
			if v.Message.GetProtocolMessage().GetHistorySyncNotification().InitialHistBootstrapInlinePayload != nil {
				j.inline[id] = v
			}
		}
	}
	return true, nil
}
func (j *pendingHistory) replay(handle func(any) error) error {
	for {
		j.mu.Lock()
		var id int64
		var data []byte
		err := j.db.QueryRow("SELECT seq,download FROM bridge_pending_history ORDER BY seq LIMIT 1").Scan(&id, &data)
		if errors.Is(err, sql.ErrNoRows) {
			j.resolved = true
			j.mu.Unlock()
			return nil
		}
		e := j.inline[id]
		j.mu.Unlock()
		if err != nil {
			return err
		}
		if e == nil {
			if len(data) == 0 {
				return errors.New("initial history unavailable; explicit new session required")
			}
			var n w.HistorySyncNotification
			if err := proto.Unmarshal(data, &n); err != nil {
				return err
			}
			m := &events.Message{Message: &w.Message{ProtocolMessage: &w.ProtocolMessage{HistorySyncNotification: &n}}}
			m.Info.IsFromMe = true
			e = m
		}
		if err := handle(e); err != nil {
			return err
		}
		j.mu.Lock()
		_, err = j.db.Exec("DELETE FROM bridge_pending_history WHERE seq=?", id)
		delete(j.inline, id)
		j.mu.Unlock()
		if err != nil {
			return err
		}
	}
}
