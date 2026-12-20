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
	mu          sync.Mutex
	db          *sql.DB
	resolved    bool
	captureErr  error
	outstanding int
	inline      map[int64]any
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
func (j *pendingHistory) capture(e any) (used bool, captureErr error) {
	j.mu.Lock()
	defer j.mu.Unlock()
	defer func() {
		if captureErr != nil {
			j.captureErr = captureErr
		}
	}()
	if j.resolved {
		historyEvent := false
		switch v := e.(type) {
		case *events.HistorySync:
			historyEvent = true
		case *events.Message:
			historyEvent = v.Info.IsFromMe && v.Message.GetProtocolMessage().GetHistorySyncNotification() != nil
		}
		if historyEvent {
			if j.outstanding == 0 {
				if _, err := j.db.Exec("UPDATE bridge_history_guard SET active='run_history' WHERE id=1 AND active=''"); err != nil {
					return false, err
				}
			}
			j.outstanding++
		}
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

func (j *pendingHistory) beginAttempt(mode string) (bool, error) {
	tx, err := j.db.Begin()
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	_, err = tx.Exec("CREATE TABLE IF NOT EXISTS bridge_history_guard(id INTEGER PRIMARY KEY CHECK(id=1), active TEXT NOT NULL, unknown INTEGER NOT NULL)")
	if err != nil {
		return false, err
	}
	_, err = tx.Exec("INSERT OR IGNORE INTO bridge_history_guard VALUES(1,'',0)")
	if err != nil {
		return false, err
	}
	var active string
	var unknown bool
	if err = tx.QueryRow("SELECT active,unknown FROM bridge_history_guard WHERE id=1").Scan(&active, &unknown); err != nil {
		return false, err
	}
	if active == "pair" || mode == "pair" && active != "" {
		return false, errors.New("previous history capture incomplete; new session required")
	}
	if mode == "pair" {
		unknown = unknown || active == "run"
		if _, err = tx.Exec("UPDATE bridge_history_guard SET active=?,unknown=? WHERE id=1", mode, unknown); err != nil {
			return false, err
		}
		return unknown, tx.Commit()
	}
	var pendingCount int
	if err = tx.QueryRow("SELECT COUNT(*) FROM bridge_pending_history").Scan(&pendingCount); err != nil {
		return false, err
	}
	unknown = unknown || active == "run_history" || pendingCount > 0
	nextActive := ""
	if pendingCount > 0 {
		nextActive = "run_history"
	}
	if _, err = tx.Exec("UPDATE bridge_history_guard SET active=?,unknown=? WHERE id=1", nextActive, unknown); err != nil {
		return false, err
	}
	j.resolved = mode == "run"
	return unknown, tx.Commit()
}
func (j *pendingHistory) completeHistoryFlight() error {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.outstanding > 0 {
		j.outstanding--
	}
	if j.outstanding > 0 {
		return nil
	}
	var pendingCount int
	if err := j.db.QueryRow("SELECT COUNT(*) FROM bridge_pending_history").Scan(&pendingCount); err != nil {
		return err
	}
	if pendingCount > 0 {
		return nil
	}
	_, err := j.db.Exec("UPDATE bridge_history_guard SET active='' WHERE id=1 AND active='run_history'")
	return err
}
func (j *pendingHistory) finishAttempt(mode string, code int, publish func() error) int {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.captureErr != nil || j.outstanding > 0 {
		if code == 0 || code == 2 {
			return 1
		}
		return code
	}
	if code != 0 && !(mode == "pair" && code == 2) {
		return code
	}
	if code == 0 && publish != nil {
		if err := publish(); err != nil {
			return 1
		}
	}
	if mode == "run" {
		if code != 0 {
			return code
		}
		var pendingCount int
		if err := j.db.QueryRow("SELECT COUNT(*) FROM bridge_pending_history").Scan(&pendingCount); err != nil {
			return 1
		}
		if pendingCount > 0 {
			return code
		}
		if _, err := j.db.Exec("UPDATE bridge_history_guard SET active='' WHERE id=1 AND active IN ('run','run_history')"); err != nil {
			return 1
		}
		return code
	}
	if _, err := j.db.Exec("UPDATE bridge_history_guard SET active='' WHERE id=1 AND active=?", mode); err != nil {
		return 1
	}
	return code
}
