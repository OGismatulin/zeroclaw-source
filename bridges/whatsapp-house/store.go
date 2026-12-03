package main

import (
	"database/sql"
	"github.com/google/uuid"
	_ "modernc.org/sqlite"
	"net/url"
	"os"
	"path/filepath"
	"time"
)

type Event struct {
	Kind, ChatJID, MsgID, TargetID, SentAt                     string
	SenderJID, SenderPN, PushName                              string
	FromMe                                                     bool
	MsgType, Text, QuotedID, MediaStatus, MediaPath, MediaMime string
	MediaBytes, MediaSecs                                      int64
	Source, RawJSON                                            string
}

const sqliteDriver = "sqlite"
const schema = `CREATE TABLE IF NOT EXISTS meta(key TEXT PRIMARY KEY,value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS events(seq INTEGER PRIMARY KEY AUTOINCREMENT,received_at TEXT NOT NULL,kind TEXT NOT NULL,
chat_jid TEXT NOT NULL,msg_id TEXT,target_id TEXT,sent_at TEXT,sender_jid TEXT,sender_pn TEXT,push_name TEXT,from_me INTEGER,
msg_type TEXT,text TEXT,quoted_id TEXT,media_status TEXT,media_path TEXT,media_mime TEXT,media_bytes INTEGER,
media_secs INTEGER,source TEXT NOT NULL,raw_json TEXT);
CREATE INDEX IF NOT EXISTS events_kind_target ON events(kind,target_id);`

type Store struct {
	db *sql.DB
	id string
}

func OpenStore(path string) (*Store, error) {
	path, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	file, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0600)
	if err != nil {
		return nil, err
	}
	err = file.Chmod(0600)
	closeErr := file.Close()
	if err != nil {
		return nil, err
	}
	if closeErr != nil {
		return nil, closeErr
	}
	u := url.URL{Scheme: "file", Path: path, RawQuery: "_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)"}
	db, err := sql.Open(sqliteDriver, u.String())
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	s := &Store{db: db}
	if _, err = db.Exec(schema); err == nil {
		_, err = db.Exec("INSERT OR IGNORE INTO meta(key,value) VALUES('store_id',?)", uuid.NewString())
	}
	if err == nil {
		err = db.QueryRow("SELECT value FROM meta WHERE key='store_id'").Scan(&s.id)
	}
	if err != nil {
		db.Close()
		return nil, err
	}
	return s, nil
}
func (s *Store) StoreID() string { return s.id }
func (s *Store) Close() error    { return s.db.Close() }
func (s *Store) Append(e Event, now time.Time) error {
	_, err := s.db.Exec(`INSERT INTO events(received_at,kind,chat_jid,msg_id,target_id,sent_at,sender_jid,sender_pn,push_name,from_me,msg_type,text,quoted_id,media_status,media_path,media_mime,media_bytes,media_secs,source,raw_json)
 VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`, now.UTC().Format(time.RFC3339Nano), e.Kind, e.ChatJID, e.MsgID, e.TargetID, e.SentAt, e.SenderJID, e.SenderPN, e.PushName, e.FromMe, e.MsgType, e.Text, e.QuotedID, e.MediaStatus, e.MediaPath, e.MediaMime, e.MediaBytes, e.MediaSecs, e.Source, e.RawJSON)
	return err
}
