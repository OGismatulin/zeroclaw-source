package main

import (
	"encoding/json"
	"os"
	"path/filepath"
)

type Status struct {
	HistoryIncomplete bool   `json:"history_incomplete,omitempty"`
	PID               int    `json:"pid"`
	Version           string `json:"version"`
	State             string `json:"state"`
	ConnectedSince    string `json:"connected_since"`
	LastEventAt       string `json:"last_event_at"`
	HeartbeatAt       string `json:"heartbeat_at"`
	EventsWritten     int64  `json:"events_written"`
	OtherChatDropped  int64  `json:"other_chat_dropped"`
	MediaPending      int    `json:"media_pending"`
	GroupName         string `json:"group_name"`
}

func writeJSON(path string, val any) error {
	data, err := json.Marshal(val)
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err = os.WriteFile(tmp, data, 0600); err != nil {
		return err
	}
	defer os.Remove(tmp)
	return os.Rename(tmp, path)
}
func WriteStatus(dir string, st Status) error {
	return writeJSON(filepath.Join(dir, "status.json"), st)
}
