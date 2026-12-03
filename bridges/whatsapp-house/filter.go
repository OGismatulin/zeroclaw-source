package main

import "sync/atomic"

type Filter struct {
	Group   string
	dropped atomic.Int64
}

func (f *Filter) Accept(chatJID string) bool {
	if f.Group != "" && chatJID == f.Group {
		return true
	}
	f.dropped.Add(1)
	return false
}
func (f *Filter) Dropped() int64 { return f.dropped.Load() }
