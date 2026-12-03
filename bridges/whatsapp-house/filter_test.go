package main

import "testing"

func TestFilterDropsOtherChats(t *testing.T) {
	f := &Filter{Group: "123@g.us"}
	if !f.Accept(f.Group) || f.Accept("456@g.us") || f.Accept("123@s.whatsapp.net") || f.Dropped() != 2 {
		t.Fatal("wrong filter", f.Dropped())
	}
	if new(Filter).Accept("") {
		t.Fatal("unresolved group accepted")
	}
}
