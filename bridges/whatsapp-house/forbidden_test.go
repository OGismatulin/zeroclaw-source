package main

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

func TestNoForbiddenCalls(t *testing.T) {
	re := regexp.MustCompile(`\.(SendMessage|SendPresence|SendChatPresence|MarkRead|RevokeMessage|BuildEdit|BuildReaction|BuildPollVote|SetStatusMessage|JoinGroupWithLink|LeaveGroup|CreateGroup|UpdateGroupParticipants|SetGroupName|SetGroupTopic|DeleteMedia)\(|ListenAndServe|net\.Listen\(`)
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		if m := re.Find(b); m != nil {
			t.Errorf("%s: forbidden %s", f, m)
		}
	}
}
