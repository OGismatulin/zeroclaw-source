package main

import (
	"context"
	"crypto/sha256"
	"fmt"
	"go.mau.fi/whatsmeow"
	w "go.mau.fi/whatsmeow/proto/waE2E"
	"go.mau.fi/whatsmeow/types/events"
	"google.golang.org/protobuf/encoding/protojson"
	"io"
	"math"
	"mime"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

type Downloader interface {
	DownloadToFile(context.Context, whatsmeow.DownloadableMessage, whatsmeow.File) error
}

func mediaBody(raw string) whatsmeow.DownloadableMessage {
	var m w.Message
	if protojson.Unmarshal([]byte(raw), &m) != nil {
		return nil
	}
	v := events.Message{RawMessage: &m}
	v.UnwrapRaw()
	b := v.Message
	if b == nil || v.IsViewOnce {
		return nil
	}
	switch {
	case b.ImageMessage != nil:
		return b.ImageMessage
	case b.AudioMessage != nil:
		return b.AudioMessage
	case b.VideoMessage != nil:
		return b.VideoMessage
	case b.PtvMessage != nil:
		return b.PtvMessage
	case b.DocumentMessage != nil:
		return b.DocumentMessage
	}
	return nil
}
func mediaExt(mt string) string {
	mt, _, _ = mime.ParseMediaType(mt)
	switch mt {
	case "image/jpeg":
		return ".jpg"
	case "audio/ogg":
		return ".ogg"
	case "video/mp4":
		return ".mp4"
	}
	xs, _ := mime.ExtensionsByType(mt)
	if len(xs) > 0 && !strings.ContainsAny(xs[0], "/\\") {
		return xs[0]
	}
	return ".bin"
}
func DownloadMedia(ctx context.Context, dl Downloader, msg Event, dir string, maxBytes int64, freeBytes func() uint64) Event {
	return downloadMedia(ctx, dl, msg, dir, maxBytes, freeBytes, []time.Duration{0, 2 * time.Second, 10 * time.Second})
}
func downloadMedia(ctx context.Context, dl Downloader, msg Event, dir string, maxBytes int64, freeBytes func() uint64, delays []time.Duration) Event {
	return downloadMediaAt(ctx, dl, msg, dir, maxBytes, freeBytes, delays, time.Now)
}

// Retention counts from the original send time; copies and retries never extend it.
func expiredMedia(sent, now time.Time) bool { return now.After(sent.Add(90 * 24 * time.Hour)) }

func downloadMediaAt(ctx context.Context, dl Downloader, msg Event, dir string, maxBytes int64, freeBytes func() uint64, delays []time.Duration, now func() time.Time) Event {
	out := Event{Kind: "media", ChatJID: msg.ChatJID, TargetID: msg.MsgID, MediaMime: msg.MediaMime, MediaStatus: "failed", Source: msg.Source}
	date, err := time.Parse(time.RFC3339, msg.SentAt)
	if err == nil && expiredMedia(date, now()) {
		out.MediaStatus = "expired"
		return out
	}
	if msg.MediaBytes < 0 || msg.MediaBytes > maxBytes {
		out.MediaStatus = "too_large"
		return out
	}
	if freeBytes() < 1<<30 {
		out.MediaStatus = "no_space"
		return out
	}
	body := mediaBody(msg.RawJSON)
	if body == nil {
		return out
	}
	if err != nil {
		return out
	}
	hash := sha256.Sum256([]byte(msg.ChatJID + "|" + msg.MsgID))
	rel := filepath.Join("media", date.UTC().Format("2006-01"), fmt.Sprintf("%x%s", hash[:8], mediaExt(msg.MediaMime)))
	path := filepath.Join(dir, rel)
	if os.MkdirAll(filepath.Dir(path), 0700) != nil {
		return out
	}
	for _, delay := range delays {
		select {
		case <-ctx.Done():
			return out
		case <-time.After(delay):
		}
		if expiredMedia(date, now()) {
			out.MediaStatus = "expired"
			return out
		}
		f, err := os.CreateTemp(filepath.Dir(path), ".download-*")
		if err != nil {
			return out
		}
		limit := maxBytes
		if len(body.GetMediaKey()) > 0 {
			limit = min(maxBytes, math.MaxInt64-26) + 26
		} // AES padding and truncated HMAC.
		bounded := &boundedFile{File: f, limit: limit}
		err = dl.DownloadToFile(ctx, body, bounded)
		info, statErr := f.Stat()
		closeErr := f.Close()
		if bounded.overflow {
			os.Remove(f.Name())
			out.MediaStatus = "too_large"
			return out
		}
		if err == nil && statErr == nil && closeErr == nil {
			if info.Size() > maxBytes {
				os.Remove(f.Name())
				out.MediaStatus = "too_large"
				return out
			}
			if expiredMedia(date, now()) {
				os.Remove(f.Name())
				out.MediaStatus = "expired"
				return out
			}
			if os.Rename(f.Name(), path) == nil {
				out.MediaStatus = "saved"
				out.MediaPath = rel
				out.MediaBytes = info.Size()
				return out
			}
		}
		os.Remove(f.Name())
	}
	return out
}

// Bound encrypted writes before decryption. The wrapper also disables upstream *os.File preallocation.
type boundedFile struct {
	whatsmeow.File
	limit    int64
	overflow bool
}

func (f *boundedFile) fits(off int64, n int) bool {
	if off >= 0 && off <= f.limit && int64(n) <= f.limit-off {
		return true
	}
	f.overflow = true
	return false
}
func (f *boundedFile) Write(p []byte) (int, error) {
	off, err := f.Seek(0, io.SeekCurrent)
	if err != nil {
		return 0, err
	}
	if !f.fits(off, len(p)) {
		return 0, syscall.EFBIG
	}
	return f.File.Write(p)
}
func (f *boundedFile) WriteAt(p []byte, off int64) (int, error) {
	if !f.fits(off, len(p)) {
		return 0, syscall.EFBIG
	}
	return f.File.WriteAt(p, off)
}
func (f *boundedFile) Truncate(size int64) error {
	if !f.fits(size, 0) {
		return syscall.EFBIG
	}
	return f.File.Truncate(size)
}
