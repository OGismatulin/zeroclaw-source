package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"github.com/skip2/go-qrcode"
	"go.mau.fi/whatsmeow"
	"go.mau.fi/whatsmeow/store"
	"go.mau.fi/whatsmeow/store/sqlstore"
	"go.mau.fi/whatsmeow/types"
	"go.mau.fi/whatsmeow/types/events"

	"google.golang.org/protobuf/proto"

	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"runtime/debug"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const version = "1"

type config struct {
	JID    string `json:"group_jid"`
	Name   string `json:"group_name"`
	Paired string `json:"paired_at"`
}
type options struct {
	mode, dir, phone, name, jid string
	qr, fresh                   bool
	settle                      time.Duration
}

func parse(args []string) (o options, err error) {
	if len(args) == 0 {
		return o, errors.New("expected run, pair or version")
	}
	o.mode = args[0]
	f := flag.NewFlagSet(o.mode, flag.ContinueOnError)
	f.StringVar(&o.dir, "data", "", "data directory")
	switch o.mode {
	case "pair":
		f.StringVar(&o.phone, "phone", "", "phone")
		f.BoolVar(&o.qr, "qr", false, "terminal QR")
		f.StringVar(&o.name, "group-name", "", "group name")
		f.StringVar(&o.jid, "group-jid", "", "group JID")
		f.BoolVar(&o.fresh, "new-session", false, "archive existing session")
		f.DurationVar(&o.settle, "settle", 300*time.Second, "history quiet period")
	case "run":
	default:
		return o, errors.New("unknown command")
	}
	err = f.Parse(args[1:])
	if err != nil {
		return o, err
	}
	recovery := o.jid != "" && !o.fresh
	invalidLogin := (o.phone != "" && o.qr) || (o.phone == "" && !o.qr && !recovery)
	invalidGroup := (o.jid == "") == (o.name == "")
	if o.dir == "" || f.NArg() != 0 || o.mode == "pair" && (invalidLogin || invalidGroup || o.settle <= 0) {
		return o, errors.New("invalid arguments")
	}
	o.dir, err = filepath.Abs(o.dir)
	return
}
func lock(path string) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, err
	}
	if err = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}
func prepare(o options) (*os.File, int) {
	if os.MkdirAll(o.dir, 0700) != nil {
		return nil, 1
	}
	dir, err := os.Open(o.dir)
	if err != nil {
		return nil, 1
	}
	defer dir.Close()
	if err = syscall.Flock(int(dir.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return nil, 3
	}
	p := filepath.Join(o.dir, "bridge")
	if os.MkdirAll(p, 0700) != nil {
		return nil, 1
	}
	l, err := lock(filepath.Join(p, "lock"))
	if err != nil {
		if errors.Is(err, syscall.EWOULDBLOCK) {
			return nil, 3
		}
		return nil, 1
	}
	_, err = os.Stat(filepath.Join(p, "session.db"))
	if err != nil && !os.IsNotExist(err) {
		l.Close()
		return nil, 1
	}
	if o.mode == "run" && os.IsNotExist(err) {
		l.Close()
		return nil, 11
	}
	if o.mode == "pair" && err == nil {
		if !o.fresh {
			_, cfgErr := os.Stat(filepath.Join(o.dir, "config.json"))
			if o.jid != "" && os.IsNotExist(cfgErr) {
				return l, 0
			}
			l.Close()
			return nil, 4
		}
		// Keep the former group binding with its session if pairing is interrupted.
		previousConfig := filepath.Join(o.dir, "config.json")
		if err := os.Rename(previousConfig, filepath.Join(p, "config.json")); err != nil && !os.IsNotExist(err) {
			l.Close()
			return nil, 1
		}
		if os.Rename(p, p+".old-"+time.Now().UTC().Format("20060102T150405.000000000Z")) != nil {
			l.Close()
			return nil, 1
		}
		l.Close()
		if os.Mkdir(p, 0700) != nil {
			return nil, 1
		}
		l, err = lock(filepath.Join(p, "lock"))
		if err != nil {
			return nil, 1
		}
	}
	return l, 0
}
func normalized(s string) string {
	return strings.ToLower(strings.Join(strings.Fields(strings.Map(func(r rune) rune {
		if strings.ContainsRune("\"«»“”", r) {
			return -1
		}
		return r
	}, s)), " "))
}
func matches(groups []*types.GroupInfo, o options) []*types.GroupInfo {
	var found []*types.GroupInfo
	for _, g := range groups {
		if o.jid != "" && g.JID.String() == o.jid || o.jid == "" && normalized(g.Name) == normalized(o.name) {
			found = append(found, g)
		}
	}
	return found
}
func execute(args []string) (result int) {
	if len(args) == 1 && args[0] == "version" {
		if info, ok := debug.ReadBuildInfo(); ok {
			for _, d := range info.Deps {
				if d.Path == "go.mau.fi/whatsmeow" {
					fmt.Println("whatsapp-bridge", version, "whatsmeow", d.Version)
					return 0
				}
			}
		}
		return 1
	}
	o, err := parse(args)
	if err != nil {
		return 1
	}
	l, code := prepare(o)
	if code != 0 {
		return code
	}
	defer l.Close()
	cfgPath := filepath.Join(o.dir, "config.json")
	var cfg config
	if o.mode == "run" {
		d, err := os.ReadFile(cfgPath)
		if err != nil || json.Unmarshal(d, &cfg) != nil || cfg.JID == "" {
			return 11
		}
	}
	max := int64(100 << 20)
	if v := os.Getenv("WA_MEDIA_MAX_BYTES"); v != "" {
		max, err = strconv.ParseInt(v, 10, 64)
		if err != nil || max <= 0 {
			return 1
		}
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	logger := libraryLogger(os.Stderr)
	store.DeviceProps.Os = proto.String("ZeroClaw · чат дома")
	dsn := sessionURL(o.dir)
	_, sessionErr := os.Stat(dsn.Path)
	hadSession := sessionErr == nil
	if o.mode == "pair" && !hadSession && o.phone == "" && !o.qr {
		return 1
	}
	db, err := sqlstore.New(ctx, "sqlite", dsn.String(), logger)
	if err != nil {
		return 1
	}
	defer db.Close()
	dev, err := db.GetFirstDevice(ctx)
	if err != nil {
		return 1
	}
	if o.mode == "run" && dev.ID == nil {
		return 10
	}
	cli := whatsmeow.NewClient(dev, logger)
	cli.ManualHistorySyncDownload = true
	pending, err := openPendingHistory(dsn.Path)
	if err != nil {
		return 1
	}
	defer pending.db.Close()
	captureFailed := make(chan struct{}, 1)
	input := make(chan any, 128)
	handlerID := cli.AddEventHandler(func(e any) {
		used, err := pending.capture(e)
		if err != nil {
			select {
			case captureFailed <- struct{}{}:
			default:
			}
			return
		}
		if used {
			return
		}
		select {
		case input <- e:
		case <-ctx.Done():
		}
	})
	var qr <-chan whatsmeow.QRChannelItem
	if o.mode == "pair" && !usesExistingSession(o, hadSession && !o.fresh, dev.ID != nil) {
		if hadSession && !o.fresh {
			return 4
		}
		qr, err = cli.GetQRChannel(ctx)
		if err != nil {
			return 1
		}
	}
	unknown, err := pending.beginAttempt(o.mode)
	if err != nil {
		bridgeLog.Print("unverified initial history; start a new session")
		return 1
	}
	var b *bridge
	start := func() error {
		s, err := OpenStore(filepath.Join(o.dir, "events.db"))
		if err != nil {
			return err
		}
		b = newBridge(ctx, o.dir, s, cli, cli, cfg.JID, cfg.Name, max)
		b.status.HistoryIncomplete = unknown
		b.heartbeat()
		return nil
	}
	defer func() {
		cancel()
		cli.Disconnect()
		cli.RemoveEventHandler(handlerID)
		var publish func() error
		if o.mode == "pair" {
			publish = func() error {
				if err := writeJSON(cfgPath, cfg); err != nil {
					return err
				}
				err := os.Remove(filepath.Join(o.dir, "bridge", "stop"))
				if os.IsNotExist(err) {
					return nil
				}
				return err
			}
		}
		if b != nil {
			b.jobs.Wait()
			select {
			case <-b.failed:
				if result == 0 {
					result = 1
				}
			default:
			}
		}
		result = pending.finishAttempt(o.mode, result, publish)
		if b != nil {
			if result != 0 {
				b.mu.Lock()
				b.status.HistoryIncomplete = true
				b.mu.Unlock()
				b.heartbeat()
			}
			b.store.Close()
		}
	}()
	if o.mode == "run" && start() != nil {
		return 1
	}
	if err = cli.ConnectContext(ctx); err != nil {
		if ctx.Err() != nil {
			return cancelCode(o.mode)
		}
		return 1
	}
	heart := time.NewTicker(30 * time.Second)
	defer heart.Stop()
	members := time.NewTicker(24 * time.Hour)
	defer members.Stop()
	var timer *time.Timer
	var settled <-chan time.Time
	defer func() {
		if timer != nil {
			timer.Stop()
		}
	}()
	var buffer []any
	var overflow int64
	var phoneIssued bool
	handleEvent := func(event any) int {
		if b == nil {
			switch event.(type) {
			case *events.Connected:
				var code int
				cfg, code = resolveGroup(ctx, cli, o)
				if code != 0 {
					return code
				}
				if start() != nil {
					return 1
				}
				if err := pending.replay(func(e any) error {
					if _, exit := b.handle(e); exit != 0 {
						return errors.New("history processing failed")
					}
					select {
					case <-b.failed:
						return errors.New("history write failed")
					default:
						return nil
					}
				}); err != nil {
					bridgeLog.Print("initial history incomplete; retry group selection, or start a new session for unavailable inline history")
					return 1
				}

				b.filter.dropped.Add(overflow)
				for _, old := range buffer {
					if _, exit := b.handle(old); exit != 0 {
						return exit
					}
				}
				buffer = nil
				timer = time.NewTimer(o.settle)
				settled = timer.C
			case *events.LoggedOut:
				return 10
			case *events.StreamReplaced:
				return 12
			default:
				if len(buffer) < 10000 {
					buffer = append(buffer, event)
				} else {
					overflow++
				}
				return -1
			}
		}
		return dispatch(b, event, timer, o.settle, pending)
	}
	for {
		var failure <-chan struct{}
		if b != nil {
			failure = b.failed
		}
		select {
		case <-ctx.Done():
			return cancelCode(o.mode)
		case <-captureFailed:
			return 1
		case <-failure:
			return 1
		case <-heart.C:
			if b != nil {
				b.heartbeat()
			}
		case <-members.C:
			if b != nil && cli.IsConnected() {
				if b.members() != nil {
					bridgeLog.Print("member snapshot unavailable")
				}
			}
		case <-settled:
			event, decision := quietBoundary(ctx, b, input)
			if event != nil {
				timer.Reset(time.Millisecond)
				if code := handleEvent(event); code >= 0 {
					return code
				}
				continue
			}
			if decision < 0 {
				timer.Reset(25 * time.Millisecond)
				continue
			}
			if decision != 0 {
				return decision
			}
			select {
			case <-b.failed:
				return 1
			default:
			}
			return 0
		case item, ok := <-qr:
			if !ok {
				qr = nil
				continue
			}
			switch item.Event {
			case "code":
				if o.qr {
					code, err := qrcode.New(item.Code, qrcode.Medium)
					if err != nil {
						return 1
					}
					fmt.Fprint(os.Stdout, code.ToSmallString(false))
				} else if !phoneIssued {
					code, err := cli.PairPhone(ctx, o.phone, true, whatsmeow.PairClientChrome, "Chrome (Linux)")
					if err != nil {
						return 1
					}
					fmt.Fprintln(os.Stdout, code)
					phoneIssued = true
				}
			case "success", "err-scanned-without-multidevice":
			default:
				return 1
			}
		case event := <-input:
			if code := handleEvent(event); code >= 0 {
				return code
			}
		}
	}
}
func main() {
	syscall.Umask(0077)
	code := execute(os.Args[1:])
	if code != 0 {
		bridgeLog.Printf("exit %d", code)
	}
	os.Exit(code)
}

type groupLookup interface {
	GetJoinedGroups(context.Context) ([]*types.GroupInfo, error)
}

func resolveGroup(ctx context.Context, cli groupLookup, o options) (config, int) {
	groups, err := cli.GetJoinedGroups(ctx)
	if err != nil {
		return config{}, 1
	}
	found := matches(groups, o)
	if len(found) != 1 {
		fmt.Fprintln(os.Stdout, "Совпадений:", len(found))
		for _, g := range found {
			fmt.Fprintln(os.Stdout, g.Name, g.JID.String())
		}
		return config{}, 2
	}
	return config{found[0].JID.String(), found[0].Name, stamp()}, 0
}
func usesExistingSession(o options, existing, linked bool) bool {
	return o.mode == "pair" && o.jid != "" && existing && linked
}
func cancelCode(mode string) int {
	if mode == "pair" {
		return 1
	}
	return 0
}
func quietBoundary(ctx context.Context, b *bridge, input <-chan any) (any, int) {
	if ctx.Err() != nil {
		return nil, 1
	}
	select {
	case event := <-input:
		return event, -1
	default:
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.status.MediaPending > 0 {
		return nil, -1
	}
	return nil, 0
}

func dispatch(b *bridge, event any, timer *time.Timer, settle time.Duration, pending *pendingHistory) int {
	history, code := b.handle(event)
	if pending != nil && history && code == 0 {
		select {
		case <-b.failed:
			return 1
		default:
		}
		if err := pending.completeHistoryFlight(); err != nil {
			return 1
		}
	}

	if code != 0 {
		return code
	}
	if history && timer != nil {
		timer.Reset(settle)
	}
	return -1
}

func sessionURL(dir string) url.URL {
	return url.URL{Scheme: "file", Path: filepath.Join(dir, "bridge", "session.db"), RawQuery: "_pragma=foreign_keys(1)&_pragma=busy_timeout(10000)"}
}

func sessionDSN(dir string) string {
	u := sessionURL(dir)
	return u.String()
}
