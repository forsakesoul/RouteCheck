package main

import (
	"context"
	"errors"
	"sync"
	"time"
)

// The installer holds Updates.mu throughout the atomic update. Progress reads
// and download cancellation must remain available while the network is idle.
type InstallProgress struct {
	ID                uint64
	Stage             string
	Cancelable        bool
	Received, Total   int64
	ElapsedMs, IdleMs int64
}

type transfer struct {
	mu          sync.Mutex
	state       InstallProgress
	start, last time.Time
	cancel      context.CancelCauseFunc
}

var errStalled = errors.New("下载长时间无响应")
var errDownloadCanceled = errors.New("下载已取消")

const stallTimeout = 45 * time.Second

func (p *transfer) begin(total int64, cancel context.CancelCauseFunc) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.state = InstallProgress{ID: p.state.ID + 1, Stage: "连接下载服务器", Total: total}
	p.start = time.Now()
	p.last = p.start
	p.cancel = cancel
}

// Write runs after the file and digest writers, so it only counts stored bytes.
func (p *transfer) Write(b []byte) (int, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(b) > 0 {
		p.state.Received += int64(len(b))
		p.last = time.Now()
	}
	return len(b), nil
}

func (p *transfer) stage(name string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.state.Stage = name
	if name != "下载更新包" {
		p.cancel = nil
	}
}

func (p *transfer) stop(id uint64, cause error) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.cancel == nil || id != p.state.ID {
		return false
	}
	if cause == errStalled && time.Since(p.last) < stallTimeout {
		return false
	}
	p.cancel(cause)
	p.cancel = nil
	return true
}

func (u *Updates) Progress() InstallProgress {
	p := &u.transfer
	p.mu.Lock()
	defer p.mu.Unlock()
	s := p.state
	if !p.start.IsZero() {
		s.ElapsedMs = time.Since(p.start).Milliseconds()
	}
	if p.cancel != nil {
		s.Cancelable = true
		s.IdleMs = time.Since(p.last).Milliseconds()
	}
	return s
}

func (u *Updates) CancelDownload(id uint64) bool {
	return u.transfer.stop(id, errDownloadCanceled)
}

func (u *Updates) watchDownload(ctx context.Context, id uint64) {
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			s := u.Progress()
			if s.ID != id || !s.Cancelable {
				return
			}
			if s.IdleMs >= stallTimeout.Milliseconds() && u.transfer.stop(id, errStalled) {
				return
			}
		}
	}
}
