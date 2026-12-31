package main

import (
	"bytes"
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"
)

//go:embed scripts/preflight-stats.py
var preflightStatsScript string

const (
	statsTimeout = 5 * time.Second
	statsReuse   = 10 * time.Second
	statsLimit   = 256 << 10
)

var errStats = errors.New("无法统计本机归档，请稍后重试")

type statsDistribution struct{ N, P50, P95, P99 int64 }

// preflightStats mirrors the JSON printed by scripts/preflight-stats.py.
type preflightStats struct {
	Version                               int
	State                                 string // ok, empty or unavailable
	Hours                                 int
	Now, From, First, Last, Oldest        int64
	Total, Passed, Blocked, Warnings, Bad int64
	Truncated                             bool
	Unknown                               struct{ Ms, Probe, Wait int64 }
	Kinds                                 []struct {
		Kind  string
		Count int64
		Ms    statsDistribution
	}
	Wait   struct{ N, WaitMs, TotalMs int64 }
	Stages []struct {
		Stage string
		Ms    statsDistribution
	}
	Failures []struct {
		Stage, Reason string
		Curl          int
		Count         int64
	}
	Causes []struct {
		Cause string
		Count int64
	}
	Notes []struct {
		Note  string
		Count int64
	}
}

// valid rejects any label outside the fixed vocabularies, so no archived text reaches the panel.
func (s preflightStats) valid(hours int) bool {
	if s.Version != 1 || s.Hours != hours || !slices.Contains([]string{"ok", "empty", "unavailable"}, s.State) {
		return false
	}
	stages := []string{"wait", "slow", "local", "system", "zone", "git", "npm", "routes", "-4", "-6", "guard", "recheck", "decision"}
	reasons := []string{"", "mismatch", "command", "controller", "tun", "node", "asn", "domain", "setup", "error", "no_route", "unknown"}
	for _, row := range s.Kinds {
		if !slices.Contains([]string{"all", "live", "cache", "shared", "unknown"}, row.Kind) {
			return false
		}
	}
	for _, row := range s.Stages {
		if !slices.Contains(stages, row.Stage) {
			return false
		}
	}
	for _, row := range s.Failures {
		if !slices.Contains(stages, row.Stage) || !slices.Contains(reasons, row.Reason) {
			return false
		}
	}
	for _, row := range s.Causes {
		if row.Cause != "unknown" && !slices.Contains(preflightCauses, row.Cause) {
			return false
		}
	}
	for _, row := range s.Notes {
		if !slices.Contains(preflightNotes, row.Note) {
			return false
		}
	}
	return true
}

// The buffer is a named field: an embedded one would expose ReadFrom and bypass the limit.
type cappedBuffer struct{ data bytes.Buffer }

func (b *cappedBuffer) Write(p []byte) (int, error) {
	if b.data.Len()+len(p) > statsLimit {
		return 0, errStats
	}
	return b.data.Write(p)
}

func privatePath(path string, dir bool) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || int(st.Uid) != os.Getuid() || info.Mode().Perm()&0077 != 0 ||
		(dir && !info.IsDir()) || (!dir && (!info.Mode().IsRegular() || st.Nlink != 1)) {
		return errStats
	}
	return nil
}

func readPreflightStats(ctx context.Context, dir string, hours int) (preflightStats, error) {
	empty := preflightStats{Version: 1, State: "empty", Hours: hours, Now: time.Now().UnixMilli()}
	db := filepath.Join(dir, ".details-v1.sqlite")
	for _, p := range []struct {
		path string
		dir  bool
	}{{dir, true}, {db, false}} {
		if err := privatePath(p.path, p.dir); os.IsNotExist(err) {
			return empty, nil
		} else if err != nil {
			empty.State = "unavailable"
			return empty, nil
		}
	}
	ctx, cancel := context.WithTimeout(ctx, statsTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/usr/bin/python3", "-I", "-", "--json", "--hours", strconv.Itoa(hours), "--db", db)
	// The reader needs no proxy, credential or profile variables.
	cmd.Env = []string{"LC_ALL=C"}
	cmd.Dir = "/"
	cmd.Stdin = strings.NewReader(preflightStatsScript)
	var out cappedBuffer
	cmd.Stdout = &out
	cmd.WaitDelay = time.Second
	if err := cmd.Run(); err != nil {
		return preflightStats{}, errStats
	}
	var s preflightStats
	decoder := json.NewDecoder(&out.data)
	decoder.DisallowUnknownFields()
	if decoder.Decode(&s) != nil || !s.valid(hours) {
		return preflightStats{}, errStats
	}
	return s, nil
}

// PreflightStats aggregates the local archive on demand. It is separate from the
// two-second Preflight refresh, runs one reader at a time and reuses a recent result.
func (v *Service) PreflightStats(hours int) (preflightStats, error) {
	if hours != 24 && hours != 48 {
		return preflightStats{}, errors.New("统计范围只支持 24 或 48 小时")
	}
	v.mu.Lock()
	if v.quitting || v.source == nil {
		v.mu.Unlock()
		return preflightStats{}, stale
	}
	ctx := v.ctx
	v.active.Add(1)
	v.mu.Unlock()
	defer v.active.Done()

	v.statsMu.Lock()
	defer v.statsMu.Unlock()
	if ctx.Err() != nil {
		return preflightStats{}, stale
	}
	if s, ok := v.statsRecent[hours]; ok {
		// A negative age means the wall clock moved back; scan again instead of extending the reuse.
		if age := time.Since(time.UnixMilli(s.Now)); age >= 0 && age < statsReuse {
			return s, nil
		}
	}
	s, err := readPreflightStats(ctx, filepath.Join(v.dir, "preflight"), hours)
	if ctx.Err() != nil {
		return preflightStats{}, stale
	}
	if err != nil {
		return preflightStats{}, err
	}
	if v.statsRecent == nil {
		v.statsRecent = map[int]preflightStats{}
	}
	v.statsRecent[hours] = s
	return s, nil
}
