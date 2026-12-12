package main

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/forsakesoul/RouteCheck/internal/release"
)

func TestReleaseHistory(t *testing.T) {
	data, err := os.ReadFile("mygo.json")
	if err != nil {
		t.Fatal(err)
	}
	var cfg struct{ Version string }
	if err = json.Unmarshal(data, &cfg); err != nil {
		t.Fatal(err)
	}
	u := Updates{dir: t.TempDir(), current: cfg.Version}
	info, err := u.Version()
	if err != nil || len(info.History) == 0 || info.History[0].Version != cfg.Version || info.History[len(info.History)-1].Version != "0.0.1" || strings.Count(changelog, "\n## ") != 1 {
		t.Fatalf("mygo.json and CHANGELOG.md disagree: %v %v", info, err)
	}
	if info.Auto {
		t.Fatal("unexpected startup network access")
	}
	for _, on := range []bool{true, false, false} {
		if err := u.CheckOnLaunch(on); err != nil {
			t.Fatal(err)
		}
		reloaded := Updates{dir: u.dir}
		if state, err := reloaded.Version(); err != nil || state.Auto != on {
			t.Fatalf("saved startup preference: %v %v", state, err)
		}
	}
}

func TestCrossVersionUpdates(t *testing.T) {
	const notes = "- 三\r\n\r\n### 0.0.2\r\n- 二\r\n### 0.0.1\r\n- 一"
	for _, tc := range []struct {
		current string
		want    []Release
	}{
		{"0.0.1", []Release{{"0.0.3", "- 三"}, {"0.0.2", "- 二"}}},
		{"0.0.2", []Release{{"0.0.3", "- 三"}}},
	} {
		t.Run(tc.current, func(t *testing.T) {
			up := &release.Manifest{Version: "0.0.3", Notes: notes}
			u := Updates{current: tc.current, check: func(context.Context) (*release.Manifest, error) { return up, nil }}
			if u.Install(t.Context(), "0.0.3") == nil {
				t.Fatal("installed before check")
			}
			got, err := u.Check(t.Context())
			if err != nil || !slices.Equal(got, tc.want) || u.pending != up {
				t.Fatalf("changes %v %v", got, err)
			}
			if u.Install(t.Context(), "0.0.4") == nil {
				t.Fatal("unexpected install target")
			}
			up = nil
			got, err = u.Check(t.Context())
			if err != nil || len(got) != 0 || u.pending != nil || u.Install(t.Context(), "0.0.3") == nil {
				t.Fatal("stale install allowed")
			}
		})
	}
	if got, err := changesSince("0.0.9", "0.0.10", "ten\n### 0.0.9\nnine"); err != nil || len(got) != 1 {
		t.Fatal("numeric order", err)
	}
}

func TestIncompleteUpdateHistory(t *testing.T) {
	for _, notes := range []string{
		"latest only", "latest\n## 0.0.1\nold", "latest\n### 0.0.2\n\n### 0.0.1\nold",
		"latest\n### 0.0.3\nduplicate\n### 0.0.1\nold", "latest\n### 0.1.0\nfuture\n### 0.0.1\nold", "latest\n### invalid\nold",
	} {
		u := Updates{current: "0.0.1", pending: &release.Manifest{}, check: func(context.Context) (*release.Manifest, error) {
			return &release.Manifest{Version: "0.0.3", Notes: notes}, nil
		}}
		if _, err := u.Check(t.Context()); !errors.Is(err, errHistory) || u.pending != nil {
			t.Errorf("accepted incomplete notes: %q", notes)
		}
	}
}

func TestUpdateDiagnostics(t *testing.T) {
	u := Updates{dir: "mygo.json", check: func(context.Context) (*release.Manifest, error) { return nil, context.DeadlineExceeded }}
	if info, err := u.Version(); err != nil || info.Auto || !strings.Contains(info.Warning, "偏好") {
		t.Error("preference error lost")
	}
	if _, err := u.Check(t.Context()); err == nil || !strings.Contains(err.Error(), "超时") {
		t.Errorf("timeout: %v", err)
	}
	for _, tc := range []struct{ msg, want string }{{"the update is not signed with the app's key", "签名验证失败"}, {"GET https://example.org/?token=secret: 404 Not Found", "未找到发布文件"}} {
		err := updateFailure("安装更新", errors.New(tc.msg))
		if !strings.Contains(err.Error(), tc.want) || strings.Contains(err.Error(), "secret") {
			t.Fatal(err)
		}
	}
}
