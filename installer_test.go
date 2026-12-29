package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/forsakesoul/RouteCheck/internal/release"
)

func signedFixture(t *testing.T, archive []byte, version string) (release.Config, *release.Manifest) {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	c := config
	c.Updates.PublicKey = pub
	c.Version = version
	sum := sha256.Sum256(archive)
	m := &release.Manifest{Version: version, Notes: "test", Size: int64(len(archive)), URL: fmt.Sprintf("%sdownload/v%s/routecheck-%s-darwin-%s.tar.gz", c.Base(), version, version, runtime.GOARCH), Signature: base64.StdEncoding.EncodeToString(ed25519.Sign(key, sum[:]))}
	if err = m.Sign(c, runtime.GOARCH, archive, key); err != nil {
		t.Fatal(err)
	}
	c.Version = "0.0.1"
	return c, m
}

func TestSignedManifest(t *testing.T) {
	c, m := signedFixture(t, []byte("test"), "0.0.2")
	for _, edit := range []func(*release.Manifest){
		func(x *release.Manifest) { x.URL = "http://127.0.0.1/test" },
		func(x *release.Manifest) { x.Version = "9.0.0" },
		func(x *release.Manifest) { x.Notes += "!" },
		func(x *release.Manifest) { x.Platform = "other" },
		func(x *release.Manifest) { x.SHA256 = "other" },
		func(x *release.Manifest) { x.ManifestSignature = "" },
	} {
		changed := *m
		edit(&changed)
		if changed.Verify(c, runtime.GOARCH) == nil {
			t.Fatal("accepted altered manifest")
		}
	}
	for url, allowed := range map[string]bool{m.URL: true, "https://release-assets.githubusercontent.com/file": true, "https://example.org/file": false, "http://localhost/file": false, "https://github.com/other/repo/releases/download/x": false, "https://github.com:1234/file": false} {
		req, err := http.NewRequest("GET", url, nil)
		if err != nil || (allowReleaseRedirect(req, nil) == nil) != allowed {
			t.Error(url)
		}
	}
}

// Only temporary bundles and an ephemeral key participate in this test.
func TestVerifiedBundleSwap(t *testing.T) {
	makeApp := func(version string) string {
		root := t.TempDir()
		app := filepath.Join(root, "RouteCheck.app")
		mac := filepath.Join(app, "Contents/MacOS")
		if err := os.MkdirAll(mac, 0755); err != nil {
			t.Fatal(err)
		}
		plist := fmt.Sprintf("<plist version=\"1.0\"><dict><key>CFBundleIdentifier</key><string>%s</string><key>CFBundleShortVersionString</key><string>%s</string><key>CFBundleExecutable</key><string>RouteCheck</string><key>CFBundlePackageType</key><string>APPL</string></dict></plist>", config.Identifier, version)
		if err := os.WriteFile(filepath.Join(app, "Contents/Info.plist"), []byte(plist), 0644); err != nil {
			t.Fatal(err)
		}
		exe, err := os.Executable()
		if err != nil {
			t.Fatal(err)
		}
		if err = exec.Command("/bin/cp", exe, filepath.Join(mac, "RouteCheck")).Run(); err != nil {
			t.Fatal(err)
		}
		if out, err := exec.Command("/usr/bin/codesign", "--force", "--sign", "-", app).CombinedOutput(); err != nil {
			t.Fatal(err, string(out))
		}
		return app
	}
	target := makeApp("0.0.1")
	next := makeApp("0.0.2")
	cmd := exec.Command("/usr/bin/tar", "-czf", "-", "-C", filepath.Dir(next), "RouteCheck.app")
	cmd.Env = []string{"COPYFILE_DISABLE=1"}
	raw, err := cmd.Output()
	if err != nil {
		t.Fatal(err)
	}
	c, wrong := signedFixture(t, raw, "0.0.3")
	if replaceBundle(t.Context(), target, bytes.NewReader(raw), wrong, c, &transfer{}) == nil {
		t.Fatal("signed archive version mismatch")
	}
	c, m := signedFixture(t, raw, "0.0.2")
	if replaceBundle(t.Context(), target, bytes.NewReader(raw[:len(raw)-1]), m, c, &transfer{}) == nil {
		t.Fatal("truncated archive")
	}
	if err = verifyBundle(t.Context(), target, c.Identifier, "0.0.1"); err != nil {
		t.Fatal("original changed", err)
	}
	for _, installed := range []string{"0.0.2", "0.0.3"} {
		other := c
		other.Version = installed
		if replaceBundle(t.Context(), target, bytes.NewReader(raw), m, other, &transfer{}) != release.Invalid {
			t.Fatal("accepted same or older version")
		}
	}
	u := new(Updates)
	u.transfer.begin(m.Size, nil)
	if err = replaceBundle(t.Context(), target, bytes.NewReader(raw), m, c, &u.transfer); err != nil {
		t.Fatal(err)
	}
	if got := u.Progress(); got.Received != m.Size || got.Stage != "替换应用" || got.Cancelable {
		t.Fatal(got)
	}
	if err = verifyBundle(t.Context(), target, c.Identifier, "0.0.2"); err != nil {
		t.Fatal(err)
	}
}

// Keep a transfer open while the installer owns its lock, as happens when a
// response stops midway. Progress and cancellation must not wait for the lock.
func TestProgressDuringStalledDownload(t *testing.T) {
	u := new(Updates)
	ctx, cancel := context.WithCancelCause(t.Context())
	defer cancel(nil)
	data := []byte("abcdefgh")
	c, m := signedFixture(t, data, "0.0.2")
	u.transfer.begin(m.Size, cancel)
	id := u.Progress().ID
	dir := t.TempDir()
	target := filepath.Join(dir, "RouteCheck.app")
	reader, writer := io.Pipe()
	defer reader.Close()
	defer writer.Close()
	done := make(chan error, 1)
	context.AfterFunc(ctx, func() { writer.CloseWithError(context.Cause(ctx)) })
	u.mu.Lock()
	go func() {
		defer u.mu.Unlock()
		done <- replaceBundle(ctx, target, reader, m, c, &u.transfer)
	}()
	if _, err := writer.Write(data[:4]); err != nil {
		t.Fatal(err)
	}
	limit := time.Now().Add(2 * time.Second)
	for u.Progress().Received != 4 && time.Now().Before(limit) {
		time.Sleep(time.Millisecond)
	}
	s := u.Progress()
	if s.Received != 4 || s.Total != 8 || !s.Cancelable || s.Stage != "下载更新包" {
		t.Fatal(s)
	}
	if u.transfer.stop(id, errStalled) || !u.CancelDownload(id) {
		t.Fatal("cancellation unavailable")
	}
	select {
	case err := <-done:
		if !errors.Is(err, errDownloadCanceled) {
			t.Fatalf("unexpected result: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("blocked on read")
	}
	if files, err := os.ReadDir(dir); err != nil || len(files) != 0 {
		t.Fatal("incomplete archive retained")
	}
	next, stop := context.WithCancelCause(t.Context())
	defer stop(nil)
	u.transfer.begin(8, stop)
	if u.CancelDownload(id) || u.Progress().Received != 0 {
		t.Fatal("stale cancel or bytes")
	}
	u.transfer.mu.Lock()
	u.transfer.last = time.Now().Add(-stallTimeout)
	u.transfer.mu.Unlock()
	if !u.transfer.stop(u.Progress().ID, errStalled) || !errors.Is(context.Cause(next), errStalled) {
		t.Fatal("stall did not abort")
	}
}
