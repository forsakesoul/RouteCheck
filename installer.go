package main

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"debug/macho"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"

	"github.com/egoist/mygo"
	"github.com/forsakesoul/RouteCheck/internal/release"
	"golang.org/x/sys/unix"
)

//go:embed mygo.json
var configJSON []byte
var config release.Config

func init() {
	if err := json.Unmarshal(configJSON, &config); err != nil {
		panic(err)
	}
}

func allowReleaseRedirect(req *http.Request, via []*http.Request) error {
	u := req.URL
	if len(via) >= 5 || u.Scheme != "https" || u.User != nil || u.Port() != "" {
		return release.Invalid
	}
	switch u.Host {
	case "github.com":
		if strings.HasPrefix(u.Path, "/"+config.Updates.GitHub+"/releases/download/") {
			return nil
		}
	case "release-assets.githubusercontent.com", "objects.githubusercontent.com":
		return nil
	}
	return release.Invalid
}

func releaseGet(ctx context.Context, url string) (io.ReadCloser, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "RouteCheck/"+config.Version)
	client := http.Client{CheckRedirect: allowReleaseRedirect}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		resp.Body.Close()
		return nil, fmt.Errorf("GitHub: %s", resp.Status)
	}
	return resp.Body, nil
}

func checkRelease(ctx context.Context) (*release.Manifest, error) {
	if !mygo.Updater.Enabled() {
		return nil, mygo.ErrUpdatesDisabled
	}
	body, err := releaseGet(ctx, config.Base()+"latest/download/update-darwin-"+runtime.GOARCH+".json")
	if err != nil {
		return nil, err
	}
	defer body.Close()
	data, err := io.ReadAll(io.LimitReader(body, (1<<20)+1))
	if err != nil {
		return nil, err
	}
	var m release.Manifest
	if len(data) > 1<<20 || json.Unmarshal(data, &m) != nil || m.Verify(config, runtime.GOARCH) != nil {
		return nil, release.Invalid
	}
	return &m, nil
}

func newerVersion(next, current string) bool {
	n, c := versionParts(next), versionParts(current)
	return n != nil && c != nil && slices.Compare(n, c) > 0
}

func installRelease(ctx context.Context, m *release.Manifest, current string, progress *transfer) error {
	if err := m.Verify(config, runtime.GOARCH); err != nil {
		return err
	}
	if current != config.Version || !newerVersion(m.Version, current) {
		return release.Invalid
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	exe, err = filepath.EvalSymlinks(exe)
	if err != nil {
		return err
	}
	target := filepath.Dir(filepath.Dir(filepath.Dir(exe)))
	if !strings.HasSuffix(target, ".app") || exe != filepath.Join(target, "Contents/MacOS/RouteCheck") {
		return release.Invalid
	}
	body, err := releaseGet(ctx, m.URL)
	if err != nil {
		return err
	}
	defer body.Close()
	return replaceBundle(ctx, target, body, m, config, progress)
}

func replaceBundle(ctx context.Context, target string, body io.Reader, m *release.Manifest, c release.Config, progress *transfer) error {
	if !newerVersion(m.Version, c.Version) || m.Verify(c, runtime.GOARCH) != nil {
		return release.Invalid
	}
	work, err := os.MkdirTemp(filepath.Dir(target), ".routecheck-update-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(work)
	file, err := os.Create(filepath.Join(work, "archive"))
	if err != nil {
		return err
	}
	defer file.Close()
	hash := sha256.New()
	progress.stage("下载更新包")
	n, err := io.Copy(io.MultiWriter(file, hash, progress), io.LimitReader(body, m.Size+1))
	if err != nil {
		return err
	}
	if err = ctx.Err(); err != nil {
		return err
	}
	if n < m.Size {
		return io.ErrUnexpectedEOF
	}
	progress.stage("校验更新包签名")
	if n != m.Size || m.VerifyArchive(c, hash.Sum(nil)) != nil {
		return release.Invalid
	}
	if _, err = file.Seek(0, 0); err != nil {
		return err
	}
	progress.stage("解压更新包")
	if err = unpackBundle(file, work); err != nil {
		return err
	}
	next := filepath.Join(work, "RouteCheck.app")
	progress.stage("验证应用签名与版本")
	if err = verifyBundle(ctx, next, c.Identifier, m.Version); err != nil {
		return err
	}
	if err = verifyBundle(ctx, target, c.Identifier, c.Version); err != nil {
		return err
	}
	if err = ctx.Err(); err != nil {
		return err
	}
	progress.stage("替换应用")
	// Atomic exchange keeps the current app in place on any failure.
	return unix.RenamexNp(next, target, unix.RENAME_SWAP)
}

func unpackBundle(file io.Reader, work string) error {
	gz, err := gzip.NewReader(file)
	if err != nil {
		return err
	}
	defer gz.Close()
	reader := tar.NewReader(io.LimitReader(gz, 512<<20))
	for {
		h, err := reader.Next()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		if !filepath.IsLocal(h.Name) || !strings.HasPrefix(h.Name, "RouteCheck.app/") || strings.Contains(h.Name, "../") {
			return release.Invalid
		}
		path := filepath.Join(work, h.Name)
		switch h.Typeflag {
		case tar.TypeDir:
			if err = os.Mkdir(path, 0755); err != nil {
				return err
			}
		case tar.TypeReg:
			f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, h.FileInfo().Mode().Perm()&0755)
			if err != nil {
				return err
			}
			_, copyErr := io.Copy(f, reader)
			if err = errors.Join(copyErr, f.Close()); err != nil {
				return err
			}
		default:
			return release.Invalid
		}
	}
}

func verifyBundle(ctx context.Context, bundle, id, version string) error {
	plist := filepath.Join(bundle, "Contents/Info.plist")
	for field, want := range map[string]string{"CFBundleIdentifier": id, "CFBundleShortVersionString": version, "CFBundleExecutable": "RouteCheck"} {
		raw, err := exec.CommandContext(ctx, "/usr/bin/plutil", "-extract", field, "raw", plist).Output()
		if err != nil || strings.TrimSpace(string(raw)) != want {
			return release.Invalid
		}
	}
	cpu := macho.CpuArm64
	if runtime.GOARCH == "amd64" {
		cpu = macho.CpuAmd64
	}
	bin, err := macho.Open(filepath.Join(bundle, "Contents/MacOS/RouteCheck"))
	if err != nil {
		return release.Invalid
	}
	bin.Close()
	if bin.Cpu != cpu {
		return release.Invalid
	}
	if exec.CommandContext(ctx, "/usr/bin/codesign", "--verify", "--deep", "--strict", bundle).Run() != nil {
		return release.Invalid
	}
	return nil
}
