package main

import (
	"context"
	_ "embed"
	"errors"
	"github.com/egoist/mygo"
	"io"
	"log"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/forsakesoul/RouteCheck/internal/release"
)

//go:embed CHANGELOG.md
var changelog string

type Release struct {
	Version string
	Notes   string
}

var errHistory = errors.New("更新说明不完整，无法核对跨版本变更。请稍后重试")

// Only stable, three-part release numbers enter the update channel.
func versionParts(v string) []int {
	fields := strings.Split(v, ".")
	if len(fields) != 3 {
		return nil
	}
	nums := make([]int, 3)
	for i, f := range fields {
		n, err := strconv.Atoi(f)
		if err != nil || n < 0 || strconv.Itoa(n) != f {
			return nil
		}
		nums[i] = n
	}
	return nums
}

// MyGo strips the first ## heading. Keep older releases under ### so the
// manifest carries the whole history, including the installed version as anchor.
func releaseHistory(text string) ([]Release, error) {
	var all []Release
	var prev []int
	for section := range strings.SplitSeq(strings.ReplaceAll(text, "\r\n", "\n"), "\n### ") {
		version, body, ok := strings.Cut(section, "\n")
		next := versionParts(version)
		body = strings.TrimSpace(body)
		if !ok || next == nil || body == "" || strings.Contains("\n"+body, "\n## ") || (prev != nil && slices.Compare(next, prev) >= 0) {
			return nil, errHistory
		}
		all = append(all, Release{version, body})
		prev = next
	}
	return all, nil
}

func changesSince(current, latest, notes string) ([]Release, error) {
	if versionParts(latest) == nil {
		return nil, errHistory
	}
	all, err := releaseHistory(latest + "\n" + notes)
	if err != nil {
		return nil, err
	}
	for i, r := range all {
		if i > 0 && r.Version == current {
			return all[:i], nil
		}
	}
	return nil, errHistory
}

type Updates struct {
	dir, current string
	check        func(context.Context) (*release.Manifest, error)
	mu           sync.Mutex
	pending      *release.Manifest
	installed    string
	installing   atomic.Bool
	transfer     transfer
}

type VersionInfo struct {
	Current string
	History []Release
	Auto    bool
	Enabled bool
	Warning string
}

func (u *Updates) Version() (VersionInfo, error) {
	_, text, _ := strings.Cut(changelog, "\n## ")
	history, parseErr := releaseHistory(text)
	if parseErr != nil {
		return VersionInfo{}, parseErr
	}
	info := VersionInfo{Current: u.current, History: history, Enabled: mygo.Updater.Enabled()}
	file, err := os.Lstat(filepath.Join(u.dir, "check-on-launch"))
	switch {
	case errors.Is(err, os.ErrNotExist):
	case err != nil:
		info.Warning = updateFailure("读取启动检查偏好", err).Error()
	case !file.Mode().IsRegular():
		info.Warning = "启动检查偏好文件类型异常，已停用自动检查"
	default:
		info.Auto = true
	}
	return info, nil
}

func (u *Updates) CheckOnLaunch(enabled bool) (err error) {
	defer func() {
		if err != nil {
			err = updateFailure("保存启动检查偏好", err)
		}
	}()
	path := filepath.Join(u.dir, "check-on-launch")
	if !enabled {
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			return err
		}
		return nil
	}
	if err := os.MkdirAll(u.dir, 0700); err != nil {
		return err
	}
	return writeAtomic(path, []byte("1\n"))
}

// Updater errors can contain signed URLs and local paths. Keep those out of logs and UI.
func updateFailure(stage string, err error) error {
	reason := "请检查网络或稍后重试"
	var network net.Error
	switch {
	case errors.Is(err, io.ErrUnexpectedEOF):
		reason = "下载内容不完整，请重试"
	case errors.Is(err, errStalled):
		reason = "连续 45 秒未收到数据，请检查网络后重试"
	case errors.Is(err, context.DeadlineExceeded) || errors.As(err, &network) && network.Timeout():
		reason = "请求超时，请稍后重试"
	case errors.Is(err, os.ErrPermission):
		reason = "没有访问权限，请检查目录权限"
	case errors.Is(err, syscall.ENOSPC):
		reason = "磁盘空间不足"
	case errors.Is(err, syscall.ENOTDIR):
		reason = "配置路径不是目录"
	case errors.Is(err, release.Invalid):
		reason = "更新来源、签名或应用身份验证失败，已拒绝更新"
	case strings.Contains(err.Error(), "the update is not signed with the app's key"):
		reason = "更新包签名验证失败，已拒绝安装"
	case strings.Contains(err.Error(), "404 Not Found"):
		reason = "未找到发布文件，请确认版本已公开发布"
	case strings.HasSuffix(stage, "启动检查偏好"):
		reason = "请检查本机配置目录"
	case stage == "安装更新":
		reason = "请检查下载、磁盘空间和应用写入权限"
	}
	log.Printf("RouteCheck %s失败 (%T) %s", stage, err, reason)
	return errors.New(stage + "失败，" + reason)
}

var errUpdating = errors.New("正在处理更新，请稍候")

func (u *Updates) Check(ctx context.Context) ([]Release, error) {
	if !u.mu.TryLock() {
		return nil, errUpdating
	}
	defer u.mu.Unlock()
	if u.installed != "" {
		return nil, errors.New("更新已安装，请退出并重新打开应用")
	}
	u.pending = nil
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	up, err := u.check(ctx)
	if errors.Is(err, mygo.ErrUpdatesDisabled) {
		return nil, errors.New("当前构建不支持更新或安装位置不可写")
	}
	if err != nil {
		return nil, updateFailure("读取 GitHub 更新清单", err)
	}
	if up == nil {
		return []Release{}, nil
	}
	if versionParts(u.current) == nil || versionParts(up.Version) == nil {
		return nil, errHistory
	}
	if !newerVersion(up.Version, u.current) {
		return []Release{}, nil
	}
	changes, err := changesSince(u.current, up.Version, up.Notes)
	if err != nil {
		return nil, err
	}
	u.pending = up
	return changes, nil
}

// Only the native updater retains the checked archive URL and signature.
func (u *Updates) Install(ctx context.Context, version string) error {
	if !u.mu.TryLock() {
		return errUpdating
	}
	defer u.mu.Unlock()
	if u.pending == nil || u.pending.Version != version {
		return errors.New("没有匹配的更新，请重新检查")
	}
	u.installing.Store(true)
	defer u.installing.Store(false)
	up := u.pending
	u.pending = nil
	ctx, cancel := context.WithTimeout(ctx, 10*time.Minute)
	defer cancel()
	ctx, stop := context.WithCancelCause(ctx)
	defer stop(nil)
	u.transfer.begin(up.Size, stop)
	go u.watchDownload(ctx, u.Progress().ID)
	if err := installRelease(ctx, up, u.current, &u.transfer); err != nil {
		phase := u.Progress().Stage
		u.transfer.stage("已停止")
		if cause := context.Cause(ctx); cause != nil {
			err = cause
		}
		if errors.Is(err, errDownloadCanceled) {
			return errDownloadCanceled
		}
		return updateFailure(phase, err)
	}
	u.transfer.stage("安装完成")
	u.installed = version
	return nil
}
