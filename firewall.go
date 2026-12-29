package main

import (
	"context"
	_ "embed"
	"errors"
	"os/exec"
	"regexp"
	"strings"
	"sync"
	"time"
)

//go:embed firewall.sh
var firewallScript string

var tunName = regexp.MustCompile(`^utun[0-9]{1,5}$`)
var firewallLock sync.Mutex

// Only the fixed operations below cross the privilege boundary. Never pass a
// profile, path, shell fragment or a caller-supplied interface to the shell.
func firewallCommand(action, device string) (string, error) {
	switch action {
	case "enable":
		if !tunName.MatchString(device) {
			return "", errors.New("无法确认 TUN 接口")
		}
	case "status", "disable":
		device = ""
	default:
		return "", errors.New("不支持的操作")
	}
	return "action=" + action + "\ndevice=" + device + "\n" + firewallScript, nil
}

func (v *Service) Firewall(action string) (string, error) {
	if !firewallLock.TryLock() {
		return "", errors.New("已有防护操作正在进行")
	}
	defer firewallLock.Unlock()
	device := ""
	if action == "enable" {
		v.mu.Lock()
		s, ctx := v.source, v.ctx
		v.mu.Unlock()
		if s == nil {
			return "", stale
		}
		_, _, socket, err := clientPaths(ctx)
		if err != nil {
			return "", err
		}
		var live struct {
			Mode string
			Tun  struct {
				Enable bool
				Device string
			}
		}
		if localGet(ctx, socket, "configs", &live) != nil || live.Mode != "rule" || !live.Tun.Enable || ctx.Err() != nil {
			return "", errors.New("需要运行中的规则模式和 TUN，未更改防护")
		}
		device = live.Tun.Device
	}
	script, err := firewallCommand(action, device)
	if err != nil {
		return "", err
	}
	// A native confirmation is required even when macOS caches admin consent.
	prompt := map[string]string{"enable": "启用全机 Anthropic 网段防护，仅允许通过 " + device + " 访问这两个网段。", "status": "只读核对系统 PF 和 RouteCheck 防护规则。", "disable": "移除 RouteCheck 网段防护，恢复这两个网段的直连能力。"}[action]
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	out, err := exec.CommandContext(ctx, "/usr/bin/osascript", "-e", `on run argv
 display dialog (item 1 of argv) buttons {"取消", "继续"} default button "取消" cancel button "取消" with title "RouteCheck · 系统防护"
 return do shell script (item 2 of argv) with administrator privileges
end run`, prompt, script).Output()
	if err != nil {
		return "", errors.New("操作取消或未完成，防护状态未知。请重新核对系统规则")
	}
	return strings.TrimSpace(string(out)), nil
}
