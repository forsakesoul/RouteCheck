package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/egoist/mygo"
	"gopkg.in/yaml.v3"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode/utf8"
)

type Service struct {
	mu        sync.Mutex
	active    sync.WaitGroup
	quitting  bool
	dir       string
	source    *source
	cancel    context.CancelFunc
	ctx       context.Context
	epoch     int
	approvals map[string]approval
	undo      []Plan
	baseline  []Plan

	statsMu     sync.Mutex
	statsRecent map[int]preflightStats
}
type approval struct {
	plan  Plan
	when  time.Time
	token string
}
type State struct {
	Snapshot Snapshot
	Saved    []Plan
	CanUndo  bool
}
type Request struct {
	Plan    Plan
	Receipt string
}

var stale = errors.New("配置、权限或检查状态已变化，请刷新并重新检查")
var probeFn = probe
var loadSourceFn = loadSource

func (v *Service) Revoke() {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.clear()
}
func (v *Service) clear() {
	if v.cancel != nil {
		v.cancel()
	}
	v.source = nil
	v.approvals = nil
	v.epoch++
}

// Admission and shutdown share the lock so no new probe can race Wait.
func (v *Service) shutdown() {
	v.mu.Lock()
	v.quitting = true
	v.clear()
	v.mu.Unlock()
	v.active.Wait()
}

func (v *Service) Authorize() (State, error) {
	v.mu.Lock()
	if v.quitting {
		v.mu.Unlock()
		return State{}, stale
	}
	v.clear()
	ctx, cancel := context.WithCancel(context.Background())
	v.ctx = ctx
	v.cancel = cancel
	v.mu.Unlock()
	s, e := loadSourceFn(ctx)
	v.mu.Lock()
	defer v.mu.Unlock()
	if ctx.Err() != nil {
		return State{}, stale
	}
	if e != nil {
		return State{}, e
	}
	saved, e := v.saved()
	if e != nil {
		return State{}, e
	}
	if !reflect.DeepEqual(saved, v.baseline) {
		v.undo = nil
	}
	v.baseline = saved
	v.source = s
	v.approvals = map[string]approval{}
	return State{s.Snapshot, saved, v.undo != nil}, nil
}
func (v *Service) saved() ([]Plan, error) {
	raw, e := readRegularFile(filepath.Join(v.dir, "personal.yaml"), 64<<10)
	if os.IsNotExist(e) {
		return []Plan{}, nil
	}
	if e != nil {
		return nil, e
	}
	b, e := decodeBundle(raw)
	return b.Plans, e
}
func (v *Service) ValidateCondition(c Condition) error { return c.validate() }

// Only refresh before presenting the path for consent. Check and Apply
// still reject changes after the user has seen the preview.
func (v *Service) RefreshForPreview() (*Snapshot, error) {
	v.mu.Lock()
	old, ctx, id := v.source, v.ctx, v.epoch
	v.mu.Unlock()
	if old == nil {
		return nil, stale
	}
	fresh, err := loadSourceFn(ctx)
	if err != nil {
		return nil, err
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	if ctx.Err() != nil || v.source != old || v.epoch != id {
		return nil, stale
	}
	if old.Revision == fresh.Revision {
		return nil, nil
	}
	v.source = fresh
	v.epoch++
	v.approvals = map[string]approval{}
	return &fresh.Snapshot, nil
}

func (v *Service) Preview(p Plan) ([]string, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.source == nil {
		return nil, stale
	}
	_, changes, e := v.source.draft(p)
	return changes, e
}
func (v *Service) Lookup(app, host string) (string, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.source == nil {
		return "", stale
	}
	if !validDomain(host) || appIndex(app) < 0 {
		return "", errors.New("请输入域名，不含网址路径")
	}
	i, target := v.source.match(app, host)
	if i < 0 {
		return "没有可确认的本地匹配项", nil
	}
	node := v.source.resolve(target)
	path := strings.Join(node.Hops, " → ")
	if path == "" {
		path = target
	}
	dns := v.source.dnsTarget(host)
	if dns == "" {
		dns = "无法确认"
	}
	return fmt.Sprintf("预测 #%d　%s　·　路径 %s　·　DNS 策略 %s", i+1, v.source.rules[i], path, dns), nil
}
func (v *Service) Invalidate(app string) {
	v.mu.Lock()
	defer v.mu.Unlock()
	delete(v.approvals, app)
	v.epoch++
}
func (v *Service) checkSameSource(ctx context.Context, s *source, id int) error {
	err := sameSource(ctx, s)
	if err == nil {
		return nil
	}
	if ctx.Err() != nil {
		return stale
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.source != s || v.epoch != id {
		return stale
	}
	return err
}

func sameSource(ctx context.Context, s *source) error {
	fresh, e := loadSourceFn(ctx)
	if e != nil {
		return e
	}
	if fresh.Revision != s.Revision {
		return stale
	}
	return nil
}

func (v *Service) Check(p Plan) (Report, error) {
	reports, err := v.CheckBatch([]Plan{p})
	if err != nil {
		return Report{}, err
	}
	return reports[0], nil
}

func (v *Service) CheckBatch(plans []Plan) ([]Report, error) {
	v.mu.Lock()
	s, ctx := v.source, v.ctx
	if s == nil {
		v.mu.Unlock()
		return nil, stale
	}
	if len(plans) == 0 || len(plans) > len(apps) {
		v.mu.Unlock()
		return nil, errors.New("检查数量无效")
	}
	seen := make(map[string]bool, len(plans))
	for _, p := range plans {
		if appIndex(p.App) < 0 || seen[p.App] {
			v.mu.Unlock()
			return nil, errors.New("应用列表无效或存在重复")
		}
		seen[p.App] = true
	}
	for _, p := range plans {
		delete(v.approvals, p.App)
	}
	v.epoch++
	id := v.epoch
	v.active.Add(1)
	defer v.active.Done()
	v.mu.Unlock()

	drafts := make([]*source, len(plans))
	diffs := make([][]string, len(plans))
	for i, p := range plans {
		d, diff, e := s.draft(p)
		if e != nil {
			return nil, e
		}
		drafts[i] = d
		diffs[i] = diff
	}
	if e := v.checkSameSource(ctx, s, id); e != nil {
		return nil, e
	}

	type probeGroup struct {
		hops    []string
		measure Measure
	}
	var groups []probeGroup
	measures := make([]Measure, len(plans))
	for i, p := range plans {
		node := s.resolve(p.Target)
		idx := -1
		if len(node.Hops) > 0 {
			for g := range groups {
				if slices.Equal(groups[g].hops, node.Hops) {
					idx = g
					break
				}
			}
		}
		if idx >= 0 {
			measures[i] = groups[idx].measure
			continue
		}
		if ctx.Err() != nil {
			return nil, stale
		}
		m := probeFn(ctx, s, node)
		measures[i] = m
		if len(node.Hops) > 0 {
			groups = append(groups, probeGroup{hops: node.Hops, measure: m})
		}
	}

	reports := make([]Report, len(plans))
	anyPass := false
	for i, p := range plans {
		r := evaluate(drafts[i], p, measures[i])
		r.Changes = diffs[i]
		reports[i] = r
		if r.Pass {
			anyPass = true
		}
	}
	if anyPass {
		if e := v.checkSameSource(ctx, s, id); e != nil {
			return nil, e
		}
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.source != s || v.epoch != id || ctx.Err() != nil {
		return nil, stale
	}
	now := time.Now()
	for i, p := range plans {
		if reports[i].Pass {
			reports[i].Receipt = randomID()
			v.approvals[p.App] = approval{p, now, reports[i].Receipt}
		}
	}
	return reports, nil
}

func (v *Service) approved(batch []Request) bool {
	if v.source == nil || len(batch) == 0 || len(batch) > len(apps) {
		return false
	}
	seen := map[string]bool{}
	for _, req := range batch {
		a, ok := v.approvals[req.Plan.App]
		if !ok || seen[req.Plan.App] || a.token != req.Receipt || time.Since(a.when) > 2*time.Minute || !reflect.DeepEqual(req.Plan, a.plan) {
			return false
		}
		seen[req.Plan.App] = true
	}
	return true
}

// Only the local policy overlay is persisted. No subscription or proxy secrets are copied.
func (v *Service) Apply(batch []Request) (saved []Plan, err error) {
	v.mu.Lock()
	if !v.approved(batch) {
		v.mu.Unlock()
		return nil, stale
	}
	v.active.Add(1)
	defer v.active.Done()
	// A failed recheck must never leave reusable approvals behind.
	defer func() {
		if err != nil {
			v.mu.Lock()
			defer v.mu.Unlock()
			for _, req := range batch {
				if v.approvals[req.Plan.App].token == req.Receipt {
					delete(v.approvals, req.Plan.App)
				}
			}
		}
	}()
	s, ctx := v.source, v.ctx
	v.mu.Unlock()
	if e := sameSource(ctx, s); e != nil {
		return nil, e
	}
	current := s
	for _, req := range batch {
		d, _, e := current.draft(req.Plan)
		if e != nil {
			return nil, e
		}
		current = d
	}
	for _, req := range batch {
		p := req.Plan
		r := evaluate(current, p, probeFn(ctx, s, s.resolve(p.Target)))
		if !r.Pass {
			return nil, errors.New(p.App + " 复查未通过，原副本未更改")
		}
	}
	if e := sameSource(ctx, s); e != nil {
		return nil, e
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.source != s || !v.approved(batch) {
		return nil, stale
	}
	old, e := v.saved()
	if e != nil {
		return nil, e
	}
	if !reflect.DeepEqual(old, v.baseline) {
		return nil, stale
	}
	next := slices.Clone(old)
	for _, req := range batch {
		i := slices.IndexFunc(next, func(p Plan) bool { return p.App == req.Plan.App })
		if i < 0 {
			next = append(next, req.Plan)
		} else {
			next[i] = req.Plan
		}
	}
	if reflect.DeepEqual(old, next) {
		v.approvals = map[string]approval{}
		v.epoch++
		return old, nil
	}
	if e = v.save(next); e != nil {
		return nil, e
	}
	v.baseline = next
	v.undo = old
	v.approvals = map[string]approval{}
	v.epoch++
	return next, nil
}
func (v *Service) save(plans []Plan) error {
	if err := os.MkdirAll(v.dir, 0700); err != nil {
		return err
	}
	file := filepath.Join(v.dir, "personal.yaml")
	if len(plans) == 0 {
		return os.Remove(file)
	}
	return writeBundle(file, plans)
}
func (v *Service) Undo() ([]Plan, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.source == nil || v.undo == nil {
		return nil, errors.New("没有可撤销的副本")
	}
	current, e := v.saved()
	if e != nil {
		return nil, e
	}
	if !reflect.DeepEqual(current, v.baseline) {
		return nil, stale
	}
	old := v.undo
	if e := v.save(old); e != nil {
		return nil, e
	}
	v.baseline = old
	v.undo = nil
	v.approvals = map[string]approval{}
	v.epoch++
	return old, nil
}

func writeBundle(path string, plans []Plan) error {
	raw, err := yaml.Marshal(Bundle{1, plans})
	if err != nil {
		return err
	}
	if _, err = decodeBundle(raw); err != nil {
		return err
	}
	return writeAtomic(path, raw)
}

func writeAtomic(path string, raw []byte) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".routecheck-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err = f.Write(raw); err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	return os.Rename(f.Name(), path)
}

// Map coordinates belong to this device, never to a shareable route plan.
type Location struct {
	Name string
	Lon  float64
	Lat  float64
}

func (p Location) valid() bool {
	return strings.TrimSpace(p.Name) != "" && utf8.RuneCountInString(p.Name) <= 24 &&
		p.Lon >= -180 && p.Lon <= 180 && p.Lat >= -90 && p.Lat <= 90
}

func (v *Service) MapLocation() (*Location, error) {
	raw, err := readRegularFile(filepath.Join(v.dir, "location.json"), 4096)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var p Location
	if json.Unmarshal(raw, &p) != nil || !p.valid() {
		return nil, errors.New("本机位置无效，请重新设置")
	}
	return &p, nil
}

func (v *Service) SetMapLocation(p Location) error {
	if !p.valid() {
		return errors.New("请填写位置名称和有效的经纬度")
	}
	raw, err := json.Marshal(p)
	if err != nil {
		return err
	}
	if err = os.MkdirAll(v.dir, 0700); err != nil {
		return err
	}
	return writeAtomic(filepath.Join(v.dir, "location.json"), raw)
}

func (v *Service) ResetMapLocation() error {
	err := os.Remove(filepath.Join(v.dir, "location.json"))
	if os.IsNotExist(err) {
		return nil
	}
	return err
}

func validTheme(name string) bool {
	return name == "ocean" || name == "violet" || name == "amber"
}

func (v *Service) Theme() (string, error) {
	raw, err := readRegularFile(filepath.Join(v.dir, "theme.json"), 256)
	if os.IsNotExist(err) {
		return "ocean", nil
	}
	if err != nil {
		return "", err
	}
	var name string
	if json.Unmarshal(raw, &name) != nil || !validTheme(name) {
		return "ocean", nil
	}
	return name, nil
}

func (v *Service) SetTheme(name string) error {
	if !validTheme(name) {
		return errors.New("不支持的主题色")
	}
	raw, err := json.Marshal(name)
	if err != nil {
		return err
	}
	if err = os.MkdirAll(v.dir, 0700); err != nil {
		return err
	}
	return writeAtomic(filepath.Join(v.dir, "theme.json"), raw)
}

var yamlFilters = []mygo.FileFilter{{Name: "RouteCheck YAML", Extensions: []string{"yaml", "yml"}}}

func (v *Service) Import() ([]Plan, error) {
	paths, err := mygo.Dialog.Open(mygo.OpenDialogOptions{Title: "导入个人配置为草稿", Filters: yamlFilters})
	if err != nil || len(paths) == 0 {
		return nil, err
	}
	raw, err := readRegularFile(paths[0], 64<<10)
	if err != nil {
		return nil, errors.New("请选择不超过 64 KiB 的普通文件")
	}
	b, err := decodeBundle(raw)
	return b.Plans, err
}

func readRegularFile(path string, max int64) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() > max {
		return nil, errors.New("文件类型或大小不符合要求")
	}
	data, err := io.ReadAll(io.LimitReader(f, max+1))
	if int64(len(data)) > max {
		return nil, errors.New("文件超出大小限制")
	}
	return data, err
}

func (v *Service) exportPath(path string) (string, error) {
	denied := errors.New("请将个人配置导出到其他目录")
	parent, err := filepath.EvalSymlinks(filepath.Dir(path))
	if err != nil || !filepath.IsAbs(parent) {
		return "", denied
	}
	// Protect saved profiles even when the external app is no longer installed.
	roots := []string{v.dir}
	base := filepath.Dir(v.dir)
	entries, err := os.ReadDir(base)
	if err != nil {
		return "", denied
	}
	for _, entry := range entries {
		if ok, _ := filepath.Match("io.github.*-verge-rev.*-verge-rev", strings.ToLower(entry.Name())); ok {
			roots = append(roots, filepath.Join(base, entry.Name()))
		}
	}
	for _, root := range roots {
		protected, err := filepath.EvalSymlinks(root)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil || strings.HasPrefix(strings.ToLower(parent)+"/", strings.ToLower(protected)+"/") {
			return "", denied
		}
		target, err := os.Stat(protected)
		if err != nil {
			return "", denied
		}
		for dir := parent; dir != "/"; dir = filepath.Dir(dir) {
			info, err := os.Stat(dir)
			if err != nil || os.SameFile(target, info) {
				return "", denied
			}
		}
	}
	dest := filepath.Join(parent, filepath.Base(path))
	if info, err := os.Lstat(dest); !os.IsNotExist(err) && (err != nil || !info.Mode().IsRegular()) {
		return "", denied
	}
	return dest, nil
}

func (v *Service) Export(plans []Plan) (bool, error) {
	path, e := mygo.Dialog.Save(mygo.SaveDialogOptions{Title: "导出个人配置", DefaultPath: "RouteCheck.yaml", Filters: yamlFilters})
	if e != nil || path == "" {
		return false, e
	}
	path, e = v.exportPath(path)
	if e != nil {
		return false, e
	}
	e = writeBundle(path, plans)
	return e == nil, e
}

// The controller exposes all connections; return only the requested host's process and chain.
func (v *Service) Observe(app, host string) (string, error) {
	v.mu.Lock()
	s, ctx := v.source, v.ctx
	v.mu.Unlock()
	if s == nil {
		return "", stale
	}
	if appIndex(app) < 0 || !validDomain(host) {
		return "", errors.New("请输入域名")
	}
	var data struct {
		Connections []struct {
			Metadata struct{ Host, Process string }
			Chains   []string
			Rule     string
		}
	}
	_, _, socket, err := clientPaths(ctx)
	if err != nil {
		return "", err
	}
	if e := localGet(ctx, socket, "connections", &data); e != nil {
		return "", e
	}
	if ctx.Err() != nil {
		return "", stale
	}
	var matches []string
	for _, c := range data.Connections {
		if !strings.EqualFold(c.Metadata.Host, host) || len(c.Chains) == 0 {
			continue
		}
		slices.Reverse(c.Chains)
		process := filepath.Base(c.Metadata.Process)
		if process == "." {
			process = "进程未知"
		}
		line := process + " · " + c.Rule + " · " + strings.Join(c.Chains, " → ")
		if !slices.Contains(matches, line) {
			matches = append(matches, line)
		}
		if len(matches) == 5 {
			break
		}
	}
	if len(matches) == 0 {
		return "没有此域名的活动连接，未发起探测。", nil
	}
	return "同域名现有连接（不限应用）　" + strings.Join(matches, "　/　"), nil
}
