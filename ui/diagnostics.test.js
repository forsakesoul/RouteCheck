// Offline behaviour checks: node --test ui/diagnostics.test.js
// No browser: the scripts run in a vm context against a minimal DOM stand-in.
const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");

const read = (name) => fs.readFileSync(path.join(__dirname, name), "utf8");
const hostile = '"><img src=x onerror=alert(1)>';

// A Go test can hand over the state its backend really produced.
const backendState = process.env.DIAG_STATE && JSON.parse(fs.readFileSync(process.env.DIAG_STATE, "utf8"));

function page(backend = {}) {
  const calls = [], timers = [], elements = new Map();
  const document = { activeElement: null, hidden: false, documentElement: { dataset: {} }, body: null };
  function element() {
    const handlers = {}, attributes = {};
    const target = {
      handlers, attributes, innerHTML: "", textContent: "", hidden: false, value: "", dataset: {}, style: {},
      addEventListener: (type, fn) => (handlers[type] ||= []).push(fn),
      setAttribute: (k, v) => (attributes[k] = String(v)),
      getAttribute: (k) => attributes[k] ?? null,
      removeAttribute: (k) => delete attributes[k],
      classList: { add() {}, remove() {}, toggle() {}, contains: () => false },
      querySelector(selector) {
        const key = /data-key="([^"]+)"/.exec(selector)?.[1];
        if (key && !this.innerHTML.includes(`data-key="${key}"`)) return null;
        if (!key) return element();
        return { focus: () => (document.activeElement = { getAttribute: () => key }) };
      },
      querySelectorAll: () => [],
      append() {}, appendChild() {}, cloneNode: () => element(), close() {}, showModal() {}, remove() {},
      focus() { document.activeElement = this; },
    };
    return target;
  }
  document.getElementById = (id) => elements.get(id) || elements.set(id, element()).get(id);
  document.querySelector = () => element();
  document.querySelectorAll = () => [];
  document.addEventListener = () => {};
  document.createElement = element;
  class Observer { observe() {} disconnect() {} }
  const context = {
    document, console, navigator: {},
    window: { addEventListener() {}, innerWidth: 1200 }, innerHeight: 900,
    matchMedia: () => ({ matches: true, addEventListener() {} }),
    IntersectionObserver: Observer, ResizeObserver: Observer, MutationObserver: Observer,
    setTimeout: (fn, ms) => timers.push({ fn, ms }),
    clearTimeout: (id) => { if (timers[id - 1]) timers[id - 1].fn = null; },
    mygo: {
      call: async (name, ...args) => {
        calls.push([name, ...args]);
        return backend[name] ? backend[name](...args) : name === "Updates.Version" ? { History: [] } : null;
      },
    },
  };
  vm.createContext(context);
  // Same order as renderPage in main.go.
  vm.runInContext(read("diagnostics.js") + read("app.js"), context);
  const $ = (id) => document.getElementById(id);
  const root = $("diagView");
  const emit = (node, type, target) => (node.handlers[type] || []).forEach((fn) => fn({ target }));
  return {
    context, calls, timers, $, root, document,
    diagCalls: () => calls.filter(([name]) => name.startsWith("Diagnostics.")),
    open: () => emit($("diagNav"), "click", {}),
    click: (act, value) => emit(root, "click", { closest: () => ({ dataset: { act, value }, disabled: false }) }),
    change: (field, props) => emit(root, "change", { dataset: { field }, ...props }),
    toggle: (key, open) => emit(root, "toggle", { dataset: { key }, open }),
    run: (code) => vm.runInContext(code, context),
    flush: () => new Promise((resolve) => setImmediate(resolve)),
    async tick() {
      for (const timer of timers.splice(0)) if (timer.fn && timer.ms === 500) await timer.fn();
    },
  };
}

function syntheticState(round = 1) {
  const layer = { Text: hostile, Source: hostile, At: hostile };
  return {
    Round: round, Running: false, Status: "completed", Message: "",
    Report: {
      Round: round, Request: { Consent: true, Client: "claude", Source: "system", Line: "current", Browser: "none", Sites: ["routecheck", "claude", "chatgpt"] },
      StartedAt: "10:00:00", BaselineAt: "10:00:01", FinishedAt: "10:00:11",
      Context: { ConfigFP: "a", SelectionFP: "b", NetworkFP: "c", Note: hostile, Comparable: false },
      Summary: { Headline: hostile, Consistency: [hostile], Conformance: { Severe: 0, Warn: 1, Hint: 0, OK: 0, Unknown: 1 }, Completeness: { Applicable: 2, Complete: 0, Partial: 1, Failed: 0, Unverified: 1 } },
      Items: [
        { ID: "config", Name: "运行模式与 TUN", Source: "system", Status: "partial", Verdict: "warn", Basis: hostile, Reason: hostile, Config: layer, Runtime: layer, Result: layer, Binding: { Round: round, Subject: hostile } },
        { ID: "http-claude", Name: "Claude · HTTP 出口", Source: "system", Status: "unverified", Verdict: "unknown", Basis: "无", Reason: "首期未接入", Config: layer, Runtime: layer, Result: layer, Binding: { Round: round } },
      ],
      Connections: [{ ID: hostile, Age: hostile, Start: hostile, Network: hostile, Host: hostile, Source: hostile, Destination: hostile, Inbound: hostile, Process: hostile, Rule: hostile, Chain: [hostile], Attribution: "none", Why: hostile, Binding: { Round: round, Subject: hostile, SampledAt: hostile } }],
      Matrix: [
        { Group: "网络出口", Name: "公网 IP", Differs: "insufficient", Cells: [{ Text: hostile }, { Text: "未验证" }, { Text: "未验证" }] },
      ],
      Others: 3, Truncated: 0, BadRecords: 0, Notes: [hostile],
    },
  };
}

const running = (round) => ({ Round: round, Running: true, Status: "running", Message: "", Report: null });

test("opening, switching and repainting read nothing", async () => {
  const p = page();
  p.open();
  assert.equal(p.$("view").hidden, true);
  assert.equal(p.root.hidden, false);
  assert.match(p.root.innerHTML, /多站出口对照/);
  p.run("selectApp(1)");
  assert.equal(p.root.hidden, true);
  p.open();
  await p.flush();
  assert.deepEqual(p.diagCalls(), []);
});

test("each round needs consent and polls until it settles", async () => {
  let polls = 0;
  const p = page({
    "Diagnostics.Start": () => running(1),
    "Diagnostics.State": () => (++polls < 2 ? running(1) : syntheticState()),
  });
  p.open();
  p.click("start");
  await p.flush();
  assert.deepEqual(p.diagCalls(), []);
  p.change("browser", { value: "chrome" });
  p.change("consent", { checked: true });
  p.click("start");
  await p.flush();
  const [name, request] = p.diagCalls()[0];
  assert.equal(name, "Diagnostics.Start");
  assert.equal(JSON.stringify(request), JSON.stringify({ Consent: true, Client: "claude", Source: "system", Line: "current", Browser: "chrome", Sites: ["routecheck", "claude", "chatgpt"], External: false, ExternalSites: [] }));
  assert.match(p.root.innerHTML, /data-act="cancel"/);
  await p.tick();
  await p.tick();
  assert.match(p.root.innerHTML, /检测依据/);
  assert.doesNotMatch(p.root.innerHTML, /data-field="consent"[^>]*checked/);
  assert.match(p.root.innerHTML, /不同|不足以对照/);
});

test("any condition change and every start clear both grants", async () => {
  const p = page({ "Diagnostics.Start": () => ({ Round: 1, Running: false, Status: "completed", Report: null }) });
  p.open();
  const grant = () => {
    p.change("consent", { checked: true });
    p.change("external", { checked: true });
  };
  const checked = /data-field="(consent|external)"[^>]*checked/;
  for (const [field, props] of [["client", { value: "codex" }], ["source", { value: "system" }], ["line", { value: "current" }],
    ["browser", { value: "safari" }], ["site", { value: "claude", checked: false }]]) {
    grant();
    p.change(field, props);
    assert.doesNotMatch(p.root.innerHTML, checked, field);
  }
  assert.doesNotMatch(p.root.innerHTML, /<li>https:\/\/claude\.ai/);
  assert.match(p.root.innerHTML, /向下列 2 个地址各发送一次/);
  // The site grant alone starts nothing.
  p.change("external", { checked: true });
  p.click("start");
  await p.flush();
  assert.deepEqual(p.diagCalls(), []);
  grant();
  p.click("start");
  await p.flush();
  const request = p.diagCalls()[0][1];
  assert.equal(request.External, true);
  assert.equal(JSON.stringify(request.ExternalSites), JSON.stringify(["routecheck", "chatgpt"]));
  assert.doesNotMatch(p.root.innerHTML, checked);
});

test("external text is escaped and controls are native", () => {
  const p = page();
  p.open();
  p.run("diagApply(" + JSON.stringify(syntheticState()) + ")");
  const html = p.root.innerHTML;
  assert.match(html, /&lt;img src=x/);
  assert.doesNotMatch(html, /<img/);
  assert.doesNotMatch(html, /\son\w+="/);
  assert.doesNotMatch(html, /<(div|span|td|tr)[^>]*data-act/);
});

test("details, filters and focus survive repaints and the basic check's timer", () => {
  const p = page();
  p.open();
  p.run("diagApply(" + JSON.stringify(syntheticState()) + ")");
  p.toggle("item-config", true);
  p.document.activeElement = { getAttribute: () => "item-config-summary" };
  p.click("diff", "1");
  assert.match(p.root.innerHTML, /data-key="item-config" open/);
  assert.match(p.root.innerHTML, /不足以对照：没有两站以上的结果/);
  assert.doesNotMatch(p.root.innerHTML, /没有差异。/);
  assert.equal(p.document.activeElement.getAttribute("data-key"), "item-config-summary");
  p.click("filter", "unverified");
  assert.doesNotMatch(p.root.innerHTML, /data-key="item-config"/);
  assert.match(p.root.innerHTML, /data-key="item-http-claude"/);
  p.click("filter", "failed");
  assert.match(p.root.innerHTML, /不能据此判断通过/);
  p.click("filter", "all");
  const before = p.root.innerHTML;
  p.run("render()"); // what the 119 second receipt timer calls
  assert.equal(p.root.innerHTML, before);
  assert.equal(p.root.hidden, false);
});

test("changing the selection does not relabel the report", () => {
  const p = page();
  p.open();
  p.run("diagApply(" + JSON.stringify(syntheticState()) + ")");
  p.change("client", { value: "codex" });
  assert.match(p.root.innerHTML, /当前选择与此报告的上下文不同/);
  assert.match(p.root.innerHTML, /第 1 轮 · Claude Desktop/);
});

test("cancel keeps the previous report and ignores late polls", async () => {
  let release;
  const p = page({
    "Diagnostics.Start": () => ({ ...running(2), Report: syntheticState().Report }),
    "Diagnostics.State": () => new Promise((resolve) => (release = resolve)),
    "Diagnostics.Cancel": () => ({ Round: 2, Running: false, Status: "cancelled", Message: "已取消", Report: syntheticState().Report }),
  });
  p.open();
  p.change("consent", { checked: true });
  p.click("start");
  await p.flush();
  const polling = p.tick();
  p.click("cancel");
  await p.flush();
  release(syntheticState(2));
  await polling;
  await p.flush();
  assert.deepEqual(p.diagCalls().find(([n]) => n === "Diagnostics.Cancel"), ["Diagnostics.Cancel", 2]);
  assert.match(p.root.innerHTML, /以下为上一份报告（第 1 轮/);
  assert.doesNotMatch(p.root.innerHTML, /第 2 轮 · /);
});

test("revoking the basic authorization also ends diagnostics", async () => {
  let started;
  const p = page({ "Diagnostics.Start": () => new Promise((resolve) => (started = resolve)) });
  p.open();
  p.run("diagApply(" + JSON.stringify(syntheticState()) + ")");
  p.change("consent", { checked: true });
  p.click("start");
  await p.run("revoke()");
  assert.ok(p.diagCalls().some(([n]) => n === "Diagnostics.Revoke"));
  assert.match(p.root.innerHTML, /还没有报告/);
  // A start that answers after the revocation is cancelled, not shown.
  started(running(2));
  await p.flush();
  assert.deepEqual(p.diagCalls().at(-1), ["Diagnostics.Cancel", 2]);
  assert.match(p.root.innerHTML, /还没有报告/);
});

test("polling failures are visible, bounded and recoverable", async () => {
  let healthy = false, polls = 0;
  const p = page({
    "Diagnostics.Start": () => running(1),
    "Diagnostics.State": () => {
      polls++;
      if (healthy) return syntheticState();
      if (polls % 2) throw new Error("断开");
      return null;
    },
    "Diagnostics.Cancel": () => ({ Round: 1, Running: false, Status: "cancelled", Message: "已取消", Report: null }),
  });
  p.open();
  p.change("consent", { checked: true });
  p.click("start");
  await p.flush();
  for (let i = 0; i < 6; i++) await p.tick();
  assert.equal(polls, 3);
  assert.match(p.root.innerHTML, /读取诊断状态失败（第 3 次）/);
  assert.match(p.root.innerHTML, /状态未知，已停止自动读取/);
  assert.match(p.root.innerHTML, /data-act="cancel"/);
  assert.match(p.root.innerHTML, /data-act="retry"/);
  healthy = true;
  p.click("retry");
  await p.tick();
  assert.match(p.root.innerHTML, /检测依据/);
  assert.doesNotMatch(p.root.innerHTML, /读取诊断状态失败/);
});

test("a revoked start that cannot be cancelled says so", async () => {
  let started;
  const p = page({
    "Diagnostics.Start": () => new Promise((resolve) => (started = resolve)),
    "Diagnostics.Cancel": () => { throw new Error("通道关闭"); },
  });
  p.open();
  p.change("consent", { checked: true });
  p.click("start");
  p.click("revoke");
  started(running(4));
  await p.flush();
  assert.match(p.root.innerHTML, /未能确认取消，请再次点击撤销：通道关闭/);
  assert.deepEqual(p.diagCalls().filter(([n]) => n === "Diagnostics.Cancel"), [["Diagnostics.Cancel", 4]]);
});

test("a partial report of this round is not called the previous one", () => {
  const p = page();
  p.open();
  const state = syntheticState(3);
  state.Status = "timeout";
  state.Report.Partial = true;
  p.run("diagApply(" + JSON.stringify(state) + ")");
  assert.match(p.root.innerHTML, /本轮（第 3 轮）是部分报告/);
  assert.doesNotMatch(p.root.innerHTML, /以下为上一份报告/);
});

test("no round starts while a revocation is unanswered", async () => {
  for (const fail of [false, true]) {
    const pending = [];
    const p = page({
      "Diagnostics.Revoke": () => new Promise((resolve, reject) => pending.push(fail ? () => reject(new Error("断开")) : resolve)),
      "Diagnostics.Start": () => running(1),
    });
    p.open();
    // The page button and the basic authorization share one revocation.
    p.click("revoke");
    p.run("revoke()");
    p.click("revoke");
    p.change("consent", { checked: true });
    assert.match(p.root.innerHTML, /data-act="start" data-key="start" disabled/);
    assert.match(p.root.innerHTML, /data-act="revoke" data-key="revoke" disabled/);
    assert.match(p.root.innerHTML, /正在撤销/);
    p.click("start");
    await p.flush();
    assert.deepEqual(p.diagCalls().map(([n]) => n), ["Diagnostics.Revoke"]);
    pending[0]();
    await p.flush();
    assert.doesNotMatch(p.root.innerHTML, /正在撤销/);
    assert.equal(/撤销诊断读取失败：断开/.test(p.root.innerHTML), fail);
    p.click("start");
    await p.flush();
    assert.deepEqual(p.diagCalls().map(([n]) => n), ["Diagnostics.Revoke", "Diagnostics.Start"]);
  }
});

test("leaving by the back button moves focus to the navigation entry only then", () => {
  const p = page();
  p.open();
  p.run("selectApp(1)");
  assert.notEqual(p.document.activeElement, p.$("diagNav"));
  p.open();
  p.click("back");
  assert.equal(p.document.activeElement, p.$("diagNav"));
});

test("the authorization page attributes each read to its own entry", () => {
  const html = page().$("view").innerHTML;
  assert.match(html, /打开「预检与连接」会读取活动连接和本机脱敏预检记录/);
  assert.match(html, /关闭「预检与连接」面板后停止刷新/);
  assert.match(html, /「多站出口对照」页另行逐轮确认/);
  assert.doesNotMatch(html, /后者/);
});

test("the page can be left while the basic check is busy", () => {
  const p = page();
  p.open();
  p.run("busy = true");
  p.click("back");
  assert.equal(p.root.hidden, true);
  assert.equal(p.$("view").hidden, false);
  assert.equal(p.run("busy"), true);
});

test("renders what the backend returns", { skip: !backendState }, () => {
  const p = page();
  p.open();
  p.run("diagApply(" + JSON.stringify(backendState) + ")");
  const html = p.root.innerHTML;
  assert.doesNotMatch(html, /undefined|\[object|NaN|<img/);
  // The backend already dropped or coded the hostile text.
  assert.doesNotMatch(html, /onerror/);
  assert.match(html, /链路项 01/);
  assert.match(html, /claude\.ai/);
  assert.match(html, /三站 HTTP 明细 · 14 项/);
  assert.match(html, /已授权站点采样 · 浏览器/);
  assert.match(html, /出口 1 · IPv4/);
  assert.doesNotMatch(html, /198\.51\.100\./);
});
