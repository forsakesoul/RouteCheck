    // 多站出口诊断。独立于 app.js 的 task()、busy、generation 和 render()，
    // 两边的定时器与重绘互不影响。打开、切页和聚焦都不调用后端。
    const diagSiteList = [["routecheck", "RouteCheck"], ["claude", "Claude"], ["chatgpt", "ChatGPT"]];
    // Shown to the user only. The backend maps a site to its own constant target.
    const diagSiteURL = {
      routecheck: "https://ip-check-origin.leeguoo.com/cdn-cgi/trace",
      claude: "https://claude.ai/cdn-cgi/trace",
      chatgpt: "https://chatgpt.com/cdn-cgi/trace",
    };
    const diagStatusText = { complete: "完成", partial: "部分", failed: "检测失败", unverified: "未验证", na: "不适用", unselected: "未选" };
    const diagVerdictText = { severe: "严重", warn: "警告", hint: "提示", ok: "符合", unknown: "无法判定" };
    const diagFilters = [["all", "全部"], ["abnormal", "异常"], ["unverified", "未验证"], ["failed", "检测失败"], ["hint", "提示"]];
    const diagView = {
      consent: false, external: false, client: "claude", source: "system", line: "current", browser: "none",
      sites: { routecheck: true, claude: true, chatgpt: true },
      filter: "all", onlyDiff: false, state: null, error: "", starting: false,
      seq: 0, timer: null, open: new Set(), visible: false, pollFailures: 0, revoking: null,
    };
    const diagPollLimit = 3;
    const diagCall = (name, ...args) => mygo.call("Diagnostics." + name, ...args);

    function initDiagnostics() {
      $("diagNav").addEventListener("click", openDiagnostics);
      const root = $("diagView");
      root.addEventListener("click", (event) => {
        const button = event.target.closest?.("button[data-act]");
        if (button && !button.disabled) diagAction(button.dataset.act, button.dataset.value);
      });
      root.addEventListener("change", (event) => diagChange(event.target));
      root.addEventListener("toggle", (event) => {
        const key = event.target.dataset?.key;
        if (!key) return;
        if (event.target.open) diagView.open.add(key);
        else diagView.open.delete(key);
      }, true);
    }
    function openDiagnostics() {
      diagView.visible = true;
      $("view").hidden = true;
      $("diagView").hidden = false;
      $("diagNav").setAttribute("aria-pressed", "true");
      renderDiagnostics();
    }
    function closeDiagnostics() {
      diagView.visible = false;
      $("view").hidden = false;
      $("diagView").hidden = true;
      $("diagNav").setAttribute("aria-pressed", "false");
    }
    // The diagnostics page and the basic authorization both revoke through here.
    // No round may start until the backend has answered, or a late Revoke could
    // stop the newer round.
    function revokeDiagnostics() {
      diagStopPolling();
      diagClearGrants();
      diagView.starting = false;
      diagView.state = null;
      diagView.error = "";
      diagView.open.clear();
      diagView.revoking ||= (async () => {
        try {
          await diagCall("Revoke");
        } catch (e) {
          diagView.error = "撤销诊断读取失败：" + String(e?.message || e);
        } finally {
          diagView.revoking = null;
          if (diagView.visible) renderDiagnostics();
        }
      })();
      if (diagView.visible) renderDiagnostics();
      return diagView.revoking;
    }
    function diagClearGrants() {
      diagView.consent = false;
      diagView.external = false;
    }
    function diagStopPolling() {
      diagView.seq++;
      clearTimeout(diagView.timer);
      diagView.timer = null;
      diagView.pollFailures = 0;
    }
    function diagApply(state) {
      if (state?.Report?.Round !== diagView.state?.Report?.Round) diagView.open.clear();
      const changed = JSON.stringify(state) !== JSON.stringify(diagView.state);
      diagView.state = state;
      // Repainting only on change keeps focus and reading position while polling.
      if (changed && diagView.visible) renderDiagnostics();
    }
    function diagSchedule(seq) {
      clearTimeout(diagView.timer);
      diagView.timer = setTimeout(async () => {
        try {
          const state = await diagCall("State");
          if (seq !== diagView.seq) return;
          if (!state) throw new Error("空状态");
          const recovered = diagView.pollFailures > 0;
          diagView.pollFailures = 0;
          diagView.error = "";
          diagApply(state);
          // The error must disappear even when the state itself did not change.
          if (recovered && diagView.visible) renderDiagnostics();
        } catch (e) {
          if (seq !== diagView.seq) return;
          // Bounded and visible: the round stays cancellable and reading can be retried.
          diagView.pollFailures++;
          diagView.error = "读取诊断状态失败（第 " + diagView.pollFailures + " 次）：" + String(e?.message || e);
          if (diagView.visible) renderDiagnostics();
          if (diagView.pollFailures >= diagPollLimit) return;
        }
        if (diagView.state?.Running) diagSchedule(seq);
      }, 500);
    }
    function diagRequest() {
      const sites = diagSiteList.map(([id]) => id).filter((id) => diagView.sites[id]);
      return {
        Consent: diagView.consent, Client: diagView.client, Source: diagView.source,
        Line: diagView.line, Browser: diagView.browser,
        Sites: sites,
        External: diagView.external, ExternalSites: diagView.external ? sites : [],
      };
    }
    async function diagStart() {
      const request = diagRequest();
      if (!request.Consent || !request.Sites.length || diagView.starting || diagView.revoking || diagView.state?.Running) return;
      diagStopPolling();
      const seq = diagView.seq;
      // Each round needs its own grants.
      diagClearGrants();
      diagView.starting = true;
      diagView.error = "";
      renderDiagnostics();
      let state;
      try {
        state = await diagCall("Start", request);
        if (!state) throw new Error("启动没有返回状态");
      } catch (e) {
        if (seq !== diagView.seq) return;
        diagView.starting = false;
        diagView.error = String(e?.message || e);
        renderDiagnostics();
        return;
      }
      if (seq !== diagView.seq) {
        // Revoked while the call was in flight: the new round must not survive.
        // Cancel names that round only, so a later one is never stopped.
        if (state.Running) await diagCancelRevoked(state.Round);
        return;
      }
      diagView.starting = false;
      diagApply(state);
      renderDiagnostics();
      if (state.Running) diagSchedule(seq);
    }
    async function diagCancelRevoked(round) {
      try {
        const state = await diagCall("Cancel", round);
        if (!state || (state.Running && state.Round === round)) throw new Error("该轮仍在运行");
      } catch (e) {
        diagView.error = "撤销期间启动的一轮未能确认取消，请再次点击撤销：" + String(e?.message || e);
        if (diagView.visible) renderDiagnostics();
      }
    }
    async function diagCancel() {
      if (!diagView.state?.Running) return;
      diagStopPolling();
      const seq = diagView.seq;
      try {
        const state = await diagCall("Cancel", diagView.state.Round);
        if (seq !== diagView.seq) return;
        if (!state) throw new Error("取消没有返回状态");
        diagView.error = "";
        diagApply(state);
        renderDiagnostics();
        if (state.Running) diagSchedule(seq);
      } catch (e) {
        if (seq !== diagView.seq) return;
        diagView.error = "取消失败：" + String(e?.message || e);
        renderDiagnostics();
        diagSchedule(seq);
      }
    }
    function diagRetry() {
      if (!diagView.state?.Running) return;
      diagStopPolling();
      diagView.error = "";
      renderDiagnostics();
      diagSchedule(diagView.seq);
    }
    function diagAction(act, value) {
      if (act === "start") return diagStart();
      if (act === "cancel") return diagCancel();
      if (act === "revoke") return revokeDiagnostics();
      if (act === "retry") return diagRetry();
      if (act === "back") {
        closeDiagnostics();
        // The pressed button is now hidden; keep the keyboard somewhere visible.
        return $("diagNav").focus();
      }
      if (act === "filter") diagView.filter = value;
      if (act === "diff") diagView.onlyDiff = value === "1";
      renderDiagnostics();
    }
    function diagChange(input) {
      const field = input.dataset?.field;
      if (!field) return;
      if (field === "consent" || field === "external") diagView[field] = input.checked;
      else {
        // A grant covers the conditions it was given for.
        diagClearGrants();
        if (field === "site") diagView.sites[input.value] = input.checked;
        else if (field === "client" || field === "browser") diagView[field] = input.value;
      }
      renderDiagnostics();
    }

    function diagSelect(field, label, value, options) {
      return `<label>${label}<select data-field="${field}" data-key="${field}">${options.map(([id, text, off]) =>
        `<option value="${id}" ${id === value ? "selected" : ""} ${off ? "disabled" : ""}>${text}</option>`).join("")}</select></label>`;
    }
    function diagForm() {
      const running = !!diagView.state?.Running || diagView.starting;
      const request = diagRequest();
      return `<section class="diagCard">
        <h2>本次诊断条件</h2>
        <fieldset ${running ? "disabled" : ""}>
          <div class="diagChoices">
            ${diagSelect("client", "客户端", diagView.client, [["claude", "Claude Desktop"], ["codex", "Codex Desktop"]])}
            ${diagSelect("source", "采样来源", diagView.source, [["system", "系统默认（本机连接快照）"], ["specified", "指定线路 · 首期未接入", true], ["browser", "真实浏览器 · 首期未接入", true]])}
            ${diagSelect("line", "线路", diagView.line, [["current", "当前运行线路"], ["specified", "指定线路 · 首期未接入", true]])}
            ${diagSelect("browser", "浏览器进程（仅用于归属候选）", diagView.browser, [["none", "不选择"], ["chrome", "Chrome"], ["safari", "Safari"]])}
          </div>
          <div class="diagChoices" role="group" aria-label="站点">
            ${diagSiteList.map(([id, name]) => `<label><input type="checkbox" data-field="site" data-key="site-${id}" value="${id}" ${diagView.sites[id] ? "checked" : ""}>${name}</label>`).join("")}
          </div>
          <div class="diagChoices" role="group" aria-label="深度项">
            <label><input type="checkbox" checked disabled>本机连接与 UDP 3478 / 19302</label>
            <label><input type="checkbox" disabled>DNS 观测 · 首期未接入</label>
            <label><input type="checkbox" disabled>浏览器 ICE · 首期未接入</label>
          </div>
          <p class="muted">仅本机：只读本机内核的 connections、configs、rules、proxies 和本机网卡地址，读取两次快照，间隔约 10 秒。只做这一项时不发任何外部请求。不改配置，不落盘。</p>
          <label class="diagConsent"><input type="checkbox" data-field="consent" data-key="consent" ${diagView.consent ? "checked" : ""}>本次允许只读读取上述内容</label>
          ${diagExternalScope(request)}
          <label class="diagConsent"><input type="checkbox" data-field="external" data-key="external" ${diagView.external ? "checked" : ""}>本次另外允许向上述地址发送请求（含站点采样）</label>
        </fieldset>
        <div class="row">
          <button type="button" class="primary" data-act="start" data-key="start" ${running || diagView.revoking || !request.Consent || !request.Sites.length ? "disabled" : ""}>开始诊断</button>
          ${diagView.state?.Running ? '<button type="button" data-act="cancel" data-key="cancel">取消本轮</button>' : ""}
          ${diagView.state?.Running && diagView.pollFailures >= diagPollLimit ? '<button type="button" data-act="retry" data-key="retry">重试读取状态</button>' : ""}
          <button type="button" data-act="revoke" data-key="revoke" ${diagView.revoking ? "disabled" : ""}>撤销本机读取并清空</button>
          <span role="status">${diagView.revoking ? "正在撤销…" : diagView.pollFailures >= diagPollLimit ? "状态未知，已停止自动读取" : running ? "正在诊断…" : esc(diagView.state?.Message || "")}</span>
        </div>
        ${diagView.error ? `<p class="bad" role="alert">${esc(diagView.error)}</p>` : ""}
      </section>`;
    }
    function diagExternalScope(request) {
      return `<p class="muted">含站点采样：在两次快照之间，向下列 ${request.Sites.length} 个地址各发送一次 GET 请求。</p>
        <ul class="muted">${request.Sites.map((id) => `<li>${esc(diagSiteURL[id])}</li>`).join("")}</ul>
        <p class="muted">发送前只读系统代理开关和本进程的代理环境变量。仅在规则模式、TUN 开启且没有任何代理时发送。对方可见当前系统路由的出口 IP（可能是真实出口）、时间和固定的 User-Agent「RouteCheck」，DNS 解析方会看到域名。不带账号身份，不发模型请求。不会操作 Claude Code，但会共用当前线路发送少量请求。请求发出后取消，无法撤回对方已收到的信息。</p>`;
    }
    const diagToken = (kind, text) => `<span class="diagToken ${kind}">${esc(text)}</span>`;
    function diagFacts(pairs) {
      return `<dl>${pairs.map(([name, value]) => `<dt>${esc(name)}</dt><dd>${esc(value || "未知")}</dd>`).join("")}</dl>`;
    }
    function diagItem(item) {
      const key = "item-" + item.ID, b = item.Binding;
      const layer = (l) => `${l.Text}（来源 ${l.Source}，时间 ${l.At}）`;
      return `<details class="diagItem" data-key="${esc(key)}" ${diagView.open.has(key) ? "open" : ""}>
        <summary data-key="${esc(key)}-summary"><span><strong>${esc(item.Name)}</strong><small>${item.Source === "browser" ? "真实浏览器" : item.Source === "specified" ? "指定线路" : "系统默认"}</small></span>
          <span>${esc(item.Config.Text)}</span><span>${esc(item.Runtime.Text)}</span><span>${esc(item.Result.Text)}</span>
          <span>${diagToken(item.Status, diagStatusText[item.Status] || item.Status)}${diagToken(item.Verdict, diagVerdictText[item.Verdict] || item.Verdict)}</span></summary>
        <div>${diagFacts([
          ["判断依据", item.Basis], ["状态说明", item.Reason], ["配置", layer(item.Config)], ["运行", layer(item.Runtime)], ["结果", layer(item.Result)],
          ["轮次", String(b.Round)], ["主体", b.Subject], ["实例", b.Instance], ["线路", b.Line], ["预期", b.Expected],
          ["网络指纹", b.NetworkFP], ["运行配置指纹", b.ConfigFP], ["节点选择指纹", b.SelectionFP], ["采样时间", b.SampledAt], ["提供方", b.Provider],
        ])}</div></details>`;
    }
    function diagConnection(c, index) {
      const key = "conn-" + index;
      return `<details class="diagItem" data-key="${key}" ${diagView.open.has(key) ? "open" : ""}>
        <summary data-key="${key}-summary"><span><strong>${esc(c.Host)}</strong><small>${esc(c.Network)} · ${esc(c.Destination)}</small></span>
          <span>${esc(c.Process)}</span><span>${esc(c.Chain.join(" → ") || c.ChainNote)}</span><span>${esc(c.Age)}</span>
          <span>${diagToken(c.Attribution, c.Attribution === "candidate" ? "候选" : "无法归属")}</span></summary>
        <div>${diagFacts([
          ["归属依据", c.Why], ["连接 ID", c.ID], ["起始时间", c.Start], ["源端", c.Source], ["目的", c.Destination],
          ["入口", c.Inbound], ["规则类型", c.Rule], ["链路", c.Chain.join(" → ") || c.ChainNote], ["所属快照", "快照 " + c.Snapshot],
          ["轮次", String(c.Binding.Round)], ["主体", c.Binding.Subject], ["实例", c.Binding.Instance], ["线路", c.Binding.Line], ["预期", c.Binding.Expected],
          ["网络指纹", c.Binding.NetworkFP], ["运行配置指纹", c.Binding.ConfigFP], ["节点选择指纹", c.Binding.SelectionFP],
          ["采样时间（请求–响应）", c.Binding.SampledAt], ["来源", c.Binding.Provider],
        ])}</div></details>`;
    }
    function diagMatrixHTML(report) {
      const rows = report.Matrix || [];
      const comparable = rows.filter((r) => r.Differs !== "insufficient");
      const shown = diagView.onlyDiff ? rows.filter((r) => r.Differs === "differs") : rows;
      let group = "";
      const body = shown.map((r) => {
        const head = r.Group === group ? "" : `<tr class="diagGroup"><th colspan="4" scope="colgroup">${esc(group = r.Group)}</th></tr>`;
        return head + `<tr><th scope="row">${esc(r.Name)}</th>${r.Cells.map((c) => `<td class="${r.Differs === "differs" ? "diagDiff" : ""}">${esc(c.Text)}</td>`).join("")}</tr>`;
      }).join("");
      const empty = !comparable.length ? "不足以对照：没有两站以上的结果，不能判断有无差异。"
        : `可对照的 ${comparable.length} 项中没有差异，其余 ${rows.length - comparable.length} 项不足以对照。`;
      return `<section class="diagCard"><div class="row"><h2 class="grow">三站 HTTP 明细 · ${rows.length} 项</h2>
          <button type="button" data-act="diff" data-value="0" data-key="diff0" aria-pressed="${!diagView.onlyDiff}">全部</button>
          <button type="button" data-act="diff" data-value="1" data-key="diff1" aria-pressed="${diagView.onlyDiff}">只看差异</button></div>
        <div class="diagScroll" tabindex="0" data-key="matrix"><table><thead><tr><th scope="col">检测项</th>${diagSiteList.map(([, name]) => `<th scope="col">${name}</th>`).join("")}</tr></thead>
        <tbody>${body || `<tr><td colspan="4">${empty}</td></tr>`}</tbody></table></div></section>`;
    }
    function diagDifferentContext(report) {
      const now = diagRequest(), then = report.Request;
      return ["Client", "Source", "Line", "Browser"].some((k) => now[k] !== then[k]) || now.Sites.join() !== then.Sites.join();
    }
    function diagReportHTML() {
      const state = diagView.state, report = state?.Report;
      if (!report) return '<section class="diagCard"><p class="muted">还没有报告。确认读取范围后开始一轮诊断。</p></section>';
      const s = report.Summary, c = s.Completeness, counts = s.Conformance, context = report.Context;
      const names = (ids) => diagSiteList.filter(([id]) => ids.includes(id)).map(([, n]) => n).join("、");
      const items = report.Items.filter((i) => {
        if (diagView.filter === "abnormal") return i.Verdict === "severe" || i.Verdict === "warn";
        if (diagView.filter === "unverified") return i.Status === "unverified";
        if (diagView.filter === "failed") return i.Status === "failed";
        if (diagView.filter === "hint") return i.Verdict === "hint";
        return true;
      });
      const stale = report.Round !== state.Round || state.Running
        ? `<p class="diagNotice">以下为上一份报告（第 ${report.Round} 轮，${esc(report.FinishedAt)}），本轮结果未替换它。</p>`
        : report.Partial ? `<p class="diagNotice">本轮（第 ${report.Round} 轮）是部分报告：第二次快照未完成，仅保留已取得的证据。</p>` : "";
      return `${stale}${diagDifferentContext(report) ? '<p class="diagNotice">当前选择与此报告的上下文不同，报告仍按原条件标注。</p>' : ""}
        <section class="diagCard"><h2>${esc(s.Headline)}</h2>
          <p class="muted">第 ${report.Round} 轮 · ${report.Request.Client === "codex" ? "Codex Desktop" : "Claude Desktop"} · 系统默认 · 当前运行线路 · ${report.Request.External ? "已授权站点采样" : "仅本机"} · 浏览器${report.Request.Browser === "chrome" ? " Chrome" : report.Request.Browser === "safari" ? " Safari" : "未选"} · 站点 ${esc(names(report.Request.Sites))} · ${esc(report.StartedAt)}–${esc(report.FinishedAt)}（基线 ${esc(report.BaselineAt)}）</p>
          <div class="diagTrio">
            <div><small>策略符合性</small><b>严重 ${counts.Severe} · 警告 ${counts.Warn} · 提示 ${counts.Hint} · 符合 ${counts.OK} · 无法判定 ${counts.Unknown}</b></div>
            <div><small>跨站一致性</small><b>${s.Consistency.map(esc).join("<br>")}</b></div>
            <div><small>证据完整度（已选适用项）</small><b>完成 ${c.Complete} / ${c.Applicable} · 部分 ${c.Partial} · 失败 ${c.Failed} · 未验证 ${c.Unverified}</b></div>
          </div>
          <p class="muted">运行态指纹（不是配置文件版本）：配置 ${esc(context.ConfigFP)} · 节点选择 ${esc(context.SelectionFP)} · 网络 ${esc(context.NetworkFP)}${context.Note ? " · " + esc(context.Note) : ""}</p>
        </section>
        <section class="diagCard"><div class="row"><h2 class="grow">检测依据</h2>${diagFilters.map(([id, text]) =>
          `<button type="button" data-act="filter" data-value="${id}" data-key="filter-${id}" aria-pressed="${diagView.filter === id}">${text}</button>`).join("")}</div>
          ${items.map(diagItem).join("") || '<p class="muted">当前范围没有对应记录，不能据此判断通过。</p>'}
        </section>
        <section class="diagCard"><h2>本机连接记录</h2>
          <p class="muted">只列所选站点域名和 UDP 3478 / 19302，其他 ${report.Others} 条只计数。两次快照合计，可能重复。已截断 ${report.Truncated} 条，无法解析 ${report.BadRecords} 条。</p>
          ${(report.Connections || []).map(diagConnection).join("") || '<p class="muted">两次快照中没有观察到相关连接，不代表没有发生。</p>'}
        </section>
        ${diagMatrixHTML(report)}
        <ul class="muted">${report.Notes.map((n) => `<li>${esc(n)}</li>`).join("")}</ul>`;
    }
    function renderDiagnostics() {
      const root = $("diagView");
      const focused = document.activeElement?.getAttribute?.("data-key");
      root.innerHTML = `<div class="diag"><div><button type="button" class="link" data-act="back" data-key="back">← 返回线路配置</button><h1>多站出口对照</h1>
        <p class="muted">诊断只描述本轮取到的证据。未接入的检测显示为未验证，不代表通过。</p></div>
        ${diagForm()}${diagReportHTML()}</div>`;
      // Keys are our own constants or indexes, never observed text.
      if (focused && /^[a-zA-Z0-9-]+$/.test(focused)) root.querySelector(`[data-key="${focused}"]`)?.focus();
    }
