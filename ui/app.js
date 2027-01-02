    // Coordinates describe the city or country reference, never the server rack.
    const places = {
      KR: ["韩国", 127.8, 36.5, "国家参考"],
      US: ["美国", -98.58, 39.83, "国家参考"],
      SG: ["新加坡", 103.82, 1.35, "国家参考"],
      TH: ["泰国", 100.99, 15.87, "国家参考"],
      SEL: ["韩国首尔", 126.978, 37.5665, "城市参考"],
      HK: ["香港", 114.17, 22.32, "城市参考"],
      TW: ["台湾", 121, 23.7, "地区参考"],
      JP: ["日本", 138, 36, "国家参考"],
      CA: ["加拿大", -106, 56, "国家参考"],
      FR: ["法国", 2, 46, "国家参考"],
      GB: ["英国", -2, 54, "国家参考"],
      AU: ["澳大利亚", 134, -25, "国家参考"],
      DE: ["德国", 10.45, 51.17, "国家参考"],
    };
    const project = ([, lon, lat]) => [((lon + 385) % 360) * 2.5, (82 - lat) * 2.5];
    const defaultCheckMs = 3000;
    const fields = ["出口地区", "出口 IP", "Check 耗时", "本地分流匹配", "本地 DNS 策略"];
    const cities = [
      ["北京", 116.4074, 39.9042], ["上海", 121.4737, 31.2304], ["杭州", 120.1551, 30.2741],
      ["广州", 113.2644, 23.1291], ["深圳", 114.0579, 22.5431], ["成都", 104.0665, 30.5728],
      ["香港", 114.1694, 22.3193], ["台北", 121.5654, 25.033], ["新加坡", 103.8198, 1.3521],
      ["东京", 139.6917, 35.6895], ["首尔", 126.978, 37.5665], ["旧金山", -122.4194, 37.7749],
    ];
    let originPoint = null;
    function editLocation() {
      const p = originPoint;
      let selected = cities.findIndex(([n, x, y]) => n === p?.Name && x === p.Lon && y === p.Lat);
      modal.innerHTML = `<form id="locationForm">
        <div class="row">
          <svg class="pin" width="44" height="44" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" aria-hidden="true">
            <path d="M20 10c0 5-8 12-8 12S4 15 4 10a8 8 0 1 1 16 0Z"/><circle cx="12" cy="10" r="2.8"/>
          </svg>
          <div><h2>本机位置</h2><p class="muted">仅用于地图起点，保存在这台 Mac 上。</p></div>
        </div>
        <div class="locationModes" role="group" aria-label="位置设置方式">
          <button type="button" id="presetMode" aria-controls="presetPanel">常用城市</button>
          <button type="button" id="customMode" aria-controls="customPanel">自定义坐标</button>
        </div>
        <div id="presetPanel">
          <div class="cityGrid" role="group" aria-label="选择城市">${cities.map(([name], i) =>
            `<button type="button" data-city="${i}">${name}</button>`).join("")}</div>
          <p class="locationHint" id="cityHint" aria-live="polite"></p>
        </div>
        <div id="customPanel">
          <label>位置名称<input id="placeName" required maxlength="24" placeholder="例如 杭州" value="${esc(p?.Name)}"></label>
          <div class="row coordinates">
            <label>经度<input id="lon" type="number" step="any" min="-180" max="180" required placeholder="120.1551" value="${p?.Lon ?? ""}"></label>
            <label>纬度<input id="lat" type="number" step="any" min="-90" max="90" required placeholder="30.2741" value="${p?.Lat ?? ""}"></label>
          </div>
          <p class="locationHint">西经和南纬填负数。经度范围 ±180°，纬度范围 ±90°。</p>
        </div>
        <p class="bad" id="locationError" role="alert"></p>
        <div class="row locationButtons">
          <button type="button" class="link" id="clearLocation" ${p ? "" : "hidden"}>恢复示意点</button>
          <button type="button" onclick="modal.close()">取消</button>
          <button class="primary" id="saveLocation">保存位置</button>
        </div></form>`;
      const form = $("locationForm"), name = $("placeName"), lon = $("lon"), lat = $("lat");
      const options = form.querySelectorAll("[data-city]");
      function showMode(custom) {
        $("presetMode").setAttribute("aria-pressed", String(!custom));
        $("customMode").setAttribute("aria-pressed", String(custom));
        $("presetPanel").hidden = custom;
        $("customPanel").hidden = !custom;
        for (const input of [name, lon, lat]) input.disabled = !custom;
        $("saveLocation").disabled = !custom && selected < 0;
        $("locationError").textContent = "";
        options.forEach((b, i) => b.setAttribute("aria-pressed", String(i === selected)));
        const city = cities[selected];
        $("cityHint").textContent = city
          ? `${city[0]} · 经度 ${city[1]}°　纬度 ${city[2]}°`
          : "选择城市后，地图将以市中心为起点。";
      }
      $("presetMode").onclick = () => showMode(false);
      $("customMode").onclick = () => showMode(true);
      options.forEach((b, i) => {
        b.onclick = () => {
          selected = i;
          [name.value, lon.value, lat.value] = cities[i];
          showMode(false);
        };
      });
      showMode(!!p && selected < 0);
      async function save(point) {
        form.inert = true;
        modal.oncancel = (e) => e.preventDefault();
        try {
          if (point) await call("SetMapLocation", point);
          else await call("ResetMapLocation");
          originPoint = point;
          modal.close();
          render();
        } catch (e) {
          $("locationError").textContent = e.message || String(e);
        } finally {
          modal.oncancel = null;
          form.inert = false;
        }
      }
      $("clearLocation").onclick = () => save(null);
      form.onsubmit = (e) => {
        e.preventDefault();
        if (!$("presetPanel").hidden) {
          if (selected < 0) return;
          const [Name, Lon, Lat] = cities[selected];
          save({ Name, Lon, Lat });
        } else {
          save({ Name: name.value.trim(), Lon: lon.valueAsNumber, Lat: lat.valueAsNumber });
        }
      };
      modal.showModal();
    }
    // Natural Earth 1:110m, public domain.
    function showRoute(preview) {
      state().preview = preview;
      render();
    }
    const reducedMotion = matchMedia("(prefers-reduced-motion: reduce)");
    let flow, mapVisible = false;
    function stopFlow() {
      flow?.cancel();
      flow = null;
    }
    function syncFlow() {
      const path = $("routeCurve");
      if (!path || !mapVisible || document.hidden || !document.hasFocus() || reducedMotion.matches ||
          document.querySelector("dialog[open]")) {
        stopFlow();
        return;
      }
      if (flow) return;
      // Sample the projected curve only when the map changes. Animate a separate layer, never the map.
      const matrix = path.getCTM(), length = path.getTotalLength();
      if (!matrix || !length) return;
      const frames = Array.from({ length: 145 }, (_, i) => {
        const point = path.getPointAtLength(length * i / 144).matrixTransform(matrix);
        return {
          transform: `translate3d(${point.x}px,${point.y}px,0)`,
          opacity: Math.min(1, i / 6, (144 - i) / 6),
          easing: "steps(1, end)",
        };
      });
      flow = document.querySelector(".routeSignal").animate(frames, { duration: 6000, iterations: Infinity });
    }
    const mapVisibility = new IntersectionObserver(entries => {
      const last = entries[entries.length - 1];
      if (!last.target.isConnected) return;
      mapVisible = last.isIntersecting;
      syncFlow();
    });
    const mapSize = new ResizeObserver(() => { stopFlow(); syncFlow(); });
    window.addEventListener("focus", syncFlow);
    window.addEventListener("blur", stopFlow);
    document.addEventListener("visibilitychange", syncFlow);
    reducedMotion.addEventListener("change", syncFlow);
    const dialogs = new MutationObserver(syncFlow);
    document.querySelectorAll("dialog").forEach(d => dialogs.observe(d, { attributeFilter: ["open"] }));
    function mapView(s) {
      const n = s.preview ? s.to : s.live,
        node = findNode(n);
      const hops = (node?.Regions || []).map((c, i) =>
          c === "KR" && /SEOUL|首尔/i.test(node.Hops[i]) ? "SEL" : c,
        );
      const known = hops.length && !node.Problem && hops.every((c) => places[c]);
      const [ox, oy] = originPoint ? project([null, originPoint.Lon, originPoint.Lat]) : [520, 190];
      const top = Math.min(0, oy - 32), bottom = Math.max(240, oy + (originPoint ? 68 : 32));
      const deviceX = Math.max(27, Math.min(873, ox));
      const deviceY = originPoint ? oy + 42 : oy;
      let curve = `M${ox} ${oy}`, x = ox, y = oy;
      const pins = (known ? hops : [])
        .map((code, i) => {
          const place = places[code],
            [a, b] = project(place);
          const midX = (x + a) / 2, controlY = i ? -32 : Math.max(top + 4, Math.min(b, y) - 46);
          curve += ` Q${midX} ${controlY} ${a} ${b}`;
          // At t=0.5 the tangent of a quadratic Bézier is parallel to its chord.
          const arrow = Math.hypot(a - x, b - y) < 72 ? "" :
            `<path class="mapPinArrow" d="M-5 -5L2 0L-5 5" transform="translate(${midX} ${(y + 2 * controlY + b) / 4}) rotate(${Math.atan2(b - y, a - x) * 180 / Math.PI})" fill="none" stroke-width="3" stroke-linecap="round" stroke-linejoin="round"/>`;
          x = a;
          y = b;
          const labelRight = a < 155 || (a < 740 && ox <= a && a - ox < 180 && Math.abs(oy - b) < 70);
          const title = place[0] + (i < hops.length - 1 ? " · 中转" : " · 出口");
          return `${arrow}<g class="mapPin" transform="translate(${a} ${b})"><title>${place[0]} · ${place[3]} · ${place[2]}°, ${place[1]}°</title><circle r="18" fill="none" opacity=".34"/><circle class="mapPinRing" r="11" fill-opacity=".22"/><circle class="mapPinCore" r="4"/>
  <g transform="translate(${labelRight ? 21 : -155} -16)"><rect class="mapLabelBg" width="134" height="32" rx="7" stroke-opacity=".6"/><text class="mapLabelText" x="67" y="21" text-anchor="middle" stroke="none" font-size="15" font-weight="600">${title}</text></g></g>`;
        })
        .join("");
      return `<div class="geoBar"><button class="${s.preview ? "" : "chosen"}" aria-pressed="${!s.preview}" onclick="showRoute(false)">当前路径</button><button class="${s.preview ? "candidate" : ""}" aria-pressed="${s.preview}" onclick="showRoute(true)" ${s.to ? "" : "disabled"}>候选路径</button><button id="origin" onclick="editLocation()" title="设置本机位置">⌖ 本机 · ${esc(originPoint?.Name || "设置位置")}</button><small>${known ? "按节点名称推断 · 非机房定位" : "位置未知 · 仅展示配置路径"}</small></div>
 <div class="routeMap${s.preview ? " preview" : ""}" ${known ? "" : "hidden"}><svg class="ocean" viewBox="${Math.min(0, ox - 10)} ${top} ${900 + Math.max(0, 10 - ox, ox - 890)} ${bottom - top}" aria-hidden="true">
 <path class="mapLand" stroke-opacity=".68" fill="none" stroke-width="2.1" stroke-linecap="round" stroke-dasharray=".1 3.9" d="M736 0h64.1M112 4h12.1M180 4h4.1M292 4h16.1M724 4h16.1M760 4h24.1M92 8h20.1M308 8h0.1M316 8h8.1M684 8h0.1M704 8h4.1M716 8h0.1M728 8h12.1M748 8h24.1M100 12h4.1M320 12h4.1M664 12h4.1M744 12h16.1M208 16h12.1M288 16h56.1M408 16h16.1M672 16h12.1M692 16h4.1M708 16h8.1M732 16h8.1M752 16h8.1M200 20h4.1M280 20h56.1M652 20h16.1M728 20h4.1M196 24h4.1M236 24h8.1M268 24h116.1M412 24h16.1M652 24h8.1M668 24h20.1M696 24h0.1M708 24h20.1M740 24h20.1M768 24h0.1M124 28h12.1M200 28h4.1M232 28h228.1M564 28h16.1M668 28h32.1M724 28h4.1M740 28h44.1M108 32h40.1M216 32h8.1M236 32h4.1M248 32h232.1M492 32h16.1M556 32h60.1M624 32h40.1M676 32h28.1M716 32h4.1M728 32h8.1M752 32h4.1M772 32h20.1M100 36h64.1M176 36h0.1M184 36h60.1M252 36h268.1M552 36h188.1M748 36h8.1M772 36h0.1M784 36h16.1M4 40h4.1M16 40h8.1M96 40h52.1M168 40h368.1M548 40h196.1M780 40h12.1M800 40h4.1M12 44h12.1M92 44h20.1M124 44h24.1M156 44h348.1M528 44h0.1M560 44h180.1M748 44h8.1M768 44h4.1M780 44h16.1M80 48h24.1M116 48h392.1M552 48h180.1M756 48h0.1M788 48h4.1M800 48h0.1M76 52h28.1M120 52h332.1M464 52h0.1M472 52h20.1M552 52h172.1M768 52h12.1M76 56h32.1M136 56h312.1M468 56h0.1M560 56h16.1M584 56h0.1M616 56h108.1M772 56h16.1M800 56h0.1M52 60h0.1M92 60h12.1M124 60h288.1M460 60h4.1M572 60h0.1M628 60h100.1M772 60h32.1M52 64h0.1M84 64h4.1M96 64h4.1M116 64h288.1M452 64h16.1M564 64h0.1M632 64h108.1M772 64h36.1M44 68h0.1M52 68h4.1M84 68h0.1M116 68h284.1M452 68h12.1M552 68h0.1M640 68h116.1M768 68h48.1M40 72h4.1M52 72h8.1M76 72h336.1M420 72h0.1M456 72h4.1M632 72h0.1M640 72h116.1M768 72h52.1M52 76h12.1M72 76h340.1M420 76h0.1M456 76h0.1M644 76h116.1M768 76h52.1M68 80h344.1M420 80h0.1M644 80h148.1M820 80h0.1M52 84h360.1M660 84h140.1M816 84h12.1M60 88h92.1M160 88h28.1M196 88h212.1M420 88h0.1M656 88h144.1M828 88h0.1M60 92h32.1M100 92h36.1M148 92h32.1M192 92h212.1M656 92h140.1M804 92h4.1M44 96h0.1M60 96h20.1M92 96h4.1M104 96h28.1M164 96h16.1M192 96h208.1M420 96h4.1M656 96h128.1M40 100h28.1M92 100h8.1M112 100h20.1M148 100h0.1M168 100h12.1M200 100h184.1M652 100h132.1M44 104h16.1M84 104h0.1M100 104h20.1M128 104h60.1M196 104h164.1M368 104h16.1M416 104h0.1M652 104h124.1M40 108h20.1M104 108h0.1M116 108h4.1M132 108h52.1M200 108h156.1M376 108h4.1M412 108h4.1M656 108h116.1M44 112h12.1M88 112h0.1M100 112h0.1M132 112h56.1M200 112h168.1M380 112h4.1M408 112h4.1M660 112h108.1M48 116h0.1M60 116h28.1M156 116h204.1M380 116h4.1M400 116h12.1M660 116h112.1M48 120h40.1M152 120h208.1M392 120h0.1M668 120h96.1M40 124h56.1M116 124h4.1M152 124h212.1M672 124h88.1M40 128h64.1M116 128h248.1M672 128h0.1M680 128h76.1M40 132h100.1M148 132h32.1M192 132h172.1M676 132h0.1M684 132h40.1M736 132h0.1M756 132h4.1M32 136h112.1M152 136h32.1M196 136h168.1M676 136h4.1M688 136h28.1M756 136h4.1M28 140h120.1M156 140h28.1M208 140h152.1M684 140h0.1M692 140h24.1M760 140h0.1M28 144h120.1M160 144h28.1M200 144h4.1M232 144h124.1M684 144h0.1M696 144h20.1M768 144h0.1M24 148h128.1M160 148h48.1M236 148h116.1M364 148h0.1M700 148h16.1M756 148h4.1M20 152h132.1M164 152h44.1M240 152h0.1M248 152h28.1M296 152h32.1M700 152h16.1M740 152h4.1M768 152h4.1M24 156h128.1M168 156h36.1M248 156h24.1M300 156h24.1M336 156h0.1M700 156h20.1M736 156h4.1M780 156h4.1M24 160h132.1M168 160h32.1M248 160h20.1M300 160h28.1M364 160h4.1M708 160h32.1M768 160h0.1M784 160h0.1M796 160h0.1M24 164h136.1M172 164h20.1M248 164h16.1M300 164h0.1M308 164h20.1M364 164h4.1M716 164h24.1M20 168h144.1M172 168h12.1M252 168h8.1M308 168h24.1M364 168h0.1M732 168h20.1M24 172h152.1M252 172h8.1M312 172h20.1M364 172h0.1M372 172h0.1M744 172h8.1M24 176h144.1M188 176h0.1M252 176h8.1M320 176h12.1M368 176h0.1M376 176h0.1M748 176h4.1M784 176h4.1M28 180h160.1M256 180h4.1M328 180h0.1M360 180h0.1M752 180h0.1M776 180h4.1M788 180h16.1M32 184h156.1M256 184h0.1M264 184h0.1M308 184h4.1M376 184h0.1M756 184h4.1M768 184h44.1M36 188h148.1M264 188h0.1M312 188h0.1M772 188h44.1M40 192h20.1M76 192h104.1M304 192h0.1M316 192h4.1M352 192h8.1M772 192h56.1M88 196h92.1M308 196h0.1M316 196h4.1M348 196h8.1M772 196h60.1M88 200h88.1M312 200h8.1M344 200h12.1M768 200h68.1M88 204h80.1M312 204h8.1M336 204h20.1M364 204h0.1M372 204h0.1M384 204h0.1M764 204h72.1M88 208h76.1M316 208h4.1M340 208h12.1M364 208h4.1M392 208h4.1M764 208h80.1M88 212h72.1M316 212h8.1M340 212h12.1M360 212h0.1M396 212h0.1M404 212h12.1M440 212h0.1M764 212h92.1M92 216h68.1M320 216h4.1M368 216h0.1M404 216h20.1M760 216h108.1M96 220h60.1M328 220h0.1M412 220h16.1M436 220h0.1M760 220h112.1M96 224h64.1M332 224h12.1M408 224h20.1M764 224h108.1M96 228h64.1M376 228h0.1M432 228h0.1M768 228h104.1M100 232h60.1M468 232h0.1M768 232h100.1M96 236h64.1M392 236h12.1M420 236h0.1M772 236h92.1M96 240h64.1M184 240h0.1M380 240h0.1M388 240h12.1M420 240h0.1M772 240h92.1M96 244h64.1M180 244h8.1M376 244h24.1M420 244h4.1M480 244h0.1M776 244h88.1M92 248h64.1M176 248h8.1M372 248h36.1M416 248h8.1M784 248h80.1M96 252h56.1M176 252h8.1M368 252h60.1M788 252h72.1M96 256h52.1M176 256h4.1M360 256h72.1M788 256h72.1M100 260h48.1M172 260h8.1M352 260h84.1M788 260h68.1M100 264h48.1M172 264h8.1M348 264h92.1M788 264h60.1M100 268h44.1M176 268h0.1M348 268h96.1M788 268h52.1M104 272h40.1M348 272h96.1M788 272h52.1M104 276h36.1M352 276h92.1M788 276h52.1M108 280h28.1M352 280h92.1M788 280h48.1M108 284h28.1M352 284h32.1M392 284h52.1M784 284h48.1M112 288h16.1M352 288h20.1M400 288h40.1M784 288h44.1M112 292h0.1M356 292h0.1M412 292h24.1M784 292h32.1M824 292h0.1M412 296h24.1M784 296h36.1M416 300h16.1M500 300h8.1M780 300h36.1M500 304h4.1M780 304h24.1M428 308h4.1M500 308h0.1M780 308h16.1M428 312h4.1M492 312h0.1M784 312h16.1M484 316h4.1M780 316h16.1M480 320h8.1M776 320h16.1M776 324h20.1M236 328h0.1M776 328h16.1M776 332h12.1M776 336h12.1M780 340h12.1M792 344h0.1M784 380h4.1M776 384h12.1M844 400h4.1M560 404h0.1M836 404h16.1"/>
 <path class="mapRouteGlow" d="${curve}" fill="none" stroke-width="7" opacity=".12"/><path id="routeCurve" d="${curve}" fill="none" stroke-width="2" stroke-dasharray="${s.preview ? "6 5" : "none"}"/>
 ${pins}
 ${originPoint ? `<path class="mapDevice" d="M${ox} ${oy} L${deviceX} ${deviceY}" stroke-dasharray="3 3"/><circle class="mapOrigin" cx="${ox}" cy="${oy}" r="5" stroke-width="2"/>` : ""}
 <g id="device" class="mapDevice" transform="translate(${deviceX} ${deviceY})"><circle class="mapDeviceBg" r="22"/><rect x="-11" y="-8" width="22" height="14" rx="2" fill="none" stroke-width="1.5"/><path d="M-14 9H14" stroke-width="2"/></g>
 ${originPoint ? "" : '<text class="mapDeviceText" x="520" y="231" text-anchor="middle" font-size="14">本机 · 示意</text>'}</svg><span class="routeSignal" aria-hidden="true"></span></div>
 <div class="journey ${s.preview ? "preview" : ""}">${s.preview ? "候选" : "当前"}　<b>本机${originPoint ? "（" + esc(originPoint.Name) + "）" : ""} → ${esc(chain(n))} → ${names[idx]}</b>${node?.Hops?.length > 1 ? "　·　" + esc(node.Hops.join(" → ")) : ""}</div>`;
    }
    function detail(j) {
      const buttons = [...document.querySelectorAll("button.status")];
      const expand =
        j === undefined
          ? buttons.some((b) => b.getAttribute("aria-expanded") === "false")
          : $("details" + j).hidden;
      for (const b of buttons) {
        const id = b.getAttribute("aria-controls");
        if (j !== undefined && id !== "details" + j) continue;
        $(id).hidden = !expand;
        b.setAttribute("aria-expanded", String(expand));
      }
      const full = buttons.every((b) => b.getAttribute("aria-expanded") === "true");
      $("toggleText").textContent = full ? "全部收起" : "全部展开";
      document.querySelector(".report").setAttribute("aria-expanded", String(full));
    }
    function closeRoutes() {
      $("matches").hidden = true;
      $("route").setAttribute("aria-expanded", "false");
    }
    function positionRoutes() {
      const list = $("matches");
      if (!list || list.hidden) return;
      const rect = $("route").getBoundingClientRect();
      const narrow = window.innerWidth <= 880;
      const scroller = narrow ? document.querySelector("main") : (document.querySelector(".article-scroll") || document.querySelector("main"));
      const sr = scroller ? scroller.getBoundingClientRect() : { top: 0, bottom: innerHeight };
      let topBound = Math.max(0, sr.top);
      let bottomBound = Math.min(innerHeight, sr.bottom);
      if (narrow) {
        const hdr = document.querySelector("header");
        if (hdr) topBound = Math.max(topBound, hdr.getBoundingClientRect().bottom);
      } else {
        const stickyHead = document.querySelector(".scene-sticky-header");
        const stickyFoot = document.querySelector(".sticky-actions");
        if (stickyHead) topBound = Math.max(topBound, stickyHead.getBoundingClientRect().bottom);
        if (stickyFoot) bottomBound = Math.min(bottomBound, stickyFoot.getBoundingClientRect().top);
      }
      const above = rect.top - topBound - 12;
      const below = bottomBound - rect.bottom - 12;
      const up = below < 210 && above > below;
      list.classList.toggle("above", up);
      list.style.setProperty("--space", Math.max(48, Math.floor(up ? above : below)) + "px");
    }
    window.addEventListener("resize", positionRoutes);
    document.querySelector("main").addEventListener("scroll", positionRoutes);
    document.querySelector("article").addEventListener("scroll", positionRoutes, { capture: true });
    document.addEventListener("focusin", (e) => {
      if ($("matches") && !e.target.closest(".routeField")) closeRoutes();
    });
    function searchKey(e) {
      if (e.isComposing) return;
      if (e.key === "Escape") {
        e.preventDefault();
        closeRoutes();
      }
      if (e.key === "ArrowDown" || e.key === "Enter") {
        e.preventDefault();
        searchRoutes();
        const first = $("matches").querySelector("button.match-opt");
        if (e.key === "Enter") first?.click();
        else first?.focus();
      }
    }
    document.addEventListener("pointerdown", (e) => {
      if ($("matches") && !e.target.closest(".routeField")) closeRoutes();
    });
    document.addEventListener("keydown", (e) => {
      if (e.metaKey && e.key === "," && !e.altKey && !e.ctrlKey && !e.shiftKey && !modal.open && !updates.open) {
        e.preventDefault();
        $("settings").click();
        return;
      }
      if (!e.target.closest("#matches")) return;
      if (e.key === "Escape") {
        $("route").focus();
        closeRoutes();
        return;
      }
      if (e.key === "ArrowDown" || e.key === "ArrowUp") {
        e.preventDefault();
        const opts = [...$("matches").querySelectorAll("button.match-opt")];
        const i = opts.indexOf(e.target);
        if (e.key === "ArrowDown") {
          const next = i < 0 ? opts[0] : opts[i + 1];
          next?.focus();
        } else {
          if (i <= 0) $("route").focus();
          else opts[i - 1]?.focus();
        }
      }
    });
    function edit(j) {
      if (j < 0 && state().rows.length >= 32) return;
      const s = state(),
        r = s.rows[j] || [1, ""];
      modal.innerHTML = `<form id="editor"><h2>${j < 0 ? "添加" : "编辑"}通过条件</h2><p class="muted">${names[idx]} · 修改后需要重新检查。所有条件必须同时满足。</p><label>检查字段<select id="field">${fields.map((x, k) => '<option value="' + k + '" ' + (k === r[0] ? "selected" : "") + ">" + x + "</option>").join("")}</select></label><div id="value"></div><p id="error" class="bad" role="alert"></p><div class="actions"><span class="grow"></span><button type="button" onclick="modal.close()">取消</button><button class="primary">保存条件</button></div></form>`;
      function input() {
        const k = +$("field").value;
        $("value").innerHTML =
          "<label>" +
          ["期望地区", "期望 IPv4 地址", "最长耗时（毫秒）", "本地匹配域名", "本地 DNS 策略域名"][k] +
          '<input id="expected" required maxlength="253"></label>' +
          (k === 2
            ? '<div class="preset-chips"><button type="button" data-ms="1500">1500 ms · 优秀</button><button type="button" data-ms="3000">3000 ms · 默认</button><button type="button" data-ms="5000">5000 ms · 宽松</button></div>'
            : "") +
          "<small>" +
          [
            "填两位地区码或「自动」跟随线路",
            "填写公网 IPv4，每段数字不能有前导零",
            "通过条件与请求超时上限分开判断",
            "静态匹配，不发送请求",
            "仅比对本地策略，不查询 DNS",
          ][k] +
          "</small>";
        for (const btn of $("value").querySelectorAll(".preset-chips button")) {
          btn.onclick = () => {
            $("expected").value = btn.dataset.ms;
            $("expected").focus();
          };
        }
        $("expected").value = k === r[0] ? r[1] : ["自动", "", String(defaultCheckMs), targets[idx], targets[idx]][k];
        $("error").textContent = "";
      }
      $("field").onchange = input;
      input();
      $("editor").onsubmit = async (e) => {
        e.preventDefault();
        const k = +$("field").value;
        let v = $("expected").value.trim();
        v = k === 0 ? v.toUpperCase() : v.toLowerCase();
        const form = e.currentTarget, input = $("expected"), field = $("field");
        if (field.disabled) return;
        field.disabled = input.disabled = true;
        try {
          await call("ValidateCondition", { Field: fields[k], Value: v });
        } catch (err) {
          if (form.isConnected) $("error").textContent = err.message || String(err);
          return;
        } finally {
          field.disabled = input.disabled = false;
        }
        if (!modal.open || !form.isConnected || s !== state()) return;
        if (s.rows.some(([a, b], i) => i !== j && a === k && v === b)) {
          $("error").textContent = "已存在相同条件";
          return;
        }
        invalidate(s);
        s.rows[j < 0 ? s.rows.length : j] = [k, v];
        modal.close();
        render();
      };
      modal.showModal();
    }
    const $ = (id) => document.getElementById(id),
      modal = $("modal");
    const names = [
      "Claude",
      "Codex CLI",
      "Codex 桌面",
      "AGY CLI",
      "AGY 桌面",
      "YouTube / X",
      "GitHub",
      "Gemini 网页",
      "百度 / QQ",
    ];
    // Indices into names. Diagnostics is about desktop processes, so its sidebar
    // leaves out the CLI and web entries.
    const desktopApps = [0, 2, 4];
    const targets = [
      "api.anthropic.com",
      "chatgpt.com",
      "chatgpt.com",
      "daily-cloudcode-pa.googleapis.com",
      "daily-cloudcode-pa.googleapis.com",
      "youtube.com",
      "github.com",
      "gemini.google.com",
      "baidu.com",
    ];
    const esc = (x) =>
      String(x ?? "")
        .replaceAll("&", "&amp;")
        .replaceAll("<", "&lt;")
        .replaceAll(">", "&gt;")
        .replaceAll('"', "&quot;")
        .replaceAll("'", "&#39;");
    const call = (name, ...args) => mygo.call("Service." + name, ...args);
    let idx = 0,
      snapshot = null,
      all = [],
      saved = [],
      undo = false,
      busy = false,
      generation = 0;
    const state = () => all[idx];
    const findNode = (name) => snapshot?.Nodes?.find((n) => n.Name === name);
    const defaults = (i) => [
      [0, "自动"],
      [2, String(defaultCheckMs)],
      [3, targets[i]],
      ...(i === 0 ? [[4, targets[i]]] : []),
    ];
    const plan = (s) => ({
      App: s.app,
      Target: s.to,
      Conditions: s.rows.map(([k, v]) => ({ Field: fields[k], Value: v })),
    });
    const rows = (p) => p.Conditions.map((c) => [fields.indexOf(c.Field), c.Value]);
    function chain(name) {
      const node = findNode(name);
      if (!node) return name || "路径未知";
      if (node.Problem) return node.Problem;
      return node.Hops.map(
        (h, i) =>
          (/SEOUL|首尔/i.test(h) && node.Regions[i] === "KR"
            ? "韩国首尔"
            : places[node.Regions[i]]?.[0] || h) + (i === node.Hops.length - 1 ? "出口" : "中转"),
      ).join(" → ");
    }
    function message(x = "") {
      $("message").textContent = String(x?.message || x);
      $("message").hidden = !x;
    }
    function initialDraft(app, i) {
      const live = snapshot.Current[app],
        p = saved.find((p) => p.App === app);
      return { app, live, to: p?.Target || live, rows: p ? rows(p) : defaults(i), preview: !!p };
    }
    async function task(fn) {
      if (busy) return;
      const id = ++generation;
      busy = true;
      message();
      render();
      try {
        await fn(id);
      } catch (e) {
        if (id === generation) message(e);
      } finally {
        if (id === generation) {
          busy = false;
          render();
        }
      }
    }
    function authorize() {
      task(async (id) => {
        const data = await call("Authorize");
        if (id !== generation) return;
        const location = await call("MapLocation").catch((e) => {
          if (id === generation) message(e);
          return null;
        });
        if (id !== generation) return;
        originPoint = location;
        nodeProbes.clear();
        routeRegion = "ALL";
        snapshot = data.Snapshot;
        saved = data.Saved || [];
        undo = data.CanUndo;
        all = names.map(initialDraft);
      });
    }
    async function revoke() {
      // One way only: diagnostics never reaches back into Service state.
      void revokeDiagnostics();
      generation++;
      busy = false;
      snapshot = null;
      all = [];
      saved = [];
      undo = false;
      nodeProbes.clear();
      routeRegion = "ALL";
      modal.close();
      message();
      render();
      await call("Revoke");
    }
    let routeRegion = "ALL";
    let nodeProbes = new Map();
    function nodeProbeKey(n) {
      if (!n) return "";
      return n.Hops?.length ? JSON.stringify(n.Hops) : n.Name;
    }
    function recordProbe(nodeName, m) {
      const n = findNode(nodeName);
      if (!n || !m) return;
      nodeProbes.set(nodeProbeKey(n), { cc: m.Country || "", ms: m.Total || 0, timeout: !!m.Timeout, failure: m.Failure || "" });
    }
    function setRouteRegion(region) {
      routeRegion = region;
      searchRoutes();
      $("route")?.focus();
    }
    let pendingInvalidation = Promise.resolve();
    function invalidate(s) {
      s.report = null;
      s.applied = false;
      pendingInvalidation = Promise.all([pendingInvalidation, call("Invalidate", s.app)]).then(() => {}, message);
    }
    function pick(i) {
      if (busy) return;
      const s = state();
      invalidate(s);
      s.to = snapshot.Nodes[i].Name;
      s.preview = true;
      message();
      render();
    }
    function probeTagHtml(n) {
      const p = nodeProbes.get(nodeProbeKey(n));
      if (!p) return "";
      if (p.timeout || p.failure || !p.ms) return '<span class="probe-tag">未完成</span>';
      const cls = p.ms <= 1500 ? "fast" : p.ms <= defaultCheckMs ? "normal" : "slow";
      return `<span class="probe-tag ${cls}">${esc((p.cc ? p.cc + " · " : "") + p.ms + " ms")}</span>`;
    }
    function searchRoutes() {
      const list = $("matches"),
        q = $("route").value.trim().toLowerCase();
      list.hidden = false;
      $("route").setAttribute("aria-expanded", "true");
      positionRoutes();
      const chips = [
        ["ALL", "全部"],
        ["US", "美国 US"],
        ["JP", "日本 JP"],
        ["SG", "新加坡 SG"],
        ["HK", "香港 HK"],
        ["PROBED", "已测速"],
      ]
        .map(
          ([k, label]) =>
            `<button type="button" class="rchip ${routeRegion === k ? "active" : ""}" onclick="setRouteRegion('${k}')">${label}</button>`,
        )
        .join("");
      const opts =
        (snapshot.Nodes || [])
          .map((n, i) => {
            if (routeRegion === "PROBED") {
              if (!nodeProbes.has(nodeProbeKey(n))) return "";
            } else if (routeRegion !== "ALL") {
              const regions = n.Regions || [];
              if (!regions.includes(routeRegion) && !n.Name.toUpperCase().includes(routeRegion)) return "";
            }
            if (
              ![n.Name, chain(n.Name), ...(n.Hops || []), ...(n.Regions || [])]
                .join(" ")
                .toLowerCase()
                .includes(q)
            )
              return "";
            return `<button type="button" onclick="pick(${i})" class="match-opt ${n.Name === state().to ? "chosen" : ""}"><span>${esc(n.Name)} <small>${esc(chain(n.Name))}</small></span>${probeTagHtml(n)}</button>`;
          })
          .join("") || '<small style="display:block;padding:6px">没有匹配的线路</small>';
      list.innerHTML = `<div class="region-chips">${chips}</div>${opts}`;
    }
    function resetDraft() {
      const s = state();
      invalidate(s);
      all[idx] = initialDraft(s.app, idx);
      message();
      render();
    }
    function removeRow(i) {
      const s = state();
      invalidate(s);
      s.rows.splice(i, 1);
      render();
    }
    function restore() {
      const s = state();
      invalidate(s);
      s.rows = defaults(idx);
      render();
    }
    function selectApp(i) {
      if (!busy) {
        closeDiagnostics();
        idx = i;
        message();
        render();
      }
    }
    function present(title, content) {
      modal.innerHTML = `<div class="row"><h2 class="grow">${esc(title)}</h2><button onclick="modal.close()">关闭</button></div>${content}`;
      modal.showModal();
      modal.scrollTop = 0;
    }
    function isValidDraft(s) {
      const node = findNode(s.to);
      return !!(node && !node.Problem && s.rows.length > 0 && snapshot?.Mode === "rule");
    }
    function check() {
      const s = state();
      task(async (id) => {
        await pendingInvalidation;
        if (id !== generation) return;
        const fresh = await call("RefreshForPreview");
        if (id !== generation) return;
        if (fresh) {
          snapshot = fresh;
          nodeProbes.clear();
          for (const item of all) {
            item.live = fresh.Current[item.app];
            item.report = null;
            item.until = 0;
          }
        }
        const diff = await call("Preview", plan(s));
        if (id !== generation) return;
        present(
          "检查前预览",
          `${fresh ? '<p class="muted">已刷新本机线路，保留候选和条件。旧检查结果已失效，请核对后再检查。</p>' : ''}<p>${s.app}　${esc(s.live)} → ${esc(s.to)}</p>
 <p>${esc(chain(s.to))}</p><p>隔离内核并行访问以下两个 HTTPS 地址。TUN 开启且首跳公网 IPv4 有明确的 /32 直连规则时，首跳会尝试绑定默认物理网卡，首跳可见本机网络出口。服务会收到候选出口 IP。</p>
 <p class="muted">ip-check-origin.leeguoo.com/cdn-cgi/trace<br>ip-check.leeguoo.com/</p>
 <p>不访问业务域名，不切换系统线路。</p>${diffView(diff)}
 <button class="primary" onclick="run()">允许本次 Check</button>`,
        );
      });
    }
    function checkBatch() {
      task(async (id) => {
        await pendingInvalidation;
        if (id !== generation) return;
        const fresh = await call("RefreshForPreview");
        if (id !== generation) return;
        if (fresh) {
          snapshot = fresh;
          nodeProbes.clear();
          for (const item of all) {
            item.live = fresh.Current[item.app];
            item.report = null;
            item.until = 0;
          }
        }
        const batch = all.filter((x) => x.included && isValidDraft(x));
        if (!batch.length) return message("没有可检查的已选应用");
        const plans = batch.map(plan);
        const diffs = await Promise.all(plans.map((p) => call("Preview", p)));
        if (id !== generation) return;
        const groups = new Map();
        batch.forEach((item, i) => {
          const n = findNode(item.to);
          const key = n?.Hops?.length ? JSON.stringify(n.Hops) : `name:${item.to}`;
          if (!groups.has(key)) groups.set(key, { target: item.to, items: [] });
          groups.get(key).items.push({ item, diff: diffs[i] });
        });
        const groupHtml = [...groups.values()]
          .map(
            (g) => `<div class="batch-group">
              <div><b>${esc(g.target)}</b> · ${esc(chain(g.target))}</div>
              <p class="muted">${g.items.map((x) => esc(x.item.app)).join("、")}（共用 1 次探测）</p>
              ${g.items.map((x) => `<details><summary>${esc(x.item.app)} 规则变更 · ${x.diff?.length || 0} 条</summary><p class="muted">${(x.diff || []).map(esc).join("<br>") || "无规则变更，仅核对条件"}</p></details>`).join("")}
            </div>`,
          )
          .join("");
        present(
          `批量检查前预览 · ${batch.length} 个应用`,
          `${fresh ? '<p class="muted">已刷新本机线路，保留候选和条件。旧检查结果已失效，请核对后再检查。</p>' : ""}
          <p>本次将按底层路径去重，共启动 <b>${groups.size}</b> 次隔离内核探测，复用结果评估 <b>${batch.length}</b> 个已选应用。</p>
          <p>隔离内核并行访问以下两个 HTTPS 地址。TUN 开启且首跳公网 IPv4 有明确的 /32 直连规则时，首跳会尝试绑定默认物理网卡，首跳可见本机网络出口。服务会收到候选出口 IP。</p>
          <p class="muted">ip-check-origin.leeguoo.com/cdn-cgi/trace<br>ip-check.leeguoo.com/</p>
          ${groupHtml}
          <button id="confirmBatchRun" class="primary">允许批量 Check (${batch.length})</button>`,
        );
        $("confirmBatchRun").onclick = () => runBatch(batch, plans);
      });
    }
    function runBatch(batch, plans) {
      modal.close();
      for (const item of batch) {
        item.report = null;
        item.applied = false;
      }
      task(async (id) => {
        await pendingInvalidation;
        if (id !== generation) return;
        const reports = await call("CheckBatch", plans);
        if (id !== generation) return;
        const until = Date.now() + 119000;
        const pairs = [];
        plans.forEach((p, i) => {
          const item = all.find((x) => x.app === p.App);
          const rep = reports[i];
          if (!item || !rep) return;
          item.report = rep;
          item.until = until;
          recordProbe(item.to, rep.Measure);
          pairs.push([item, rep]);
        });
        setTimeout(() => {
          let changed = false;
          for (const [item, rep] of pairs) {
            if (item.report === rep && !item.applied && rep.Receipt) {
              rep.Receipt = "";
              changed = true;
            }
          }
          if (changed && !busy) render();
        }, 119000);
      });
    }
    function diffView(diff) {
      return `<details open><summary>副本规则变更 · ${diff?.length || 0} 条</summary><p class="muted">${(diff || []).map(esc).join("<br>") || "无规则变更，仅核对条件"}</p></details>`;
    }
    function run() {
      modal.close();
      const s = state();
      s.included = true;
      s.report = null;
      s.applied = false;
      task(async (id) => {
        await pendingInvalidation;
        if (id !== generation) return;
        const result = await call("Check", plan(s));
        if (id !== generation) return;
        s.report = result;
        s.until = Date.now() + 119000;
        recordProbe(s.to, result.Measure);
        setTimeout(() => {
          if (s.report === result && !s.applied) {
            result.Receipt = "";
            if (!busy) render();
          }
        }, 119000);
      });
    }
    const passed = (s) => !!s.report?.Pass && !!s.report.Receipt && s.until > Date.now() && !s.applied;
    function review() {
      const batch = all.filter((s) => s.included);
      if (!batch.length || !batch.every(passed)) return message("所选应用必须逐一通过检查");
      present(
        "确认应用到个人副本？",
        batch
          .map(
            (s) => `<p><b>${s.app}</b>　${esc(s.live)} → ${esc(s.to)}</p>
 <p>${s.rows.map(([k, v]) => fields[k] + " · " + esc(v)).join("<br>")}</p>${diffView(s.report.Changes)}`,
          )
          .join("") +
          '<p>将再次执行同一组 Check。复查成功后仅保存本机个人 YAML，不改动代理客户端。</p><button id="commitCopy" class="primary">确认并复查</button>',
      );
      $("commitCopy").onclick = () => {
        modal.close();
        task(async (id) => {
          const requests = batch.map((s) => ({ Plan: plan(s), Receipt: s.report?.Receipt || "" }));
          for (const s of batch) s.report.Receipt = "";
          const next = await call("Apply", requests);
          if (id !== generation) return;
          if (JSON.stringify(next) !== JSON.stringify(saved)) undo = true;
          saved = next;
          for (const s of all) {
            if (s.report) s.report.Receipt = "";
            s.included = false;
          }
          for (const s of batch) s.applied = true;
          message("已保存个人副本，运行线路保持不变。");
        });
      };
    }
    function undoCopy() {
      task(async (id) => {
        const old = await call("Undo");
        if (id === generation) {
          const previous = saved;
          saved = old || [];
          undo = false;
          all = all.map((s, i) => {
            const prior = previous.find((p) => p.App === s.app);
            const restored = saved.find((p) => p.App === s.app);
            if (prior && JSON.stringify(prior) !== JSON.stringify(restored) &&
                s.to === prior.Target && JSON.stringify(s.rows) === JSON.stringify(rows(prior))) {
              return initialDraft(s.app, i);
            }
            if (s.report) s.report.Receipt = "";
            return s;
          });
          message("已恢复上一份个人配置");
        }
      });
    }
    function exportFile() {
      present(
        "导出个人 YAML",
        all
          .map(
            (s, i) =>
              `<label><input type="checkbox" value="${i}" ${i === idx ? "checked" : ""}>${s.app} · ${esc(s.to || "缺少节点")}</label>`,
          )
          .join("") +
          '<p class="muted">导出所选草稿，不含代理凭据、授权或检查结果。</p><button class="primary" id="saveFile">选择位置</button>',
      );
      $("saveFile").onclick = () => {
        const list = [...modal.querySelectorAll("input:checked")].map((x) => plan(all[+x.value]));
        if (!list.length) return;
        modal.close();
        task(async () => {
          if (await call("Export", list)) message("个人 YAML 已导出");
        });
      };
    }
    function importFile() {
      task(async (id) => {
        const plans = await call("Import");
        if (!plans?.length || id !== generation) return;
        present(
          "导入到草稿",
          plans
            .map(
              (p) =>
                `<p>${esc(p.App)}　${esc(all[names.indexOf(p.App)].to)} → ${esc(p.Target)}　${findNode(p.Target) ? "" : "缺失，需重新绑定"}<br>${p.Conditions.length} 项条件</p>`,
            )
            .join("") +
            '<p>替换上述应用的草稿，保留其余设置。需要逐项检查。</p><button class="primary" id="loadFile">导入草稿</button>',
        );
        $("loadFile").onclick = () => {
          for (const p of plans) {
            const s = all[names.indexOf(p.App)];
            invalidate(s);
            s.to = p.Target;
            s.rows = rows(p);
            s.preview = true;
            s.included = true;
          }
          idx = names.indexOf(plans[0].App);
          modal.close();
          render();
        };
      });
    }
    async function lookup(observed = false) {
      const out = $("prediction");
      try {
        out.textContent = await call(
          observed ? "Observe" : "Lookup",
          names[idx],
          $("lookup").value.trim().toLowerCase(),
        );
      } catch (e) {
        out.textContent = String(e);
      }
    }
    function checkTiming(m) {
      if (!m) return "—";
      if (m.Timeout) return '<strong class="failed">超时</strong>';
      if (m.Failure) return '<strong class="failed">未完成</strong>';
      if (!m.Total) return "—";
      const [style, grade] = m.Total <= 1500 ? ["fast", "优秀"]
        : m.Total <= defaultCheckMs ? ["normal", "正常"] : ["slow", "较慢"];
      return `<strong class="${style}">${esc(m.Total)} ms · ${grade}</strong>`;
    }
    const ICONS = {
      base: '<svg width="15" height="15" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M8 1.8 14.2 8 8 14.2 1.8 8 8 1.8Z"/><path d="m5.8 8.1 1.5 1.5 3-3.2"/></svg>',
      country: '<svg width="15" height="15" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="8" cy="8" r="6"/><circle cx="8" cy="8" r="2.5"/></svg>',
      ip: '<svg width="15" height="15" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="8" cy="8" r="4.5"/><path d="M8 1.5v2.2M8 12.3v2.2M1.5 8h2.2M12.3 8h2.2"/></svg>',
      latency: '<svg width="15" height="15" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="8" cy="8" r="6"/><path d="M8 4.8V8l2.3 1.4"/></svg>',
      route: '<svg width="15" height="15" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M3 5.5h10M10.5 3 13 5.5 10.5 8M13 10.5H3M5.5 8 3 10.5 5.5 13"/></svg>',
      dns: '<svg width="15" height="15" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M2.5 5c1.3-1 2.7-1 4 0s2.7 1 4 0 2.2-1 3 0M2.5 8.2c1.3-1 2.7-1 4 0s2.7 1 4 0 2.2-1 3 0M2.5 11.4c1.3-1 2.7-1 4 0s2.7 1 4 0 2.2-1 3 0"/></svg>',
      plus: '<svg width="12" height="12" viewBox="0 0 12 12" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" aria-hidden="true"><path d="M6 2v8M2 6h8"/></svg>',
      chevron: '<svg class="chevron" width="12" height="12" viewBox="0 0 12 12" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="m2.8 4.4 3.2 3.2 3.2-3.2"/></svg>',
    };
    const iconKeys = ["country", "ip", "latency", "route", "dns"];
    function row(s, j) {
      const f = s.report?.Items[j + 1],
        base = j === -1;
      const [k, v] = base ? [-1, ""] : s.rows[j];
      const title = base ? "基础检查" : fields[k],
        text = base ? "配置有效 · 隔离 Check · 最终出口" : k === 2 ? "≤ " + v + " ms" + (f ? " · 实测 " + f.Got : "") : v;
      const status = f ? (f.Pass ? "通过" : f.Got === "未完成" ? "未完成" : "未通过") : "待检查";
      const actions = base
        ? '<div class="rowActions"><span class="requiredTag">始终必检</span></div>'
        : `<div class="rowActions"><button class="link" onclick="edit(${j})">编辑</button><button class="link del" onclick="removeRow(${j})">删除</button></div>`;
      const button = f
        ? `<button class="status ${f.Pass ? "ok" : "bad"}" aria-expanded="false" aria-controls="details${j}" aria-label="${title} · ${status}" onclick="detail(${j})">${status}${ICONS.chevron}</button>`
        : '<small class="status">待检查</small>';
      const info = f
        ? `<div class="inspect${f.Pass ? "" : " bad"}" hidden id="details${j}"><div class="evidence"><b>${title}</b><p><span class="kvLabel">期望</span>${esc(f.Want)}</p><p><span class="kvLabel">结果</span>${esc(f.Got || "无")}</p><p>${esc(f.Reason)}</p><small>${k >= 3 ? "本地静态匹配" : "固定 Check 地址 · HTTPS"}</small></div><div class="trace"><small>候选路径</small>${esc(chain(s.to))}<small>出口</small>${esc(s.report.Measure.Country)} ${esc(s.report.Measure.IP || "尚未获得")}<small>节点顺序来自配置，Check 仅观测最终出口。</small></div></div>`
        : "";
      return `<div class="line${base ? " baselineCheck" : ""}"><span class="symbol">${ICONS[base ? "base" : iconKeys[k]]}</span><div class="grow"><b>${title}</b><small>${esc(text)}</small></div>${button}${actions}</div>${info}`;
    }
    const guardStages = [
      ["local","Claude 代理与 API 入口"], ["system","系统代理"], ["zone","系统时区"],
      ["git","Git 代理"], ["npm","npm 代理"], ["routes","TUN、DNS 与分流"],
      ["-4","IPv4 探测"], ["-6","IPv6 探测"], ["guard","代理复核（旧版为专用入口）"], ["recheck","复核分流"],
    ];
    function probeLabel(r) {
      if (r.Probe === "live") return "实时探测";
      if (r.Probe === "shared") return "并发复用";
      if (r.Probe === "cache") return "复用 " + (r.AgeMs / 1000).toFixed(1) + " 秒前结果";
      return "";
    }
    const guardStatus = {warning:"无路由", passed:"通过", blocked:"拦截", running:"检查中", unknown:"结果未知"};
    const guardReasons = {mismatch:"与预期设置不符", command:"检查命令失败", controller:"无法核对内核",
      tun:"规则模式、TUN 或 DNS 劫持异常", node:"固定节点缺失或类型变化", asn:"缺少 AS399358 分流",
      domain:"域名规则缺失或目标错误", setup:"未设置节点、IP 或时区", error:"检查异常或超时"};
    // Fixed causes and cache notes written by newer hooks; older records omit them.
    const guardCauses = {dns:"域名解析失败", connect:"无法连接检测站", tls:"TLS 握手失败", cert:"证书验证失败",
      http:"检测站返回 HTTP 错误", timeout:"检测超时", curl:"其他请求错误", format:"响应格式异常", ip:"出口 IP 不符",
      region:"出口地区不符", warp:"WARP 状态不符", no_route_unverified:"无法确认 IPv6 持续无路由",
      identity_changed:"检查期间网络或分流变化", expired:"复核时结果已过期", budget:"剩余时间不足",
      lock_timeout:"等待并发探测超时", round_failed:"同一轮探测未通过", interrupted:"并发探测进程中断",
      cache_corrupt:"出口缓存损坏", cache_io:"出口缓存读写失败", cache_unsafe:"出口缓存文件被替换",
      error:"检查异常", unknown:"未记录细因"};
    const guardNotes = {near_expiry:"缓存临期，已主动重测", expired_retry:"复核时缓存过期，已重测一次",
      no_identity:"缺少可复用的网络身份，本次未共享", cache_unavailable:"出口缓存不可用，本次未共享"};
    const statKinds = {all:"全部", live:"实时双栈", cache:"缓存命中", shared:"并发复用", unknown:"方式未知"};
    const statStages = {wait:"等待锁", local:"代理与 API 入口", system:"系统代理", zone:"时区", git:"Git", npm:"npm",
      routes:"分流快照", "-4":"IPv4 探测", "-6":"IPv6 探测", slow:"双栈较慢一路", guard:"代理复核", recheck:"复核分流", decision:"结论"};
    function statsHTML(d) {
      const time = ms => new Date(ms).toLocaleString();
      if (d.State !== "ok") return `<p class="${d.State === "empty" ? "muted" : "bad"}">${d.State === "empty"
        ? "尚无归档记录。启用新版 Hook 并提交后再刷新。" : "归档不可读、损坏或权限过宽，本次未统计。"}</p>`;
      const gaps = [
        d.Oldest > d.From ? `归档最早记录为 ${time(d.Oldest)}，未覆盖完整时间范围` : "",
        d.Truncated ? "归档已达条数上限，较早记录可能已淘汰" : "",
        d.Bad ? `跳过 ${d.Bad} 条损坏记录` : ""
      ].filter(Boolean);
      // A window whose records are all damaged or evicted is not the same as an empty one.
      if (!d.Total) return `<p class="${d.Bad || d.Truncated ? "bad" : "muted"}">${time(d.From)} 之后没有${d.Bad ? "可解析" : "已完成"}的归档记录。${gaps.join("；")}</p>`;
      const kinds = d.Kinds || [], count = kind => kinds.find(k => k.Kind === kind)?.Count || 0;
      const share = d.Wait.TotalMs ? (100 * d.Wait.WaitMs / d.Wait.TotalMs).toFixed(1) + "%" : "未知";
      const tiles = [["提交", d.Total], ["拦截", d.Blocked], ["警告放行", d.Warnings], ["缓存命中", count("cache")],
        ["并发复用", count("shared")], ["锁等待占比", share]]
        .map(([label, value]) => `<div><small>${label}</small><b>${value}</b></div>`).join("");
      const spread = m => m.N ? `<td>${m.P50}</td><td>${m.P95}</td><td>${m.P99}</td>` : '<td colspan="3" class="muted">无样本</td>';
      const table = kinds.map(k => `<tr><th scope="row">${statKinds[k.Kind]}</th><td>${k.Count}</td>${spread(k.Ms)}</tr>`).join("");
      const stages = (d.Stages || []).filter(x => x.Ms.N && x.Stage !== "-4" && x.Stage !== "-6");
      const max = Math.max(1, ...stages.map(x => x.Ms.P95));
      const bars = stages.map(x => {
        const tip = `${statStages[x.Stage]}：P50 ${x.Ms.P50} ms，P95 ${x.Ms.P95} ms，P99 ${x.Ms.P99} ms，${x.Ms.N} 个样本`;
        return `<div class="statBar" title="${tip}" tabindex="0" aria-label="${tip}"><span>${statStages[x.Stage]}</span><i><em style="width:${(100 * x.Ms.P95 / max).toFixed(1)}%"></em></i><b>${x.Ms.P95} ms</b></div>`;
      }).join("");
      const causes = (d.Causes || []).map(x => `<li>${guardCauses[x.Cause]} · ${x.Count} 次</li>`).join("");
      const failures = (d.Failures || []).map(x => `<li>${statStages[x.Stage]} · ${guardReasons[x.Reason] || "原因未知"}${x.Curl ? " · curl " + x.Curl : ""} · ${x.Count} 次</li>`).join("");
      const notes = (d.Notes || []).map(x => `<li>${guardNotes[x.Note]} · ${x.Count} 次</li>`).join("");
      const limits = gaps.concat([
        d.Unknown.Ms || d.Unknown.Probe || d.Unknown.Wait
          ? `缺字段按未知计：总耗时 ${d.Unknown.Ms}、探测方式 ${d.Unknown.Probe}、等待计时 ${d.Unknown.Wait} 条` : ""
      ].filter(Boolean));
      return `<div class="statTiles">${tiles}</div>
        <p class="muted">样本 ${time(d.First)} 至 ${time(d.Last)}${limits.length ? "。" + limits.join("；") : ""}</p>
        <table class="statTable"><caption>总耗时（毫秒，最近秩分位数）</caption><thead><tr><th scope="col">方式</th><th scope="col">次数</th><th scope="col">P50</th><th scope="col">P95</th><th scope="col">P99</th></tr></thead><tbody>${table}</tbody></table>
        <h4>各阶段 P95 耗时</h4><div class="statBars">${bars || '<p class="muted">无阶段计时</p>'}</div>
        <p class="muted">锁等待占比只计含等待计时的样本。双栈并行，只取较慢一路。各阶段可能重叠，不能相加。</p>
        <h4>拦截原因 · 按提交（${d.Blocked} 次）</h4><ul>${causes || "<li>无</li>"}</ul>
        <h4>拦截阶段 · 一次提交可有多个</h4><ul>${failures || "<li>无</li>"}</ul>
        ${notes ? "<h4>缓存处理</h4><ul>" + notes + "</ul>" : ""}`;
    }
    const hookSnippet = JSON.stringify(
      {
        hooks: {
          UserPromptSubmit: [
            {
              hooks: [
                {
                  type: "command",
                  command: '/usr/bin/python3 -I "$HOME/.claude/hooks/network-check.py" || exit 2',
                  timeout: 18,
                },
              ],
            },
          ],
        },
      },
      null,
      2,
    );
    let copyTimer = null;
    async function copyText(text, label) {
      const fb = $("copyFeedback");
      const setFb = (msg, autoClear = false) => {
        clearTimeout(copyTimer);
        if (fb) fb.textContent = msg;
        if (autoClear) {
          copyTimer = setTimeout(() => {
            if ($("copyFeedback")) $("copyFeedback").textContent = "";
          }, 2500);
        }
      };
      try {
        if (navigator.clipboard?.writeText) {
          await navigator.clipboard.writeText(text);
          setFb(`已复制 ${label}`, true);
          return;
        }
      } catch {}
      const host = modal.open ? modal : document.body;
      const prevFocus = document.activeElement;
      const ta = document.createElement("textarea");
      try {
        ta.value = text;
        ta.setAttribute("readonly", "");
        ta.style.position = "fixed";
        ta.style.opacity = "0";
        host.appendChild(ta);
        ta.focus();
        ta.select();
        const ok = document.execCommand("copy");
        setFb(ok ? `已复制 ${label}` : `复制 ${label} 失败，请手动全选复制`, ok);
      } catch {
        setFb(`复制 ${label} 失败，请手动全选复制`, false);
      } finally {
        ta.remove();
        prevFocus?.focus?.();
      }
    }
    function firewallPanel(canEnable) {
      return `<details class="firewall"><summary>系统防护 · 阻止 Claude API 网段直连</summary>
        <p>Clash 退出时，自动续写和重试可能跳过提交预检。启用后，macOS PF 会阻止整台 Mac 从指定 TUN 以外的接口新连 160.79.104.0/23 和 2607:6bc0::/32。所有应用均受影响。</p>
        <p class="muted">仅覆盖这两个网段，不保证切断已有连接、阻止其他地址或验证最终出口。退出应用后规则保留，重启系统或重载 PF 后需重新核对。更换 TUN 接口前请暂停任务。</p>
        <div class="copy-bar">
          ${canEnable ? '<button type="button" data-pf="enable">启用网段防护</button>' : ''}
          <button type="button" data-pf="status">核对规则</button>
          <button type="button" data-pf="disable">移除防护</button>
        </div>
        <p role="status" class="pf-result">尚未核对。每项操作均需管理员确认。</p>
      </details>`;
    }
    document.addEventListener("click", async event => {
      const button = event.target.closest("button[data-pf]");
      if (!button || !event.isTrusted || button.disabled) return;
      const panel = button.closest(".firewall");
      const result = panel.querySelector(".pf-result");
      const buttons = panel.querySelectorAll("button");
      buttons.forEach(b => b.disabled = true);
      result.textContent = "等待系统确认…";
      try {
        const info = await call("Firewall", button.dataset.pf);
        result.textContent = new Date().toLocaleTimeString() + " · " + info;
      } catch (e) {
        result.textContent = String(e);
      } finally {
        buttons.forEach(b => b.disabled = false);
      }
    });
    function showGuard() {
      present("Claude Code · 提交预检", `
        <section id="guardPanel">
          <p class="muted">交互提交和部分自动调用都会触发预检。每次核对本地规则，仅复用 30 秒内通过的出口探测。面板每 2 秒读取本机记录，不触发探测。</p>
          <div id="guardHook" class="hook-banner missing" hidden></div>
          ${firewallPanel(true)}
          <p id="guardSummary" class="muted" hidden></p>
          <h3>本机记录 · 最近 50 次</h3>
          <select aria-label="选择预检记录" id="guardHistory"></select>
          <p id="guardIssue" class="bad"></p>
          <p id="guardTiming" class="muted" hidden></p>
          <div id="guardSteps"></div><p class="bad" id="guardReason"></p>
          <h3>归档统计</h3>
          <div class="statControls" role="group" aria-label="统计范围">
            <button type="button" data-hours="24" aria-pressed="true">24 小时</button>
            <button type="button" data-hours="48" aria-pressed="false">48 小时</button>
            <button type="button" id="guardStatsRefresh">刷新统计</button>
            <small id="guardStatsStatus" role="status"></small>
          </div>
          <div id="guardStats"></div>
          <h3>当前连接 <small class="muted" id="guardTime"></small></h3>
          <div id="guardLive"></div>
          <p class="muted">最多显示 20 条匹配域名的连接，包含其他应用。短连接可能错过，复用连接无法逐条对应提交。</p>
          <details><summary>内置规则与 Hook 源码</summary>
            <p>纯 TUN 模板要求无显式代理，核对 API 入口、系统代理、时区、Git 和 npm，再检查规则模式、TUN、DNS 劫持、VLESS 节点、Claude 域名和 AS399358。IPv4 和 IPv6 并行查询检测站，要求固定 IP、美国、WARP 关闭，最后复核分流。新版 Hook 合并并发探测，网络、节点或规则变化后需重新探测。若 IPv6 连接失败且系统多次确认无公网 IPv6 路由，IPv4 通过后可带警告放行，本次不缓存。超时、解析失败或出口不符仍拦截。</p>
            <p>模板需保存为 Hook 片段所指的 <code>network-check.py</code>，并填写 TARGET、ADDRESS 和 ZONE。查看不会安装脚本或改变当前规则。</p>
            <div class="copy-bar">
              <button type="button" id="copyScript">一键复制 preflight.py</button>
              <button type="button" id="copyHookCfg">复制 Hook 配置片段</button>
              <span id="copyFeedback" class="copy-feedback" role="status"></span>
            </div>
            <textarea id="guardCode" readonly aria-label="内置预检模板"></textarea>
            <textarea id="guardHookSnippet" readonly aria-label="Hook 配置片段" style="margin-top:8px;height:150px"></textarea>
          </details>
        </section>`);
      const panel = $("guardPanel"), select = $("guardHistory"), id = generation;
      const active = () => modal.open && panel.isConnected && generation === id && snapshot;
      $("guardHookSnippet").value = hookSnippet;
      let scriptText = "";
      call("PreflightTemplate").then(code => {
        if (!active()) return;
        scriptText = code;
        $("guardCode").value = code;
      }).catch(() => { if (active()) $("guardCode").value = "模板读取失败"; });
      $("copyScript").onclick = () => {
        if (!scriptText) {
          $("copyFeedback").textContent = "模板尚未加载完成，请稍后再试";
          return;
        }
        copyText(scriptText, "preflight.py");
      };
      $("copyHookCfg").onclick = () => copyText(hookSnippet, "Hook 配置片段");
      let history = [];
      function display() {
        const r = history.find(x => String(x.At) === select.value) || history[0];
        const errors = [];
        const t = r?.Timings;
        const detail = $("guardTiming");
        detail.hidden = !t || !Object.keys(t).length;
        if (!detail.hidden) {
          const parts = [
            ["本地", ["local", "system", "zone", "git", "npm"]],
            ["等待锁", ["wait"]], ["分流与复核", ["routes", "guard", "recheck"]]
          ].filter(([,keys]) => keys.some(k => t[k] != null))
           .map(([label,keys]) => {
             const sum = list => list.reduce((total,k) => total + (t[k] || 0), 0);
             // Newer hooks run npm beside the other host checks.
             const ms = label === "本地" && r.Overlap
               ? sum(["local"]) + Math.max(sum(["system", "zone", "git"]), sum(["npm"])) : sum(keys);
             return label + " " + ms + " ms";
           });
          if (r.Probe === "live") parts.push("双栈并行 " + Math.max(t["-4"] || 0, t["-6"] || 0) + " ms");
          if (guardNotes[r.Note]) parts.push(guardNotes[r.Note]);
          detail.textContent = parts.join(" · ");
        }
        const warning = r?.Steps?.["-6"]?.[0] === "warning";
        $("guardSteps").innerHTML = r ? guardStages.map(([key,title]) => {
          const [status,reason] = r.Steps[key] || [];
          if (status === "blocked") {
            const detail = key === "-6" && reason === "tun"
              ? "Clash TUN 未加载 IPv6 地址，请检查 IPv6 路由" : guardReasons[reason];
            errors.push(title + " · " + detail);
          }
          const probe = (key === "-4" || key === "-6") && status === "passed" && probeLabel(r);
          const label = probe || (status === "running" && r.Status === "unknown" ? "未完成" : guardStatus[status]);
          const elapsed = t?.[key] != null ? " · " + t[key] + " ms" : "";
          return `<div>${title}<b class="${status === "passed" ? "mark" : status === "blocked" ? "bad" : status === "warning" ? "route-warning" : "muted"}">${label || "未执行"}${elapsed}</b></div>`;
        }).join("") : "";
        $("guardReason").className = !errors.length && warning ? "route-warning" : "bad";
        $("guardReason").textContent = warning && r.Status === "passed"
          ? "警告 · 无公网 IPv6 路由，本次按 IPv4 放行。下一次提交会重新探测。"
          : errors.concat(errors.length && guardCauses[r.Cause] ? ["细因：" + guardCauses[r.Cause]] : []).join(" / ") || (r?.Status === "unknown" ? "未收到最终结果，可能超时或被中断" : "");
      }
      select.onchange = display;
      // The archive is read only on open, range change or request, never by the two-second refresh.
      let hours = 24, statsRequest = 0;
      async function loadStats() {
        const request = ++statsRequest, current = () => active() && request === statsRequest;
        $("guardStatsStatus").textContent = "统计中…";
        try {
          const data = await call("PreflightStats", hours);
          if (!current()) return;
          $("guardStats").innerHTML = statsHTML(data);
          $("guardStatsStatus").textContent = `${hours} 小时 · 查询于 ${new Date(data.Now).toLocaleTimeString()}`;
        } catch {
          if (!current()) return;
          $("guardStats").innerHTML = '<p class="bad">统计失败，不影响提交预检。可稍后刷新。</p>';
          $("guardStatsStatus").textContent = "";
        }
      }
      for (const button of panel.querySelectorAll("[data-hours]")) {
        button.onclick = () => {
          hours = Number(button.dataset.hours);
          panel.querySelectorAll("[data-hours]").forEach(b => b.setAttribute("aria-pressed", String(b === button)));
          loadStats();
        };
      }
      $("guardStatsRefresh").onclick = loadStats;
      async function refreshGuard() {
        if (!active()) return;
        try {
          const data = await call("Preflight");
          if (!active()) return;
          const hookEl = $("guardHook");
          if (hookEl && data.HookStatus) {
            hookEl.hidden = false;
            hookEl.className = "hook-banner " + (data.HookStatus === "installed" ? "installed" : data.HookStatus === "unreadable" ? "unreadable" : "missing");
            hookEl.textContent = data.HookDetail || "";
          }
          history = data.History || [];
          const summary = data.Summary;
          $("guardSummary").hidden = !summary?.Total;
          if (summary?.Total) {
            const start = new Date(summary.FirstHour * 3600000).toLocaleString();
            $("guardSummary").textContent = `小时汇总 · 自 ${start} 起有记录（最多 24 个小时段）
共 ${summary.Total} 次 · 拦截 ${summary.Blocked} · 警告放行 ${summary.Warnings} · 平均 ${Math.round(summary.TotalMs / summary.Total)} ms
实时 ${summary.Live} · 缓存 ${summary.Cache} · 并发复用 ${summary.Shared}`;
          }
          const options = history.map((r, index) => {
            const text = [new Date(r.At).toLocaleString(), r.Status === "passed" && r.Steps["-6"]?.[0] === "warning" ? "通过（IPv6 警告）" : guardStatus[r.Status], probeLabel(r), r.Ms + " ms"].filter(Boolean).join(" · ");
            return index === 0 ? `<option value="">最新 · ${text}</option>` : `<option value="${r.At}">${text}</option>`;
          }).join("") || '<option value="">暂无记录，请确认已启用 Hook 并提交过提示</option>';
          if (select.dataset.options !== options) {
            const previous = select.value;
            select.innerHTML = options;
            select.dataset.options = options;
            select.value = history.some(r => String(r.At) === previous) ? previous : "";
          }
          select.disabled = !history.length;
          $("guardIssue").textContent = data.HistoryIssue;
          display();
          $("guardTime").textContent = new Date().toLocaleTimeString();
          $("guardLive").innerHTML = esc(data.ConnectionIssue) || data.Connections?.map(x => `<p>${esc(x)}</p>`).join("") || "此刻没有匹配连接";
        } catch {
          if (active()) {
            $("guardIssue").textContent = "刷新失败，记录可能已过期";
            $("guardLive").textContent = "连接状态未知";
          }
        }
        if (active()) setTimeout(refreshGuard, 2000);
      }
      refreshGuard();
      loadStats();
    }
    function appStatus(item) {
      if (!item) return "pending";
      if (passed(item)) return "ok";
      if (item.report && !item.report.Pass && !item.applied) return "bad";
      return "pending";
    }
    // The sidebar follows one fact, whether diagnostics is showing, so that no
    // later repaint can highlight an app beside it.
    function renderNav() {
      const diag = diagView.visible, lock = busy ? "disabled" : "";
      $("shell").classList.toggle("diagMode", diag);
      $("appsCaption").textContent = diag ? "桌面客户端" : "应用配置　 /　 APPS";
      $("diagCaption").hidden = !diag;
      const summary = $("asideSummary");
      if (!diag && snapshot && all.length) {
        let okCount = 0, badCount = 0, waitCount = 0;
        for (const item of all) {
          const st = appStatus(item);
          if (st === "ok") okCount++;
          else if (st === "bad") badCount++;
          else waitCount++;
        }
        summary.hidden = false;
        summary.setAttribute("aria-label", `应用状态：通过 ${okCount}、未通过 ${badCount}、待查 ${waitCount}`);
        summary.innerHTML = `<span class="sum-dots"><span title="通过"><i class="sdot ok" aria-hidden="true"></i>通过 ${okCount}</span><span title="未通过"><i class="sdot bad" aria-hidden="true"></i>未通过 ${badCount}</span><span title="待查"><i class="sdot pending" aria-hidden="true"></i>待查 ${waitCount}</span></span>`;
      } else {
        summary.hidden = true;
        summary.removeAttribute("aria-label");
        summary.innerHTML = "";
      }
      $("apps").innerHTML = names
        .map(
          (n, i) => {
            if (diag && !desktopApps.includes(i)) return "";
            const st = snapshot ? appStatus(all[i]) : "";
            const stLabel = st === "ok" ? "已通过" : st === "bad" ? "未通过" : "待检查";
            return `<button ${lock} class="item ${!diag && idx === i ? "active" : ""}" onclick="selectApp(${i})"><span class="icon i${i < 3 ? 1 : 2}">${["✳", ">_", "◫", "Λ", "Λ", "▷", "⑂", "✦", "◎"][i]}</span><span class="app-meta"><b>${n}</b><small>${esc(all[i]?.to || targets[i])}</small></span><span class="app-right">${st ? `<i class="sdot ${st}" title="${stLabel}"></i>` : ""}<span class="inc-mark">${all[i]?.included ? "✓" : ""}</span></span></button>`;
          },
        )
        .join("");
      // Leaving stays available while a task holds the app buttons.
      $("tools").innerHTML = diag
        ? `<button class="link" onclick="closeDiagnostics()">← 全部应用配置</button>${snapshot ? '<button class="link" onclick="revoke()">撤销读取授权</button>' : ""}`
        : snapshot
          ? `<button ${lock} onclick="importFile()">导入 YAML</button><button ${lock} onclick="exportFile()">导出所选</button><button onclick="undoCopy()" ${undo && !busy ? "" : "disabled"}>撤销副本变更</button><button ${lock} onclick="refreshData()">刷新并重载副本</button><button class="link" onclick="revoke()">撤销读取授权</button>`
          : "";
      $("connection").innerHTML = snapshot
        ? `本机代理 · ${esc(snapshot.Mode)}<p class="muted">TUN ${snapshot.Tun ? "开启" : "关闭"} · ${snapshot.At}</p>`
        : "本机代理 · 未授权";
    }
    function render() {
      stopFlow();
      mapVisible = false;
      mapVisibility.disconnect();
      mapSize.disconnect();
      $("settings").disabled = $("version").disabled = busy || !versionInfo;
      const lock = busy ? "disabled" : "";
      renderNav();
      if (!snapshot) {
        $("view").inert = false;
        $("view").innerHTML =
          `<div class="article-scroll"><div class="gate"><span class="pill">RouteCheck　 /　 本机授权</span><h1>从本机导入线路</h1><p>允许本次会话只读访问本机的生成配置和 Mihomo 接口，用于解析节点、中转、分流和 DNS。点击「已有连接」会读取活动连接。打开「预检与连接」会读取活动连接和本机脱敏预检记录，并只读检查 ~/.claude/settings.json 的 Hook 配置；关闭「预检与连接」面板后停止刷新。「多站出口对照」页另行逐轮确认，确认后读取连接元数据、内核运行状态和本机网卡地址；在该页另外勾选站点采样后，才读取系统代理开关和本进程代理环境变量，并向所选站点各发送一次请求。不会修改系统代理、订阅或正在使用的线路。</p><p>选择候选线路只生成草稿。单独确认 Check 后，才会在隔离内核使用所选节点的连接参数。不会向 Claude、Codex 或 AGY 发送业务请求。</p><p>个人配置保存在本机，退出应用或手动撤销后停止读取。</p><button ${lock} class="primary" onclick="authorize()">${busy ? "读取中…" : "允许本次只读导入"}</button> <button onclick="revoke()">暂不允许</button>${firewallPanel(false)}</div></div>`;
        return;
      }
      const s = state(),
        r = s.report,
        m = r?.Measure,
        node = findNode(s.to),
        selected = all.filter((x) => x.included),
        checkable = selected.filter(isValidDraft);
      const valid = isValidDraft(s);
      const issue = $("message").textContent;
      const note = issue || (busy
        ? "正在处理，请稍候…"
        : snapshot.Mode !== "rule"
          ? "仅支持规则模式"
          : !s.rows.length
            ? "请至少添加一个条件"
            : s.applied
              ? "已保存个人副本"
              : r?.Pass
                ? passed(s)
                  ? "全部通过，请确认"
                  : "检查已失效，请重新检查"
                : r
                  ? m.Failure || "条件未全部满足"
                  : node?.Problem || (!node ? "请绑定可用节点" : "仅 Check · 未更改运行线路"));
      $("view").innerHTML =
        `<div class="scene-sticky-header"><h1>${s.app} 线路配置</h1>${idx === 0 ? '<button onclick="showGuard()">预检与连接</button>' : ''}<span class="pill">${s.applied ? "本机副本" : "草稿"}</span><span class="grow"></span><label class="batch" title="将此场景与其他选中场景一起保存到个人副本，全部通过检查后才能保存"><input type="checkbox" onchange="state().included=this.checked;render()" ${s.included ? "checked" : ""}> 纳入本次保存</label></div>
 <div class="article-scroll"><div class="hero">${mapView(s)}<div class="route"><div><small>当前生效 · 本机</small><div class="node">${esc(s.live || "未确认")}</div><small>${esc(chain(s.live))}</small></div><div class="arrow">→</div>
 <div class="picker"><label for="route"><small>候选线路 · ${snapshot.Nodes?.length || 0} 项</small></label>
 <div class="routeField"><input type="search" id="route" aria-controls="matches" aria-expanded="false" autocomplete="off" placeholder="搜索节点、地区或国家代码" oninput="searchRoutes()" onfocus="searchRoutes()" onclick="if($('matches').hidden)searchRoutes()" onkeydown="searchKey(event)">
 <div id="matches" hidden></div></div><div class="selection">${esc(s.to)} · ${esc(chain(s.to))}</div></div></div>
 <div class="timing"><b>◷　候选线路 · Check</b><span>首个 TLS 连接 <strong>${m?.Connect ? m.Connect + " ms" : "—"}</strong></span><span>总耗时 ${checkTiming(m)}</span><span>超时上限 <strong>5000 ms</strong></span></div></div>
 <div class="row checkhead"><h2>通过条件</h2><button class="pill report" aria-expanded="false" onclick="detail()" ${r ? "" : "disabled"}><span class="reportCount">${r?.Items.filter((f) => f.Pass).length || 0} / ${s.rows.length + 1}</span><span class="reportSep" aria-hidden="true">·</span><span id="toggleText">全部展开</span></button><span class="grow"></span><button class="link restoreBtn" onclick="restore()">恢复默认</button><button class="addBtn" onclick="edit(-1)" ${s.rows.length >= 32 ? "disabled" : ""}>${ICONS.plus}<span>添加条件</span></button></div>
 <div class="box">${row(s, -1)}${s.rows.map((_, j) => row(s, j)).join("")}</div>
 <details><summary>按应用和域名查询当前分流</summary><p class="muted">本地预测仅覆盖已识别的域名和进程规则。点击“已有连接”只读查询本机内核的同域名连接，不向该域名发送请求。</p><div class="row"><input id="lookup" value="${targets[idx]}"><button onclick="lookup()">本地匹配</button><button onclick="lookup(true)">已有连接</button></div><p id="prediction"></p></details></div>
 <div class="sticky-actions"><b role="status" class="grow ${issue || (r && !r.Pass) ? "bad" : "mark"}">${esc(note)}</b><button class="link" onclick="resetDraft()">取消修改</button>
 <button onclick="checkBatch()" ${checkable.length ? "" : "disabled"}>检查已选 (${checkable.length})</button><button onclick="check()" ${valid ? "" : "disabled"}>预览并检查</button><button class="primary" onclick="review()" ${selected.length && selected.every(passed) ? "" : "disabled"}>应用到副本 (${selected.length})</button></div>`;
      $("view").inert = busy;
      const map = document.querySelector(".routeMap:not([hidden])");
      if (map) {
        mapVisibility.observe(map);
        mapSize.observe(map);
      }
    }
    function refreshData() {
      present(
        "刷新代理客户端配置？",
        '<p>重新加载保存的个人副本。未保存的草稿和检查结果会清空。</p><button class="primary" onclick="modal.close();snapshot=null;all=[];authorize()">确认刷新</button>',
      );
    }
    const updater = (method, ...args) => mygo.call("Updates." + method, ...args);
    const versionButton = $("version"), updates = $("updates");
    let savingPreference = false;
    let versionInfo, available = [], checking = false, installing = false, installed = "", updateMessage = "";
    const updateInterval = 6 * 60 * 60 * 1000;
    let updateTimer, lastAttempt = 0;
    function scheduleUpdateCheck() {
      clearTimeout(updateTimer);
      if (!versionInfo?.Enabled || !versionInfo.Auto || versionInfo.Warning ||
          savingPreference || checking || installing || installed) return;
      const remaining = lastAttempt + updateInterval - Date.now();
      // A suspended web view can miss its timer. Re-evaluate on wake without replaying missed checks.
      if (!lastAttempt || remaining <= 0 || remaining > updateInterval) {
        void checkUpdates();
      } else {
        updateTimer = setTimeout(scheduleUpdateCheck, remaining);
      }
    }
    window.addEventListener("focus", scheduleUpdateCheck);
    document.addEventListener("visibilitychange", () => {
      if (!document.hidden) scheduleUpdateCheck();
    });
    let progressRun = 0, activeDownload = 0, retryVersion = "";
    const sizeText = n => n >= 1048576 ? (n / 1048576).toFixed(2) + " MiB" : (n / 1024).toFixed(1) + " KiB";
    function renderProgress(p) {
      const bar = $("downloadBar"), detail = $("transferDetail");
      activeDownload = p.Cancelable ? p.ID : 0;
      $("cancelDownload").hidden = !activeDownload;
      $("updateStatus").textContent = p.Stage + " · v" + available[0].Version;
      bar.max = p.Total;
      bar.value = Math.min(p.Received, p.Total);
      $("progressPercent").textContent = Math.floor(bar.value / p.Total * 100) + "%";
      $("progressBytes").textContent = sizeText(bar.value) + " / " + sizeText(p.Total);
      const seconds = Math.floor(p.ElapsedMs / 1000);
      const stats = ["已用 " + seconds + " 秒"];
      detail.classList.toggle("stalled", p.IdleMs >= 5000);
      if (p.IdleMs >= 5000) {
        stats.push(Math.floor(p.IdleMs / 1000) + " 秒未收到数据，连续 45 秒后停止下载");
      } else if (p.Cancelable && p.Received && seconds >= 1) {
        const speed = p.Received * 1000 / p.ElapsedMs;
        stats.push("平均 " + sizeText(speed) + "/秒");
        if (p.Received < p.Total) stats.push("预计还需 " + Math.ceil((p.Total - p.Received) / speed) + " 秒");
      } else if (!p.Cancelable) {
        stats.push("下载完成，正在处理安装包");
      }
      detail.textContent = stats.join("  ·  ");
    }
    async function pollProgress(run) {
      if (!installing || run !== progressRun) return;
      try {
        const p = await updater("Progress");
        if (!installing || run !== progressRun) return;
        if (p.Total > 0 && p.Stage !== "已停止" && p.Stage !== "安装完成") renderProgress(p);
      } catch {
        if (installing && run === progressRun) $("transferDetail").textContent = "暂时无法读取进度，正在重试…";
      }
      if (installing && run === progressRun) setTimeout(() => pollProgress(run), 400);
    }
    $("cancelDownload").onclick = async () => {
      if (!installing || !activeDownload) return;
      const run = progressRun;
      $("cancelDownload").disabled = true;
      try {
        await updater("CancelDownload", activeDownload);
      } catch {
        if (installing && run === progressRun) $("cancelDownload").disabled = false;
      }
    };
    function showVersion() {
      const latest = available[0]?.Version;
      const current = versionInfo.Current ? "v" + versionInfo.Current : versionInfo.Warning ? "版本未知" : "开发版";
      versionButton.textContent = current + (installed ? " · 待重启" : latest ? " · 有新版" : "");
      versionButton.classList.toggle("available", !!latest || !!installed);
      $("runningVersion").textContent = "RouteCheck  ·  当前 " + current;
      $("updateStatus").textContent = checking ? "正在检查新版本…"
        : installing ? "正在连接下载服务器…"
        : installed ? "已安装 v" + installed + "，下次启动生效"
        : latest ? current + " → v" + latest + "　共 " + available.length + " 个版本"
        : updateMessage || (versionInfo.Enabled ? "本次启动尚未检查" : "无法检查更新");
      $("installProgress").hidden = !installing;
      $("cancelDownload").hidden = true;
      $("checkTime").hidden = installing;
      $("checkTime").textContent = lastAttempt ? "上次检查 " + new Date(lastAttempt).toLocaleString() : "";
      $("historyTitle").textContent = latest ? "新版内容" : "更新记录";
      $("releaseList").innerHTML = (latest ? available : versionInfo.History).map(
        r => '<section><b>v' + esc(r.Version) + '</b><p>' + esc(r.Notes) + '</p></section>',
      ).join("");
      $("closeUpdates").textContent = latest && !installed ? "稍后再说" : "关闭";
      $("closeUpdates").disabled = installing;
      $("checkUpdates").disabled = savingPreference || checking || installing || !versionInfo.Enabled;
      $("checkUpdates").hidden = !!installed || installing;
      $("checkUpdates").textContent = retryVersion && !checking ? "重新下载" : "立即检查";
      $("installUpdate").hidden = !latest || !!installed || installing;
      $("installUpdate").disabled = checking || installing || savingPreference;
      if (!savingPreference) $("checkOnLaunch").checked = versionInfo.Auto;
      $("checkOnLaunch").disabled = savingPreference || installing || !versionInfo.Enabled || !!versionInfo.Warning;
      $("updateHint").textContent = installing ? "进度条仅表示下载量。校验和替换期间请勿退出。" : installed ? "先导出未保存的草稿，再按 ⌘Q 退出并重新打开 RouteCheck。"
        : versionInfo.Warning || (!versionInfo.Enabled ? "当前构建不支持应用内更新，或安装位置不可写。"
        : latest ? "安装后下次启动生效，不会自动退出或改动个人配置。"
        : "检查时不上传线路信息。");
    }
    async function checkUpdates() {
      if (!versionInfo?.Enabled || checking || installing || installed || savingPreference) return;
      clearTimeout(updateTimer);
      checking = true;
      retryVersion = "";
      updateMessage = "";
      available = [];
      showVersion();
      try {
        available = await updater("Check");
        if (!available.length) updateMessage = "已是最新版本";
      } catch (e) {
        updateMessage = String(e.message || e);
      } finally {
        lastAttempt = Date.now();
        checking = false;
        showVersion();
        scheduleUpdateCheck();
        $("releaseList").scrollTop = 0;
      }
    }
    $("settings").onclick = versionButton.onclick = () => updates.showModal();
    updates.oncancel = e => { if (installing) e.preventDefault(); };
    $("closeUpdates").onclick = () => updates.close();
    $("checkUpdates").onclick = async () => {
      const retry = retryVersion;
      await checkUpdates();
      // A new release requires fresh consent even after a user requested a retry.
      if (retry && available[0]?.Version === retry) await installUpdate();
    };
    $("checkOnLaunch").onchange = async e => {
      const input = e.target, enabled = input.checked;
      savingPreference = true;
      clearTimeout(updateTimer);
      $("preferenceError").hidden = true;
      showVersion();
      try {
        await updater("CheckOnLaunch", enabled);
        versionInfo.Auto = enabled;
        if (enabled && !checking && !installed) lastAttempt = 0;
      } catch {
        input.checked = versionInfo.Auto;
        $("preferenceError").hidden = false;
        $("preferenceError").textContent = "偏好保存失败，已恢复原设置。请检查本机目录的写入权限。";
      } finally {
        savingPreference = false;
        showVersion();
        scheduleUpdateCheck();
      }
    };
    $("installUpdate").onclick = installUpdate;
    async function installUpdate() {
      if (checking || installing || installed || !available.length || savingPreference) return;
      clearTimeout(updateTimer);
      const target = available[0].Version;
      installing = true;
      activeDownload = 0;
      const run = ++progressRun;
      $("cancelDownload").disabled = false;
      $("downloadBar").removeAttribute("value");
      $("progressBytes").textContent = "等待服务器响应";
      $("progressPercent").textContent = $("transferDetail").textContent = "";
      $("transferDetail").classList.remove("stalled");
      showVersion();
      setTimeout(() => pollProgress(run), 100);
      try {
        await updater("Install", target);
        installed = target;
      } catch (e) {
        available = [];
        retryVersion = target;
        updateMessage = String(e.message || e);
      } finally {
        installing = false;
        showVersion();
        scheduleUpdateCheck();
      }
    }
    async function loadVersion() {
      try {
        versionInfo = await updater("Version");
      } catch {
        versionInfo = { Current: "", History: [], Auto: false, Enabled: false, Warning: "无法读取版本信息，请重新打开 RouteCheck。" };
      }
      $("updateIcon").src = document.querySelector("header img").src;
      $("settings").disabled = versionButton.disabled = busy;
      showVersion();
      scheduleUpdateCheck();
    }
    $("settingsThemes").append(document.querySelector("header .themeSwitch").cloneNode(true));
    const validThemes = new Set(["ocean", "violet", "amber"]);
    let themeTouched = false;
    let themeSave = Promise.resolve();
    function applyTheme(name) {
      const theme = validThemes.has(name) ? name : "ocean";
      document.documentElement.dataset.theme = theme;
      for (const btn of document.querySelectorAll(".themeSwitch button[data-theme-opt]")) {
        btn.setAttribute("aria-pressed", String(btn.dataset.themeOpt === theme));
      }
    }
    async function persistTheme(name) {
      if (typeof mygo === "undefined") return;
      await call("SetTheme", name);
    }
    function setTheme(name) {
      if (!validThemes.has(name)) return;
      themeTouched = true;
      applyTheme(name);
      themeSave = themeSave.then(() => persistTheme(name)).catch(() => {});
    }
    async function loadTheme() {
      try {
        if (typeof mygo === "undefined") return;
        const t = await call("Theme");
        if (!themeTouched && validThemes.has(t)) applyTheme(t);
      } catch {}
    }
    for (const btn of document.querySelectorAll(".themeSwitch button[data-theme-opt]")) {
      btn.addEventListener("click", () => setTheme(btn.dataset.themeOpt));
    }
    window.addEventListener("unhandledrejection", (e) => message(e.reason));
    applyTheme("ocean");
    loadTheme();
    render();
    initDiagnostics();
    loadVersion();
