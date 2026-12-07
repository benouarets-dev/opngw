/* opngw Turnstile-like widget (ADR-0160): Cloudflare Turnstile's api.js interface. */
(() => {
  "use strict";
  if (window.turnstile && window.turnstile.__opngw) return;
  const script = document.currentScript;
  const src = new URL(script ? script.src : location.href, location.href);
  const base = src.href.split("?")[0].replace(/\/api\.js$/, "");
  const origin = new URL(base).origin;
  const params = src.searchParams;
  const widgets = new Map();
  const TTL = 300000;
  let seq = 0;

  const fn = (value) =>
    typeof value === "function" ? value : typeof value === "string" ? window[value] : undefined;
  const call = (value, ...args) => {
    const f = fn(value);
    if (typeof f === "function") {
      try {
        return f(...args);
      } catch (e) {
        console.error(e);
      }
    }
    return undefined;
  };
  const fromDataset = (el) => {
    const o = {};
    for (const [name, value] of Object.entries(el.dataset)) {
      o[name.replace(/[A-Z]/g, (c) => "-" + c.toLowerCase())] = value;
    }
    return o;
  };
  const find = (id) => {
    if (id === undefined) return widgets.values().next().value;
    if (typeof id === "string" && widgets.has(id)) return widgets.get(id);
    const el = typeof id === "string" ? document.querySelector(id) : id;
    for (const w of widgets.values()) if (w.el === el || w.box === el) return w;
    return undefined;
  };
  const sizes = {
    normal: ["300px", "65px"],
    flexible: ["100%", "65px"],
    compact: ["150px", "140px"],
  };
  const show = (w, visible) => {
    const [width, height] = sizes[w.o.size] || sizes.normal;
    const hidden = !visible || w.o.appearance === "execute" && !w.started;
    w.iframe.style.cssText = hidden
      ? "position:absolute;width:0;height:0;border:0;visibility:hidden"
      : `width:${width};min-width:${w.o.size === "flexible" ? "300px" : width};height:${height};border:0;overflow:hidden;color-scheme:normal`;
  };
  const send = (w, type) => {
    if (w.iframe.contentWindow) w.iframe.contentWindow.postMessage({ source: "opngw-turnstile", type }, origin);
  };
  const clear = (w) => {
    w.token = "";
    w.expiresAt = 0;
    if (w.input) w.input.value = "";
    clearTimeout(w.timer);
  };
  const load = (w) => {
    clear(w);
    const q = new URLSearchParams({
      id: w.id,
      sitekey: w.o.sitekey,
      action: w.o.action || "",
      cdata: w.o.cdata || "",
      theme: w.o.theme || "auto",
      execution: w.o.execution || "render",
      host: location.hostname,
    });
    w.iframe.src = `${base}/widget?${q}`;
  };

  function render(container, options = {}) {
    const el = typeof container === "string" ? document.querySelector(container) : container;
    if (!el) throw new Error("turnstile: container not found");
    const existing = find(el);
    if (existing) return existing.id;
    const o = Object.assign(fromDataset(el), options);
    if (!o.sitekey) throw new Error("turnstile: sitekey is required");
    const id = `cf-chl-widget-${(++seq).toString(36)}${Math.random().toString(36).slice(2, 7)}`;
    const box = document.createElement("div");
    const iframe = document.createElement("iframe");
    iframe.id = id;
    iframe.title = "Widget containing a proof-of-work challenge";
    iframe.setAttribute("allow", "");
    iframe.setAttribute("tabindex", o.tabindex || "0");
    box.appendChild(iframe);
    let input;
    if (o["response-field"] !== false && o["response-field"] !== "false") {
      input = document.createElement("input");
      input.type = "hidden";
      input.name = o["response-field-name"] || "cf-turnstile-response";
      input.id = `${id}_response`;
      box.appendChild(input);
    }
    el.appendChild(box);
    const w = { id, el, box, iframe, input, o, token: "", expiresAt: 0, timer: 0, started: false };
    widgets.set(id, w);
    show(w, true);
    load(w);
    return id;
  }

  window.addEventListener("message", (event) => {
    const d = event.data;
    if (event.origin !== origin || !d || d.source !== "opngw-turnstile") return;
    const w = widgets.get(d.id);
    if (!w || event.source !== w.iframe.contentWindow) return;
    switch (d.event) {
      case "ready":
        if (w.executeRequested) send(w, "execute");
        break;
      case "visible":
        show(w, d.visible);
        break;
      case "success":
        w.token = d.token;
        w.expiresAt = Date.now() + TTL;
        if (w.input) w.input.value = d.token;
        clearTimeout(w.timer);
        w.timer = setTimeout(() => {
          const old = w.token;
          clear(w);
          call(w.o["expired-callback"], old);
          if ((w.o["refresh-expired"] || "auto") === "auto") load(w);
        }, TTL);
        call(w.o.callback, d.token);
        break;
      case "error":
        clear(w);
        if (fn(w.o["error-callback"]) === undefined) {
          console.warn(`turnstile: error ${d.code}`);
        } else {
          call(w.o["error-callback"], d.code);
        }
        break;
      case "before-interactive":
        call(w.o["before-interactive-callback"]);
        break;
      case "after-interactive":
        call(w.o["after-interactive-callback"]);
        break;
      case "unsupported":
        call(w.o["unsupported-callback"]);
        break;
      default:
    }
  });

  const api = {
    __opngw: true,
    render,
    reset(id) {
      const w = find(id);
      if (w) load(w);
    },
    remove(id) {
      const w = find(id);
      if (!w) return;
      clear(w);
      w.box.remove();
      widgets.delete(w.id);
    },
    getResponse(id) {
      const w = find(id);
      return w && w.token && Date.now() < w.expiresAt ? w.token : undefined;
    },
    isExpired(id) {
      const w = find(id);
      return Boolean(w && w.expiresAt && Date.now() >= w.expiresAt);
    },
    execute(container, options = {}) {
      let w = find(container);
      if (!w) {
        const id = render(container, Object.assign({ execution: "execute" }, options));
        w = widgets.get(id);
      }
      w.started = true;
      w.executeRequested = true;
      show(w, true);
      send(w, "execute");
    },
    ready(callback) {
      if (document.readyState === "loading") {
        document.addEventListener("DOMContentLoaded", () => callback(), { once: true });
      } else {
        callback();
      }
    },
    implicitRender() {
      for (const el of document.querySelectorAll(".cf-turnstile")) {
        if (!find(el)) render(el);
      }
    },
  };
  window.turnstile = api;
  api.ready(() => {
    if (params.get("render") !== "explicit") api.implicitRender();
    const onload = params.get("onload");
    if (onload) call(onload);
  });
})();
