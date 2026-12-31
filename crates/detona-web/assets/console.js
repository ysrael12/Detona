// Console behavior shared by every view: navigation state, dialogs, polling, toasts, Safe Apply.
(function () {
  "use strict";

  const reducedMotion = window.matchMedia("(prefers-reduced-motion: reduce)");
  const railWidth = window.matchMedia("(min-width: 768px) and (max-width: 1024px)");
  const TOAST_MS = 8000;

  let livePaused = reducedMotion.matches;
  let liveStale = false;
  let currentView = null;
  let pendingJump = null;
  let deadline = 0;
  let countdownTimer = 0;

  const byId = (id) => document.getElementById(id);

  function announce(message) {
    const region = byId("sr-announcer");
    if (region) region.textContent = message;
  }

  // ---- Theme -------------------------------------------------------------------------------

  function syncThemeButtons() {
    const next = window.detonaTheme.current() === "light" ? "dark" : "light";
    document.querySelectorAll("[data-theme-toggle]").forEach((btn) => {
      btn.setAttribute("aria-label", "Switch to " + next + " theme");
    });
  }

  // ---- View state --------------------------------------------------------------------------

  function syncView() {
    const view = document.querySelector("#workspace [data-view]");
    const id = view ? view.dataset.view : null;
    const changed = id !== currentView;
    currentView = id;
    if (!id) return changed;
    let label = "";
    document.querySelectorAll("[data-nav]").forEach((btn) => {
      if (btn.dataset.nav === id) {
        btn.setAttribute("aria-current", "page");
        label = btn.dataset.label;
      } else {
        btn.removeAttribute("aria-current");
      }
    });
    const crumb = document.querySelector("[data-crumb]");
    if (crumb) crumb.textContent = label;
    document.title = label + " · Detona firewall console";
    return changed;
  }

  function placeFocus(viewChanged) {
    const workspace = byId("workspace");
    if (!workspace) return;
    if (pendingJump) {
      const target = byId(pendingJump);
      pendingJump = null;
      if (target) {
        target.scrollIntoView({ block: "center" });
        target.focus({ preventScroll: true });
        return;
      }
    }
    const error = workspace.querySelector("[data-focus-on-swap]");
    if (error) {
      error.removeAttribute("data-focus-on-swap");
      error.focus();
      return;
    }
    if (viewChanged) workspace.scrollTop = 0;
    // A swap that removed the focused control would otherwise strand keyboard users on <body>.
    if (viewChanged || document.activeElement === document.body) {
      const autofocus = workspace.querySelector("[autofocus]");
      (autofocus || workspace).focus({ preventScroll: true });
    }
  }

  function syncInspector() {
    const card = document.querySelector("[data-inspected-node]");
    if (!card) return;
    document.querySelectorAll("[data-node-id]").forEach((btn) => {
      btn.setAttribute("aria-pressed", String(btn.dataset.nodeId === card.dataset.inspectedNode));
    });
  }

  // ---- Dialogs -----------------------------------------------------------------------------

  function openDialog(id) {
    const dialog = byId(id);
    if (!dialog || dialog.open) return;
    dialog.showModal();
    if (id === "cmd-palette") {
      const input = byId("cmd-input");
      input.value = "";
      input.focus();
      window.htmx.trigger(input, "palette:open");
    }
  }

  function movePaletteFocus(ev) {
    const palette = byId("cmd-palette");
    if (!palette || !palette.open) return;
    const items = Array.from(palette.querySelectorAll("[data-palette-item]"));
    if (!items.length) return;
    const index = items.indexOf(document.activeElement);
    if (ev.key === "ArrowDown") {
      items[Math.min(index + 1, items.length - 1)].focus();
    } else if (ev.key === "ArrowUp" && index >= 0) {
      (index === 0 ? byId("cmd-input") : items[index - 1]).focus();
    } else if (ev.key === "Enter" && document.activeElement === byId("cmd-input")) {
      items[0].click();
    } else {
      return;
    }
    ev.preventDefault();
  }

  // ---- Live polling ------------------------------------------------------------------------

  function syncLiveBar() {
    const bar = document.querySelector("[data-live-bar]");
    const region = byId("live-region");
    if (!bar || !region) return;
    const [label, tone] = livePaused
      ? ["Paused", "muted"]
      : liveStale
        ? ["Stale", "warn"]
        : ["Live", "allow"];
    const state = bar.querySelector("[data-live-state]");
    // Only touch the status node on change, otherwise screen readers repeat it every poll.
    if (state.textContent !== label) {
      state.textContent = label;
      state.className = "badge badge-" + tone;
    }
    bar.querySelector("[data-live-time]").textContent = region.dataset.updated;
    bar.querySelector("[data-live-toggle]").setAttribute("aria-pressed", String(livePaused));
  }

  function refreshLive() {
    const region = byId("live-region");
    if (!region) return;
    window.htmx.ajax("GET", region.getAttribute("hx-get"), { target: region, swap: "outerHTML" });
  }

  function setLivePaused(paused) {
    livePaused = paused;
    syncLiveBar();
    if (!paused) refreshLive();
  }

  // ---- Toasts and errors -------------------------------------------------------------------

  function scheduleToasts() {
    document.querySelectorAll(".toast:not([data-seen])").forEach((toast) => {
      toast.dataset.seen = "true";
      // Errors stay until dismissed so they can be read at any pace.
      if (!toast.classList.contains("toast-drop")) {
        window.setTimeout(() => toast.remove(), TOAST_MS);
      }
    });
  }

  function showToast(message, tone) {
    const toast = document.createElement("div");
    toast.className = "toast toast-" + tone;
    const text = document.createElement("span");
    text.textContent = message;
    const close = document.createElement("button");
    close.type = "button";
    close.className = "btn btn-secondary";
    close.dataset.dismissToast = "";
    close.textContent = "Dismiss";
    toast.append(text, close);
    byId("toast-stack").append(toast);
    scheduleToasts();
  }

  function onRequestFailed(ev) {
    const { elt, target, requestConfig } = ev.detail;
    if (elt.matches("[data-live], #live-refresh") || (target && target.id === "live-region")) {
      liveStale = true;
      syncLiveBar();
      return;
    }
    const template = byId("tpl-network-error");
    const isView = target && target.id === "workspace" && requestConfig && requestConfig.verb === "get";
    if (!isView || !template) {
      showToast("The request failed. Check the VPN connection, then try again.", "drop");
      return;
    }
    const banner = template.content.cloneNode(true);
    banner.querySelector("[data-retry]").setAttribute("hx-get", requestConfig.path);
    target.replaceChildren(banner);
    window.htmx.process(target);
    currentView = null;
    placeFocus(true);
  }

  // ---- Safe Apply countdown ----------------------------------------------------------------

  function tickCountdown() {
    const nodes = document.querySelectorAll("[data-countdown]");
    if (!nodes.length) {
      stopCountdown();
      return;
    }
    const left = Math.max(0, Math.ceil((deadline - Date.now()) / 1000));
    nodes.forEach((node) => {
      node.textContent = String(left);
    });
    if (left === 30 || left === 10) announce(left + " seconds left to confirm policy changes");
    if (left === 0) {
      stopCountdown();
      // The server owns the rollback; wait past its deadline before asking for the result.
      window.setTimeout(() => {
        if (currentView !== "policies") return;
        window.htmx.ajax("GET", "/ui/policies", { target: "#workspace", swap: "innerHTML" });
        showToast("Time ran out. The previous rules were restored.", "drop");
      }, 1200);
    }
  }

  function stopCountdown() {
    window.clearInterval(countdownTimer);
    countdownTimer = 0;
  }

  function syncCountdown() {
    const node = document.querySelector("[data-countdown]:not([data-bound])");
    if (!node) return;
    document.querySelectorAll("[data-countdown]").forEach((el) => {
      el.dataset.bound = "true";
    });
    deadline = Date.now() + Number(node.dataset.countdown) * 1000;
    stopCountdown();
    countdownTimer = window.setInterval(tickCountdown, 1000);
  }

  // ---- Wiring ------------------------------------------------------------------------------

  function syncAll() {
    const viewChanged = syncView();
    syncThemeButtons();
    syncInspector();
    syncLiveBar();
    syncCountdown();
    scheduleToasts();
    const auto = document.querySelector("dialog[data-autoopen]");
    if (auto) {
      auto.removeAttribute("data-autoopen");
      openDialog(auto.id);
    }
    return viewChanged;
  }

  // The icon rail hides group headings, so collapsed groups must reopen there.
  function openRailGroups() {
    if (!railWidth.matches) return;
    document.querySelectorAll(".sidebar details").forEach((group) => {
      group.open = true;
    });
  }

  document.addEventListener("click", (ev) => {
    const el = ev.target instanceof Element ? ev.target : null;
    if (!el) return;
    if (el.closest("[data-theme-toggle]")) window.detonaTheme.toggle();
    if (el.closest("[data-live-toggle]")) setLivePaused(!livePaused);
    const opener = el.closest("[data-open-dialog]");
    if (opener) openDialog(opener.dataset.openDialog);
    if (el.closest("[data-close-dialog]")) el.closest("dialog").close();
    if (el.matches("dialog.drawer, dialog.palette")) el.close(); // Backdrop click.
    const dismiss = el.closest("[data-dismiss-toast]");
    if (dismiss) dismiss.closest(".toast").remove();
    const jump = el.closest("[data-jump]");
    if (jump) pendingJump = jump.dataset.jump;
  });

  document.addEventListener("keydown", (ev) => {
    if ((ev.ctrlKey || ev.metaKey) && !ev.altKey && ev.key.toLowerCase() === "k") {
      if (!byId("cmd-palette") || document.querySelector("dialog.modal[open]")) return;
      ev.preventDefault();
      openDialog("cmd-palette");
      return;
    }
    movePaletteFocus(ev);
  });

  document.addEventListener("htmx:configRequest", (ev) => {
    const polled = ev.detail.elt.matches("[data-live]");
    if (polled && (livePaused || document.hidden)) ev.preventDefault();
  });

  document.addEventListener("htmx:beforeRequest", (ev) => {
    const dialog = ev.detail.elt.closest("dialog");
    if (dialog && ev.detail.elt.id !== "cmd-input") dialog.close();
  });

  document.addEventListener("htmx:afterSwap", (ev) => {
    if (ev.detail.target && ev.detail.target.id === "live-region") liveStale = false;
  });

  document.addEventListener("htmx:afterSettle", (ev) => {
    const viewChanged = syncAll();
    const target = ev.detail.target;
    if (!target || target.id === "live-region" || target.id === "cmd-results") return;
    if (!document.querySelector("dialog[open]")) placeFocus(viewChanged);
  });

  ["htmx:sendError", "htmx:responseError", "htmx:timeout"].forEach((name) => {
    document.addEventListener(name, onRequestFailed);
  });

  document.addEventListener("detona:theme", syncThemeButtons);
  document.addEventListener("visibilitychange", () => {
    if (!document.hidden && !livePaused) refreshLive();
  });
  reducedMotion.addEventListener("change", (ev) => {
    if (ev.matches) setLivePaused(true);
  });
  railWidth.addEventListener("change", openRailGroups);

  document.addEventListener("DOMContentLoaded", () => {
    openRailGroups();
    syncAll();
  });
})();
