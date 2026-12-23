// ---- ui: page frame shared by the pages (inserted after i18n.js).
const make = (tag, props, ...kids) => { const e = Object.assign(document.createElement(tag), props || {}); e.append(...kids); return e; };

// The bar at the top of every page. `home` is the upload page's address
// (none for the recipient of an upload link), `current` the page shown.
function topbar({ home, current, login, user, admin }) {
  // the brand name must not be machine-translated
  const brand = home ? make("a", { className: "brand", href: home, translate: false }, "fileshare")
    : make("span", { className: "brand", translate: false }, "fileshare");
  const bar = make("div", {}, brand);
  if (login && user) {
    const nav = make("nav", { className: "links" });
    nav.setAttribute("aria-label", t("navigation"));
    for (const [id, href, key] of [["upload", home, "navUpload"], ["me", home + "me", "myShares"]]) {
      const a = make("a", { href }, t(key));
      if (id === current) a.setAttribute("aria-current", "page");
      nav.append(a);
    }
    bar.append(nav);
  }
  bar.append(make("span", { className: "gap" }));
  if (login) {
    bar.append(make("div", { className: "account" }, ...(user
      ? [make("span", { className: "who", title: user }, user + (admin ? " · " + t("admin") : "")),
         make("form", { method: "post", action: home + "auth/logout" }, make("button", { className: "ghost compact", type: "submit" }, t("logOut")))]
      : [make("a", { href: home + "auth/login?next=/" }, t("logIn"))])));
  }
  langSwitcher(bar);
  document.querySelector(".topbar").replaceChildren(bar);
}

// Tabs: <div role=tablist> with buttons that name their panel in
// aria-controls. The open tab is kept in the address (#panel).
function tabs(list) {
  const all = [...list.querySelectorAll("[role=tab]")];
  const panel = (b) => document.getElementById(b.getAttribute("aria-controls"));
  const show = (b, save) => {
    for (const o of all) {
      o.setAttribute("aria-selected", String(o === b));
      o.tabIndex = o === b ? 0 : -1;
      panel(o).hidden = o !== b;
    }
    if (save) history.replaceState(null, "", location.pathname + location.search + (b === all[0] ? "" : "#" + panel(b).id));
  };
  const fromHash = () => all.find((b) => "#" + panel(b).id === location.hash) || all[0];
  all.forEach((b, i) => {
    b.addEventListener("click", () => show(b, true));
    b.addEventListener("keydown", (e) => {
      const to = { ArrowRight: i + 1, ArrowLeft: i - 1, Home: 0, End: all.length - 1 }[e.key];
      if (to === undefined) return;
      e.preventDefault();
      const next = all[(to + all.length) % all.length];
      show(next, true); next.focus();
    });
  });
  window.addEventListener("hashchange", () => { if (!location.hash || "#" + panel(fromHash()).id === location.hash) show(fromHash()); });
  show(fromHash());
  return (id) => show(all.find((b) => panel(b).id === id), true);
}
// ---- end ui
