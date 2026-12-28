"use strict";

/*
 * Crest Extensions marketplace.
 *
 * Every value in registry.json is untrusted input (community-submitted).
 * All rendering below uses document.createElement + textContent only.
 * No registry value is ever inserted as markup, and links are only
 * emitted for https URLs on github.com.
 */

var DANGEROUS = { "terminal:exec": true, "network": true, "workspace:write": true };
var CATEGORIES = ["all", "extension", "theme", "language", "lsp"];

var state = {
  extensions: [],
  yanked: [],
  category: "all",
  query: "",
  sort: "updated",
};

function el(tag, className, text) {
  var node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined && text !== null) node.textContent = String(text);
  return node;
}

function safeGithubUrl(value) {
  if (typeof value !== "string") return null;
  var url;
  try {
    url = new URL(value);
  } catch (err) {
    return null;
  }
  if (url.protocol !== "https:" || url.hostname !== "github.com") return null;
  if (url.username || url.password) return null;
  return url.href;
}

function validId(id) {
  return typeof id === "string" && /^[A-Za-z0-9][A-Za-z0-9._-]*$/.test(id) && id.indexOf("..") === -1;
}

function latestOf(entry) {
  if (!entry || typeof entry !== "object") return null;
  var latest = entry.latestVersion;
  if (!latest || typeof latest !== "object" || latest.yanked) return null;
  return latest;
}

function matchesQuery(entry, query) {
  if (!query) return true;
  var haystacks = [entry.name, entry.id, entry.description, entry.publisher];
  (entry.tags || []).forEach(function (t) { haystacks.push(t); });
  return haystacks.some(function (v) {
    return typeof v === "string" && v.toLowerCase().indexOf(query) !== -1;
  });
}

function filteredExtensions() {
  var yankedSet = {};
  state.yanked.forEach(function (ref) { yankedSet[ref] = true; });

  var list = state.extensions.filter(function (entry) {
    var latest = latestOf(entry);
    if (!latest || entry.yanked) return false;
    if (yankedSet[entry.id + "@" + latest.version]) return false;
    if (state.category !== "all" && entry.category !== state.category) return false;
    return matchesQuery(entry, state.query);
  });

  list.sort(function (a, b) {
    if (state.sort === "name") {
      return String(a.name || "").localeCompare(String(b.name || ""));
    }
    var ta = String(latestOf(a).publishedAt || "");
    var tb = String(latestOf(b).publishedAt || "");
    if (ta !== tb) return tb < ta ? -1 : 1;
    return String(a.name || "").localeCompare(String(b.name || ""));
  });
  return list;
}

function renderCard(entry) {
  var latest = latestOf(entry);
  var card = el("article", "card");

  var head = el("div", "card-head");
  var avatar = el("div", "avatar", (entry.name || "?").charAt(0));
  avatar.setAttribute("aria-hidden", "true");
  var titles = el("div");
  titles.appendChild(el("h2", null, entry.name || entry.id));
  titles.appendChild(el("div", "byline", (entry.publisher || "") + " · " + (entry.id || "")));
  head.appendChild(avatar);
  head.appendChild(titles);
  card.appendChild(head);

  card.appendChild(el("p", "desc", entry.description || ""));

  var meta = el("div", "meta");
  function metaItem(label, value) {
    if (!value) return;
    var span = el("span");
    span.appendChild(el("strong", null, label + " "));
    span.appendChild(document.createTextNode(String(value)));
    meta.appendChild(span);
  }
  metaItem("Version", latest.version);
  metaItem("License", entry.license);
  metaItem("Requires Crest ≥", latest.minCrestVersion);
  metaItem("Category", entry.category);
  card.appendChild(meta);

  var caps = Array.isArray(latest.capabilities) ? latest.capabilities : [];
  if (caps.length > 0) {
    var badges = el("div", "badges");
    caps.forEach(function (cap) {
      var badge = el("span", "badge" + (DANGEROUS[cap] ? " danger" : ""), cap);
      if (DANGEROUS[cap]) {
        badge.title = "Powerful capability — review what this extension can do before installing";
      }
      badges.appendChild(badge);
    });
    card.appendChild(badges);
    var dangerous = caps.filter(function (c) { return DANGEROUS[c]; });
    if (dangerous.length > 0) {
      card.appendChild(el("p", "warning",
        "⚠ Requests powerful capabilities (" + dangerous.join(", ") + "). " +
        "Listing is not a security audit — review the source before installing."));
    }
  }

  var actions = el("div", "card-actions");
  var download = safeGithubUrl(latest.downloadUrl);
  if (download) {
    var btn = el("a", "btn primary", "Download .cpm");
    btn.href = download;
    btn.rel = "noopener";
    actions.appendChild(btn);
  }
  var repo = safeGithubUrl(entry.repository);
  if (repo) {
    var repoLink = el("a", "btn", "Source repository");
    repoLink.href = repo;
    repoLink.rel = "noopener";
    actions.appendChild(repoLink);
  }
  if (validId(entry.id)) {
    var detail = el("a", "btn", "Details (JSON)");
    detail.href = "extensions/" + encodeURIComponent(entry.id) + ".json";
    actions.appendChild(detail);
  }
  card.appendChild(actions);
  return card;
}

function setStatus(text, isError) {
  var status = document.getElementById("status");
  status.textContent = text;
  status.className = isError ? "status error" : "status";
}

function render() {
  var grid = document.getElementById("grid");
  while (grid.firstChild) grid.removeChild(grid.firstChild);

  var list = filteredExtensions();
  if (state.extensions.length === 0) {
    setStatus("No extensions are listed yet. Be the first to submit one.");
    return;
  }
  if (list.length === 0) {
    setStatus("No extensions match your search and filters.");
    return;
  }
  setStatus(list.length + (list.length === 1 ? " extension" : " extensions"));
  list.forEach(function (entry) { grid.appendChild(renderCard(entry)); });
}

function buildCategoryChips() {
  var wrap = document.getElementById("categories");
  CATEGORIES.forEach(function (category) {
    var chip = el("button", "chip", category === "all" ? "All" : category);
    chip.type = "button";
    chip.setAttribute("aria-pressed", state.category === category ? "true" : "false");
    chip.addEventListener("click", function () {
      state.category = category;
      Array.prototype.forEach.call(wrap.children, function (child) {
        child.setAttribute("aria-pressed", child === chip ? "true" : "false");
      });
      render();
    });
    wrap.appendChild(chip);
  });
}

function init() {
  buildCategoryChips();
  document.getElementById("search").addEventListener("input", function (event) {
    state.query = String(event.target.value || "").trim().toLowerCase();
    render();
  });
  document.getElementById("sort").addEventListener("change", function (event) {
    state.sort = event.target.value === "name" ? "name" : "updated";
    render();
  });

  fetch("registry.json", { cache: "no-store" })
    .then(function (response) {
      if (!response.ok) throw new Error("registry request failed (" + response.status + ")");
      return response.json();
    })
    .then(function (data) {
      state.extensions = Array.isArray(data.extensions) ? data.extensions : [];
      state.yanked = Array.isArray(data.yanked) ? data.yanked : [];
      render();
    })
    .catch(function () {
      state.extensions = [];
      setStatus("Could not load the extension registry. Please try again later.", true);
    });
}

if (document.readyState === "loading") {
  document.addEventListener("DOMContentLoaded", init);
} else {
  init();
}
