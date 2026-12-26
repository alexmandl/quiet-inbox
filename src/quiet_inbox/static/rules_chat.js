(function () {
  "use strict";
  const byId = id => document.getElementById(id);
  const tokens = JSON.parse(document.querySelector(".rules-chat").dataset.tokens);
  const status = byId("status");
  const proposal = byId("proposal");
  let busy = false;

  function add(parent, tag, text) {
    const node = document.createElement(tag);
    node.textContent = text;
    parent.append(node);
    return node;
  }

  async function perform(task) {
    if (busy) return;
    busy = true;
    status.textContent = "Working...";
    document.querySelectorAll("main button").forEach(b => { b.disabled = true; });
    try {
      status.textContent = await task();
    } catch (error) {
      status.textContent = error.message;
    } finally {
      busy = false;
      document.querySelectorAll("main button").forEach(b => { b.disabled = false; });
    }
  }

  async function api(command, data) {
    const options = data ? {
      method: "POST",
      headers: {"Content-Type": "application/json", "X-CSRF-Token": tokens[command]},
      body: JSON.stringify(data)
    } : {};
    const response = await fetch("/rules-chat/" + command, options);
    if (!response.ok) throw new Error(await response.text());
    return response.json();
  }

  function button(parent, label, task) {
    add(parent, "button", label).addEventListener("click", () => perform(task));
  }

  function describe(rule) {
    if (!rule || !rule.action || !rule.match) return "Invalid rule.";
    const conditions = block => Object.entries(block).map(([key, value]) =>
      key.replaceAll("_", " ") + " " + JSON.stringify(value));
    let text = "Match " + rule.mode + " of " + conditions(rule.match).join(", ");
    if (Object.keys(rule.except || {}).length) text += " except " + conditions(rule.except).join(" or ");
    if (rule.action.category) text += ". Set category to " + rule.action.category;
    if (rule.action.highlight) text += ". Highlight authenticated mail";
    return text + ". Keep in inbox" + (rule.until ? " through " + rule.until : "") + ".";
  }

  function links(parent, items) {
    for (const id of items) {
      const link = add(parent, "a", " " + id + " ");
      link.href = "/m/" + encodeURIComponent(id);
    }
  }

  async function refresh() {
    const [rules, history] = await Promise.all([api("list"), api("history")]);
    byId("rules").textContent = rules.items.length ? "" : "No rules yet.";
    byId("history").replaceChildren();
    for (const item of rules.items) {
      const row = add(byId("rules"), "article", "#" + item.id + " " + item.state);
      add(row, "p", describe(JSON.parse(item.rule_json)));
      const data = {id: item.id};
      const actions = ["undo"];
      if (item.state !== "expired") actions.unshift(item.state === "active" ? "pause" : "reactivate");
      for (const action of actions) {
        button(row, action === "undo" ? "Undo permanently" : action, async () => {
          if (action === "undo" && !window.confirm("Retire this rule permanently?")) return "Cancelled.";
          await api(action, data);
          proposal.replaceChildren();
          await refresh();
          return "Rule updated.";
        });
      }
      const affected = add(row, "div", "");
      button(row, "Affected messages", async () => {
        const result = await api("affected", data);
        affected.textContent = result.items.length ? "Recent matches " : "No matches yet.";
        links(affected, result.items);
        return "";
      });
    }
    for (const item of history.items) {
      add(byId("history"), "p", new Date(item.created_at * 1000).toLocaleString() + " " +
        item.event + (item.rule_id ? " #" + item.rule_id : "") + " " + describe(JSON.parse(item.rule_json)));
    }
    return "";
  }

  byId("request").addEventListener("submit", event => {
    event.preventDefault();
    perform(async () => {
      proposal.replaceChildren();
      const result = await api("chat", {request: document.querySelector("textarea").value});
      if (result.status !== "proposal") return result.message;
      const p = result.preview;
      add(proposal, "h2", "Draft");
      add(proposal, "p", describe(result.rule));
      add(proposal, "p", "Last 30 days. " + p.matched + " of " + p.total + " matched, " +
        p.protected + " protected, " + p.overridden + " overridden, " + p.changed + " would change.");
      if (p.matched > 0.4 * p.total) add(proposal, "strong", "This rule matches a large share of your mail.");
      for (const sample of result.examples) {
        links(add(proposal, "p", sample.before + " to " + sample.after), [sample.id]);
      }
      add(proposal, "p", "Expires " + new Date(result.expires_at * 1000).toLocaleString());
      button(proposal, "Activate", async () => {
        await api("activate", {token: result.token});
        proposal.replaceChildren();
        await refresh();
        return "Rule activated for future triage.";
      });
      button(proposal, "Discard", () => { proposal.replaceChildren(); return "Draft closed."; });
      return "Review the draft. No changes have been applied.";
    });
  });

  byId("search").addEventListener("submit", event => {
    event.preventDefault();
    perform(async () => {
      const result = await api("senders", {query: byId("search").querySelector("input").value});
      byId("senders").textContent = result.items.join(", ") || "No matching senders.";
      return "";
    });
  });
  perform(refresh);
}());
