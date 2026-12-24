/**
 * Panneau du morph SSH : les machines connues, et ce que le modèle peut en faire.
 *
 * Une machine est visible du modèle dès qu'elle est enregistrée (nom et
 * description), mais il n'y entre qu'après l'accord de la personne, coché ici.
 * Quand le modèle en demande l'accès (`request_access`), la demande s'affiche
 * sur la machine, avec son motif : on l'accepte ou on la refuse.
 *
 * Les secrets se saisissent ici et restent dans le registre du morph ; ils ne
 * passent jamais par la conversation. Les outils `ui_*` qu'appelle ce panneau
 * sont invisibles pour le modèle.
 */
(function () {
  "use strict";

  var STYLE_ID = "locaryn-ssh-style";

  function bridge() {
    return window.locaryn || window.LocarynPluginAPI || null;
  }

  function parse(value) {
    if (typeof value !== "string") return value;
    try {
      return JSON.parse(value);
    } catch (e) {
      return { text: value };
    }
  }

  function erreur(e) {
    return String((e && e.message) || e).replace(/^Error:\s*/, "").replace(/^JSON-RPC error: code=-?\d+, message=/, "");
  }

  function tool(name, args) {
    var api = bridge();
    if (api && api.tools && api.tools.invoke) {
      return Promise.resolve(api.tools.invoke(name, args || {})).then(parse);
    }
    if (api && api.invokeExtensionTool) {
      return Promise.resolve(api.invokeExtensionTool(name, args || {})).then(parse);
    }
    return Promise.reject(new Error("Pont d'outils indisponible."));
  }

  function el(tag, className, text) {
    var node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined && text !== null) node.textContent = text;
    return node;
  }

  function injectStyle() {
    if (document.getElementById(STYLE_ID)) return;
    var s = document.createElement("style");
    s.id = STYLE_ID;
    s.textContent = [
      "locaryn-ssh-panel,locaryn-ssh-workspaces{display:block;width:100%}",
      ".ssh-wrap{display:flex;flex-direction:column;gap:var(--space-4,16px);max-width:920px}",
      ".ssh-msg{margin:0;color:var(--text-dim);font-size:var(--text-sm,13px)}",
      ".ssh-msg.err{color:var(--danger)}",
      ".ssh-row{display:flex;align-items:flex-start;gap:var(--space-3,12px);flex-wrap:wrap;padding:var(--space-3,12px) var(--space-4,16px)}",
      ".ssh-grow{flex:1;min-width:200px}",
      ".ssh-name{color:var(--text);font-size:var(--text-sm,13px);font-weight:600;overflow-wrap:anywhere}",
      ".ssh-hint{color:var(--text-faint);font-size:var(--text-xs,12px);margin-top:2px;overflow-wrap:anywhere}",
      ".ssh-check{display:inline-flex;align-items:center;gap:var(--space-2,8px);min-height:44px;cursor:pointer;font-size:var(--text-sm,13px)}",
      ".ssh-check input{width:18px;height:18px}",
      ".ssh-ask{margin-top:var(--space-2,8px);padding:var(--space-2,8px) var(--space-3,12px);border:1px solid var(--warn);border-radius:var(--radius-sm,8px);font-size:var(--text-xs,12px);color:var(--text)}",
      ".ssh-ask .ssh-actions{display:flex;gap:var(--space-2,8px);margin-top:var(--space-2,8px);flex-wrap:wrap}",
      ".ssh-form{display:grid;gap:var(--space-2,8px);grid-template-columns:1fr;padding:var(--space-4,16px)}",
      ".ssh-form .locaryn-input,.ssh-form .locaryn-select{min-height:40px;width:100%}",
      ".ssh-actions{display:flex;gap:var(--space-2,8px);flex-wrap:wrap}",
    ].join("\n");
    document.head.appendChild(s);
  }

  class LocarynSshPanel extends HTMLElement {
    constructor() {
      super();
      this.servers = null;
      this.error = "";
      this.message = "";
      this.adding = false;
      this.confirmRemove = null;
      this.form = { method: "key" };
      this.timer = null;
    }

    connectedCallback() {
      injectStyle();
      // L'écran dit qu'il lit, au lieu de rester vide jusqu'à la réponse.
      this.render();
      this.refresh();
      // Le modèle peut demander un accès pendant que le panneau est ouvert.
      var self = this;
      this.timer = setInterval(function () {
        if (!self.adding) self.refresh(true);
      }, 5000);
    }

    disconnectedCallback() {
      if (this.timer) clearInterval(this.timer);
      this.timer = null;
    }

    async refresh(quiet) {
      try {
        var res = await tool("list_servers");
        this.servers = (res && res.servers) || [];
        if (!quiet) this.error = "";
      } catch (e) {
        if (!quiet || !this.servers) this.error = "Lecture impossible : " + erreur(e);
      }
      this.render();
    }

    async run(work, done) {
      this.error = "";
      this.message = "";
      try {
        await work();
        if (done) this.message = done;
      } catch (e) {
        this.error = erreur(e);
      }
      await this.refresh();
    }

    setAccess(id, granted, done) {
      return this.run(function () {
        return tool("ui_set_access", { server_id: id, granted: granted });
      }, done);
    }

    remove(id) {
      if (this.confirmRemove !== id) {
        this.confirmRemove = id;
        this.render();
        return;
      }
      this.confirmRemove = null;
      return this.run(function () {
        return tool("ui_remove_server", { server_id: id });
      }, id + " retirée du registre.");
    }

    async submit() {
      var f = this.form;
      var auth =
        f.method === "password"
          ? { method: "password", password: f.password || "" }
          : { method: "key", path: f.keyPath || "", passphrase: f.passphrase || undefined };
      var server = {
        id: (f.id || "").trim(),
        host: (f.host || "").trim(),
        port: Number(f.port) || 22,
        username: (f.username || "").trim(),
        description: (f.description || "").trim() || undefined,
        auth: auth,
      };
      var self = this;
      await this.run(function () {
        return tool("ui_add_server", server);
      }, server.id + " ajoutée. Le modèle la voit, mais n'y a pas accès tant que vous ne l'avez pas coché.");
      if (!this.error) {
        self.adding = false;
        self.form = { method: "key" };
        self.render();
      }
    }

    // ── Rendu ──────────────────────────────────────────────────────────────

    renderServer(s) {
      var card = el("div", "locaryn-box-card ssh-row");
      var text = el("div", "ssh-grow");
      text.appendChild(el("div", "ssh-name", s.label || s.id));
      text.appendChild(
        el(
          "div",
          "ssh-hint",
          s.username + "@" + s.host + ":" + s.port + (s.host_key_pinned ? " · clé d'hôte épinglée" : " · clé d'hôte non épinglée"),
        ),
      );
      if (s.description) text.appendChild(el("div", "ssh-hint", s.description));

      if (s.access_request && !s.agent_access) {
        var ask = el("div", "ssh-ask");
        ask.appendChild(el("div", "", "Le modèle demande l'accès : " + s.access_request));
        var actions = el("div", "ssh-actions");
        var yes = el("button", "locaryn-btn-primary", "Accorder");
        yes.type = "button";
        yes.addEventListener("click", () => this.setAccess(s.id, true, "Accès accordé à " + s.id + "."));
        var no = el("button", "locaryn-btn-ghost", "Refuser");
        no.type = "button";
        no.addEventListener("click", () => this.setAccess(s.id, false, "Demande refusée."));
        actions.appendChild(yes);
        actions.appendChild(no);
        ask.appendChild(actions);
        text.appendChild(ask);
      }
      card.appendChild(text);

      var label = el("label", "ssh-check");
      var box = el("input");
      box.type = "checkbox";
      box.checked = !!s.agent_access;
      box.addEventListener("change", () =>
        this.setAccess(s.id, box.checked, box.checked ? "Le modèle peut utiliser " + s.id + "." : "Accès retiré à " + s.id + "."),
      );
      label.appendChild(box);
      label.appendChild(el("span", "", "Accès du modèle"));
      card.appendChild(label);

      var rm = el(
        "button",
        "locaryn-btn-ghost" + (this.confirmRemove === s.id ? " locaryn-btn-danger" : ""),
        this.confirmRemove === s.id ? "Confirmer le retrait" : "Retirer",
      );
      rm.type = "button";
      rm.addEventListener("click", () => this.remove(s.id));
      card.appendChild(rm);
      return card;
    }

    field(key, placeholder, type) {
      var input = el("input", "locaryn-input");
      input.type = type || "text";
      input.placeholder = placeholder;
      input.value = this.form[key] || "";
      input.autocomplete = "off";
      input.addEventListener("input", () => {
        this.form[key] = input.value;
      });
      return input;
    }

    renderForm() {
      var form = el("div", "locaryn-box-card ssh-form");
      form.appendChild(this.field("id", "Nom (ex. home-assistant)"));
      form.appendChild(this.field("description", "À quoi sert cette machine (le modèle le lit)"));
      form.appendChild(this.field("host", "Hôte ou adresse"));
      form.appendChild(this.field("port", "Port (22)", "number"));
      form.appendChild(this.field("username", "Utilisateur"));
      var method = el("select", "locaryn-select");
      [["key", "Clé privée"], ["password", "Mot de passe"]].forEach((o) => {
        var opt = el("option", "", o[1]);
        opt.value = o[0];
        if (this.form.method === o[0]) opt.selected = true;
        method.appendChild(opt);
      });
      method.addEventListener("change", () => {
        this.form.method = method.value;
        this.render();
      });
      form.appendChild(method);
      if (this.form.method === "password") {
        form.appendChild(this.field("password", "Mot de passe", "password"));
      } else {
        form.appendChild(this.field("keyPath", "Chemin de la clé privée"));
        form.appendChild(this.field("passphrase", "Phrase de passe (facultatif)", "password"));
      }
      var actions = el("div", "ssh-actions");
      var save = el("button", "locaryn-btn-primary", "Ajouter");
      save.type = "button";
      save.addEventListener("click", () => this.submit());
      var cancel = el("button", "locaryn-btn-ghost", "Annuler");
      cancel.type = "button";
      cancel.addEventListener("click", () => {
        this.adding = false;
        this.render();
      });
      actions.appendChild(save);
      actions.appendChild(cancel);
      form.appendChild(actions);
      form.appendChild(
        el("p", "ssh-hint", "Le secret reste dans le registre de ce morph. Il n'entre jamais dans la conversation."),
      );
      return form;
    }

    render() {
      this.textContent = "";
      var wrap = el("div", "ssh-wrap");
      wrap.appendChild(
        el(
          "p",
          "ssh-msg",
          "Le modèle voit le nom et la description de chaque machine, mais n'y entre qu'avec votre accord. Il peut le demander pendant une conversation ; la demande apparaît ici.",
        ),
      );
      if (this.error) wrap.appendChild(el("p", "ssh-msg err", this.error));
      if (this.message) wrap.appendChild(el("p", "ssh-msg", this.message));

      if (!this.servers) {
        if (!this.error) wrap.appendChild(el("p", "ssh-msg", "Lecture des machines…"));
      } else if (this.servers.length === 0 && !this.adding) {
        wrap.appendChild(el("p", "ssh-msg", "Aucune machine enregistrée."));
      } else {
        this.servers.forEach((s) => wrap.appendChild(this.renderServer(s)));
      }

      if (this.adding) {
        wrap.appendChild(this.renderForm());
      } else if (this.servers) {
        var add = el("button", "locaryn-btn-ghost", "Ajouter une machine");
        add.type = "button";
        add.addEventListener("click", () => {
          this.adding = true;
          this.render();
        });
        wrap.appendChild(add);
      }
      this.appendChild(wrap);
    }
  }

  if (!customElements.get("locaryn-ssh-panel")) {
    customElements.define("locaryn-ssh-panel", LocarynSshPanel);
  }
  if (!customElements.get("locaryn-ssh-workspaces")) {
    customElements.define("locaryn-ssh-workspaces", class extends LocarynSshPanel {});
  }
})();
