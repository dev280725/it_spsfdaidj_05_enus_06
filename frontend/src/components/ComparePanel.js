(function () {
  const { createElement: h } = React;
  const cls = (v) => (v === "PASS" ? "ok" : "bad");

  window.ComparePanel = function ComparePanel({ data }) {
    return h("section", null,
      h("h3", null, "Compare Legacy and Current Module"),
      h("table", { className: "plain" },
        h("thead", null, h("tr", null,
          h("th", null, "Check"), h("th", null, "Legacy module"), h("th", null, "Current module"))),
        h("tbody", null, data.checks.map((c) =>
          h("tr", { key: c.label },
            h("td", null, c.label),
            h("td", null, h("strong", { className: cls(c.legacy) }, c.legacy)),
            h("td", null, h("strong", { className: cls(c.current) }, c.current)))))),
      h("div", { className: "compare" },
        h("div", null, h("div", { className: "label" }, "Stored record: legacy module"),
          h("pre", { className: "out" }, data.samples.legacy)),
        h("div", null, h("div", { className: "label" }, "Stored record: current module"),
          h("pre", { className: "out" }, data.samples.current))));
  };
})();
