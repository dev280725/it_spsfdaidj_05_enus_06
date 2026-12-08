(function () {
  const { useState, useEffect, createElement: h } = React;

  function marked(original, loaded) {
    return loaded.split("").map((ch, i) =>
      ch === original[i] ? ch : h("strong", { key: i, className: "bad" }, ch));
  }

  function StoredData({ stored, tampered }) {
    const labels = Object.keys(stored);
    return h("section", null,
      h("h3", null, "Stored Data"),
      labels.length === 0
        ? h("p", { className: "gray" }, "Nothing stored yet.")
        : labels.map((k) => h("div", { key: k },
            h("div", { className: "label" },
              "Record " + k + (k === "A" && tampered ? " (modified directly in storage)" : "")),
            h("pre", { className: "out" }, stored[k]))));
  }

  function LoadResult({ results }) {
    return h("section", null,
      h("h3", null, "Load Result"),
      h("table", { className: "plain" },
        h("thead", null, h("tr", null,
          ["Record", "Result", "Loaded text", "Matches original"].map((t) => h("th", { key: t }, t)))),
        h("tbody", null, results.map((r) => h("tr", { key: r.label },
          h("td", null, r.record_id),
          h("td", null,
            h("strong", { className: r.accepted ? "ok" : "bad" }, r.accepted ? "ACCEPTED" : "REJECTED"),
            r.accepted ? "" : " (" + r.message + ")"),
          h("td", { className: "mono" }, r.loaded === null ? "-" : marked(r.original, r.loaded)),
          h("td", null, r.accepted
            ? h("strong", { className: r.matches ? "ok" : "bad" }, r.matches ? "YES" : "NO")
            : "-"))))));
  }

  function NonceCheck({ nonce }) {
    return h("section", null,
      h("h3", null, "Nonce Check"),
      h("table", { className: "plain" }, h("tbody", null, nonce.rows.map((r) =>
        h("tr", { key: r.record_id }, h("td", null, r.record_id), h("td", { className: "mono" }, r.nonce))))),
      h("p", null, "Same nonce used for both records: ",
        h("strong", { className: nonce.same_nonce ? "bad" : "ok" }, nonce.same_nonce ? "YES" : "NO")),
      h("p", null, "Ciphertext A XOR ciphertext B equals plaintext A XOR plaintext B: ",
        h("strong", { className: nonce.xor_match ? "bad" : "ok" }, nonce.xor_match ? "YES" : "NO")));
  }

  window.RecordProtection = function RecordProtection({ customer, onSignOut }) {
    const [records, setRecords] = useState([]);
    const [stored, setStored] = useState({});
    const [tampered, setTampered] = useState(false);
    const [results, setResults] = useState(null);
    const [nonce, setNonce] = useState(null);
    const [compare, setCompare] = useState(null);
    const [error, setError] = useState("");

    function apply(s) { setStored(s.stored); setTampered(s.tampered); }

    useEffect(() => {
      api("/api/records").then((d) => { setRecords(d.records); apply(d); }).catch((e) => setError(e.message));
    }, []);

    async function act(path, after) {
      try { after(await api(path, { method: "POST", body: "{}" })); setError(""); }
      catch (e) { setError(e.message); }
    }
    const store = () => act("/api/store", (s) => { apply(s); setResults(null); setNonce(null); });
    const tamper = () => act("/api/tamper", (s) => { apply(s); setResults(null); setNonce(null); });
    const load = () => act("/api/load", (d) => setResults(d.results));
    const checkNonce = () => act("/api/nonce", setNonce);
    const runCompare = () => act("/api/compare", setCompare);
    const reset = () => act("/api/reset", (s) => { apply(s); setResults(null); setNonce(null); setCompare(null); });

    return h("div", null,
      h("h1", null, "Payment Portal"),
      h("h2", null, "Stored Record Protection"),
      h("p", null, "Signed-in customer: ", h("strong", null, customer), " ",
        h("button", { onClick: onSignOut }, "Sign out")),

      h("section", null,
        h("h3", null, "Records to Store"),
        h("table", { className: "plain" },
          h("thead", null, h("tr", null,
            ["Record ID", "Customer", "Order", "Record text"].map((t) => h("th", { key: t }, t)))),
          h("tbody", null, records.map((r) => h("tr", { key: r.label },
            h("td", null, r.record_id), h("td", null, r.customer_ref), h("td", null, r.order_ref),
            h("td", { className: "mono" }, r.text)))))),

      h("section", null,
        h("h3", null, "Actions"),
        h("button", { onClick: store }, "Store Records"),
        h("button", { onClick: load }, "Load Records"),
        h("button", { onClick: tamper }, "Simulate Tampering"),
        h("button", { onClick: checkNonce }, "Recheck Nonce Practices"),
        h("button", { onClick: runCompare }, "Compare Legacy and Current Module"),
        h("button", { onClick: reset }, "Reset Demo")),

      error && h("p", { className: "bad" }, error),

      h(StoredData, { stored, tampered }),

      results && h(LoadResult, { results }),
      nonce && h(NonceCheck, { nonce }),
      compare && h(ComparePanel, { data: compare }),

      h("p", { className: "notice" },
        "Training notice: all names, keys and values in this application are fictional. No real data is used."));
  };
})();
