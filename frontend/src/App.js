(function () {
  const { useState, createElement: h } = React;

  window.App = function App() {
    const [session, setSession] = useState(null);
    const [username, setUsername] = useState("");
    const [password, setPassword] = useState("");
    const [loginError, setLoginError] = useState("");

    async function login(e) {
      e.preventDefault();
      try {
        const res = await api("/api/login", { method: "POST", body: JSON.stringify({ username, password }) });
        api.setToken(res.token);
        setSession({ customer: res.customer });
        setLoginError("");
      } catch (err) {
        setLoginError(err.message);
      }
    }
    function signOut() { api.setToken(null); setSession(null); setPassword(""); }

    if (!session) {
      return h("div", null,
        h("h1", null, "Payment Portal"),
        h("p", null, "Sign in with a demonstration customer account."),
        h("form", { onSubmit: login },
          h("p", null, "Username: ", h("input", { value: username, onChange: (e) => setUsername(e.target.value) })),
          h("p", null, "Password: ", h("input", { type: "password", value: password, onChange: (e) => setPassword(e.target.value) })),
          h("button", { type: "submit" }, "Sign in")),
        loginError && h("p", { className: "bad" }, loginError));
    }
    return h(RecordProtection, { customer: session.customer, onSignOut: signOut });
  };
})();
