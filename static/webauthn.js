// Passkey registration and login. Values exchanged with the server are base64url.
(() => {
  "use strict";

  const b64urlToBuf = (s) => {
    const pad = "=".repeat((4 - (s.length % 4)) % 4);
    const bin = atob((s + pad).replace(/-/g, "+").replace(/_/g, "/"));
    return Uint8Array.from(bin, (c) => c.charCodeAt(0)).buffer;
  };
  const bufToB64url = (buf) => {
    let bin = "";
    for (const b of new Uint8Array(buf)) bin += String.fromCharCode(b);
    return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  };

  const status = document.getElementById("status");
  const show = (msg, isError) => {
    if (!status) return;
    status.textContent = msg;
    status.classList.toggle("error", !!isError);
  };

  const post = async (url, body) => {
    const res = await fetch(url, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      credentials: "same-origin",
      body: JSON.stringify(body),
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(data.error || "エラーが起きました。");
    return data;
  };

  const run = async (button, fn) => {
    button.disabled = true;
    show("");
    try {
      await fn();
    } catch (e) {
      if (e && e.name === "NotAllowedError") show("キャンセルされたか、時間切れになりました。", true);
      else if (e && e.name === "InvalidStateError") show("このパスキーはすでに登録されています。", true);
      else show((e && e.message) || "エラーが起きました。", true);
      button.disabled = false;
    }
  };

  const loginButton = document.getElementById("login");
  if (loginButton) {
    loginButton.addEventListener("click", () => run(loginButton, async () => {
      const start = await post("/webauthn/login/start", {});
      const pk = start.options.publicKey;
      pk.challenge = b64urlToBuf(pk.challenge);
      (pk.allowCredentials || []).forEach((c) => { c.id = b64urlToBuf(c.id); });
      const cred = await navigator.credentials.get({ publicKey: pk });
      const r = cred.response;
      const done = await post("/webauthn/login/finish", {
        ceremony: start.ceremony,
        next: loginButton.dataset.next,
        credential: {
          id: cred.id,
          rawId: bufToB64url(cred.rawId),
          type: cred.type,
          extensions: {},
          response: {
            authenticatorData: bufToB64url(r.authenticatorData),
            clientDataJSON: bufToB64url(r.clientDataJSON),
            signature: bufToB64url(r.signature),
            userHandle: r.userHandle ? bufToB64url(r.userHandle) : null,
          },
        },
      });
      location.assign(done.redirect);
    }));
  }

  const credentialJson = (cred) => {
    const r = cred.response;
    return {
      id: cred.id,
      rawId: bufToB64url(cred.rawId),
      type: cred.type,
      extensions: {},
      response: {
        authenticatorData: bufToB64url(r.authenticatorData),
        clientDataJSON: bufToB64url(r.clientDataJSON),
        signature: bufToB64url(r.signature),
        userHandle: r.userHandle ? bufToB64url(r.userHandle) : null,
      },
    };
  };

  const approveButton = document.getElementById("approve");
  if (approveButton) {
    approveButton.addEventListener("click", () => run(approveButton, async () => {
      const base = "/approvals/" + encodeURIComponent(approveButton.dataset.approval);
      const start = await post(base + "/start", {});
      const pk = start.options.publicKey;
      pk.challenge = b64urlToBuf(pk.challenge);
      (pk.allowCredentials || []).forEach((c) => { c.id = b64urlToBuf(c.id); });
      const cred = await navigator.credentials.get({ publicKey: pk });
      const done = await post(base + "/finish", { ceremony: start.ceremony, credential: credentialJson(cred) });
      show(done.message, !done.ok);
      setTimeout(() => location.reload(), 1500);
    }));
  }

  const registerButton = document.getElementById("register");
  if (registerButton) {
    registerButton.addEventListener("click", () => run(registerButton, async () => {
      const labelInput = document.getElementById("label");
      const start = await post("/webauthn/register/start", {
        invite: registerButton.dataset.invite || null,
        label: labelInput ? labelInput.value : null,
      });
      const pk = start.options.publicKey;
      pk.challenge = b64urlToBuf(pk.challenge);
      pk.user.id = b64urlToBuf(pk.user.id);
      (pk.excludeCredentials || []).forEach((c) => { c.id = b64urlToBuf(c.id); });
      const cred = await navigator.credentials.create({ publicKey: pk });
      const r = cred.response;
      const done = await post("/webauthn/register/finish", {
        ceremony: start.ceremony,
        credential: {
          id: cred.id,
          rawId: bufToB64url(cred.rawId),
          type: cred.type,
          extensions: {},
          response: {
            attestationObject: bufToB64url(r.attestationObject),
            clientDataJSON: bufToB64url(r.clientDataJSON),
            transports: typeof r.getTransports === "function" ? r.getTransports() : undefined,
          },
        },
      });
      location.assign(done.redirect);
    }));
  }
})();
