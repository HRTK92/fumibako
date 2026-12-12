// Passkey registration and login. Values exchanged with the server are base64url.
// Source of static/webauthn.js: edit this file, then run `npm run build` in web/.
// Loaded as a module (<script type="module">), so nothing here is global.

// What the server sends: WebAuthn options with binary fields as base64url strings.
interface CredentialDescriptorJson {
  type: PublicKeyCredentialType;
  id: string;
  transports?: AuthenticatorTransport[];
}

interface RequestOptionsJson extends Omit<PublicKeyCredentialRequestOptions, "challenge" | "allowCredentials"> {
  challenge: string;
  allowCredentials?: CredentialDescriptorJson[];
}

interface CreationOptionsJson
  extends Omit<PublicKeyCredentialCreationOptions, "challenge" | "user" | "excludeCredentials"> {
  challenge: string;
  user: { id: string; name: string; displayName: string };
  excludeCredentials?: CredentialDescriptorJson[];
}

interface StartResponse<T> {
  ceremony: string;
  options: { publicKey: T };
}

interface FinishResponse {
  redirect: string;
}

const b64urlToBuf = (s: string): ArrayBuffer => {
  const pad = "=".repeat((4 - (s.length % 4)) % 4);
  const bin = atob((s + pad).replace(/-/g, "+").replace(/_/g, "/"));
  return Uint8Array.from(bin, (c) => c.charCodeAt(0)).buffer;
};

const bufToB64url = (buf: ArrayBuffer): string => {
  let bin = "";
  for (const b of new Uint8Array(buf)) bin += String.fromCharCode(b);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
};

const descriptors = (list: CredentialDescriptorJson[] | undefined): PublicKeyCredentialDescriptor[] =>
  (list ?? []).map((c) => ({ ...c, id: b64urlToBuf(c.id) }));

const status = document.getElementById("status");

const show = (msg: string, isError = false): void => {
  if (!status) return;
  status.textContent = msg;
  status.classList.toggle("error", isError);
};

const post = async <T>(url: string, body: unknown): Promise<T> => {
  const res = await fetch(url, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    credentials: "same-origin",
    body: JSON.stringify(body),
  });
  const data: unknown = await res.json().catch(() => ({}));
  if (!res.ok) {
    const error = (data as { error?: unknown }).error;
    throw new Error(typeof error === "string" ? error : "エラーが起きました。");
  }
  return data as T;
};

const run = async (button: HTMLButtonElement, fn: () => Promise<void>): Promise<void> => {
  button.disabled = true;
  show("");
  try {
    await fn();
  } catch (e) {
    const name = e instanceof Error ? e.name : "";
    if (name === "NotAllowedError") show("キャンセルされたか、時間切れになりました。", true);
    else if (name === "InvalidStateError") show("このパスキーはすでに登録されています。", true);
    else show((e instanceof Error && e.message) || "エラーが起きました。", true);
    button.disabled = false;
  }
};

const button = (id: string): HTMLButtonElement | null => {
  const el = document.getElementById(id);
  return el instanceof HTMLButtonElement ? el : null;
};

const loginButton = button("login");
if (loginButton) {
  loginButton.addEventListener("click", () =>
    run(loginButton, async () => {
      const start = await post<StartResponse<RequestOptionsJson>>("/webauthn/login/start", {});
      const pk = start.options.publicKey;
      const cred = (await navigator.credentials.get({
        publicKey: {
          ...pk,
          challenge: b64urlToBuf(pk.challenge),
          allowCredentials: descriptors(pk.allowCredentials),
        },
      })) as PublicKeyCredential | null;
      if (!cred) throw new Error("パスキーを取得できませんでした。");
      const r = cred.response as AuthenticatorAssertionResponse;
      const done = await post<FinishResponse>("/webauthn/login/finish", {
        ceremony: start.ceremony,
        next: loginButton.dataset["next"],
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
    }),
  );
}

const registerButton = button("register");
if (registerButton) {
  registerButton.addEventListener("click", () =>
    run(registerButton, async () => {
      const labelInput = document.getElementById("label");
      const start = await post<StartResponse<CreationOptionsJson>>("/webauthn/register/start", {
        invite: registerButton.dataset["invite"] || null,
        label: labelInput instanceof HTMLInputElement ? labelInput.value : null,
      });
      const pk = start.options.publicKey;
      const cred = (await navigator.credentials.create({
        publicKey: {
          ...pk,
          challenge: b64urlToBuf(pk.challenge),
          user: { ...pk.user, id: b64urlToBuf(pk.user.id) },
          excludeCredentials: descriptors(pk.excludeCredentials),
        },
      })) as PublicKeyCredential | null;
      if (!cred) throw new Error("パスキーを作成できませんでした。");
      const r = cred.response as AuthenticatorAttestationResponse;
      const done = await post<FinishResponse>("/webauthn/register/finish", {
        ceremony: start.ceremony,
        credential: {
          id: cred.id,
          rawId: bufToB64url(cred.rawId),
          type: cred.type,
          extensions: {},
          response: {
            attestationObject: bufToB64url(r.attestationObject),
            clientDataJSON: bufToB64url(r.clientDataJSON),
            // Missing in some older browsers.
            transports: typeof r.getTransports === "function" ? r.getTransports() : undefined,
          },
        },
      });
      location.assign(done.redirect);
    }),
  );
}
