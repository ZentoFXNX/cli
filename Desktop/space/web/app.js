"use strict";

const descriptions = {
  split: "Серверный PQT в Valkey, короткий CT в cookie и отдельное DPoP-доказательство для запроса.",
  ed: "Обычный stateless JWT с Ed25519 в одной HttpOnly-cookie.",
  pq: "Полный ML-DSA-65 JWT в нескольких HttpOnly-cookie; сервер склеивает части перед проверкой."
};

const form = document.querySelector("#login-form");
const profile = document.querySelector("#profile");
const description = document.querySelector("#profile-description");
const issuerToken = document.querySelector("#issuer-token");
const button = document.querySelector("#login-button");
const errorMessage = document.querySelector("#error-message");
const loginScreen = document.querySelector("#login-screen");
const blankScreen = document.querySelector("#blank-screen");
let frontendConfig;

async function loadConfig() {
  const response = await fetch("/config.json", { cache: "no-store" });
  if (!response.ok) {
    throw new Error(`Не удалось загрузить конфигурацию UI: HTTP ${response.status}`);
  }
  frontendConfig = await response.json();
}

function showProfileDescription() {
  description.textContent = descriptions[profile.value];
  const configuredToken = frontendConfig?.issuerTokens?.[profile.value];
  issuerToken.value = configuredToken || "";
  issuerToken.readOnly = Boolean(configuredToken);
}

async function requestJSON(path, options = {}) {
  const response = await fetch(path, {
    cache: "no-store",
    credentials: "same-origin",
    ...options
  });
  let body = {};
  try {
    body = await response.json();
  } catch {
    body = {};
  }
  if (!response.ok) {
    throw new Error(body.error || `Запрос завершился с HTTP ${response.status}`);
  }
  return body;
}

async function issueAndCheck(profileName, secret) {
  if (profileName === "split") {
    return issueAndCheckSplit(secret);
  }
  const route = profileName === "ed" ? "/api/ed" : "/api/pq";
  await requestJSON(`${route}/sessions`, {
    method: "POST",
    headers: {
      "Authorization": `Bearer ${secret}`,
      "Content-Type": "application/json"
    },
    body: JSON.stringify({ sub: "web-test-user", roles: ["reader"] })
  });
  await requestJSON(`${route}/resource`, { method: "GET" });
}

async function issueAndCheckSplit(secret) {
  if (!globalThis.crypto?.subtle) {
    throw new Error("WebCrypto недоступен. Откройте страницу через localhost.");
  }
  const keyPair = await crypto.subtle.generateKey(
    { name: "Ed25519" },
    true,
    ["sign", "verify"]
  );
  const publicKey = new Uint8Array(await crypto.subtle.exportKey("raw", keyPair.publicKey));
  const issued = await requestJSON("/api/split/sessions", {
    method: "POST",
    headers: {
      "Authorization": `Bearer ${secret}`,
      "Content-Type": "application/json"
    },
    body: JSON.stringify({
      sub: "web-test-user",
      roles: ["reader"],
      dpop_public_key: base64url(publicKey)
    })
  });
  if (!issued.ct_hash) {
    throw new Error("Сервис не вернул ct_hash для DPoP-proof.");
  }
  const proof = await signProof(
    keyPair.privateKey,
    publicKey,
    "GET",
    `${frontendConfig.splitPublicBaseURL}/resource`,
    issued.ct_hash
  );
  await requestJSON("/api/split/resource", {
    method: "GET",
    headers: { "DPoP": proof }
  });
}

async function signProof(privateKey, publicKey, method, uri, accessTokenHash) {
  const header = {
    typ: "dpop+jwt",
    alg: "EdDSA",
    jwk: {
      crv: "Ed25519",
      kty: "OKP",
      x: base64url(publicKey)
    }
  };
  const randomID = crypto.getRandomValues(new Uint8Array(16));
  const claims = {
    htm: method,
    htu: uri,
    iat: Math.floor(Date.now() / 1000),
    jti: base64url(randomID),
    ath: accessTokenHash
  };
  const signingInput = `${base64urlJSON(header)}.${base64urlJSON(claims)}`;
  const signature = await crypto.subtle.sign(
    { name: "Ed25519" },
    privateKey,
    new TextEncoder().encode(signingInput)
  );
  return `${signingInput}.${base64url(new Uint8Array(signature))}`;
}

function base64urlJSON(value) {
  return base64url(new TextEncoder().encode(JSON.stringify(value)));
}

function base64url(bytes) {
  let binary = "";
  for (const byte of bytes) {
    binary += String.fromCharCode(byte);
  }
  return btoa(binary).replaceAll("+", "-").replaceAll("/", "_").replace(/=+$/u, "");
}

function showBlankPage() {
  loginScreen.hidden = true;
  blankScreen.hidden = false;
  document.body.classList.add("blank");
  document.title = " ";
}

function showLoginPage() {
  loginScreen.hidden = false;
  blankScreen.hidden = true;
  document.body.classList.remove("blank");
  document.title = "Проверка токенов";
}

profile.addEventListener("change", showProfileDescription);

form.addEventListener("submit", async (event) => {
  event.preventDefault();
  errorMessage.hidden = true;
  button.disabled = true;
  button.textContent = "Проверка…";
  const secret = issuerToken.value;
  try {
    await issueAndCheck(profile.value, secret);
    if (!frontendConfig?.issuerTokens?.[profile.value]) {
      issuerToken.value = "";
    }
    history.pushState({ page: "blank" }, "", "#blank");
    showBlankPage();
  } catch (error) {
    errorMessage.textContent = error instanceof Error ? error.message : "Неизвестная ошибка";
    errorMessage.hidden = false;
  } finally {
    button.disabled = false;
    button.textContent = "Войти и проверить";
  }
});

window.addEventListener("popstate", () => {
  if (location.hash === "#blank") {
    showBlankPage();
  } else {
    showLoginPage();
  }
});

showProfileDescription();
loadConfig().then(showProfileDescription).catch((error) => {
  errorMessage.textContent = error instanceof Error ? error.message : "Не удалось загрузить конфигурацию.";
  errorMessage.hidden = false;
});
