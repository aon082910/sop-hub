const loginView = document.getElementById("loginView");
const recordView = document.getElementById("recordView");
const serverUrlInput = document.getElementById("serverUrl");
const emailInput = document.getElementById("email");
const passwordInput = document.getElementById("password");
const codeInput = document.getElementById("code");
const loginStatus = document.getElementById("loginStatus");
const guideTitleInput = document.getElementById("guideTitle");
const toggleBtn = document.getElementById("toggleBtn");
const statusEl = document.getElementById("status");

async function getConfig() {
  return chrome.storage.local.get(["sophubServerUrl", "sophubToken", "sophubWorkspaceId"]);
}

async function refreshUI() {
  const { sophubServerUrl, sophubToken } = await getConfig();
  serverUrlInput.value = sophubServerUrl || "http://localhost:4000";

  if (sophubToken) {
    loginView.style.display = "none";
    recordView.style.display = "block";
    const { recording } = await chrome.runtime.sendMessage({ type: "SOPHUB_GET_STATE" });
    toggleBtn.textContent = recording ? "Stop recording" : "Start recording";
    const { sophubSteps = [] } = await chrome.storage.local.get("sophubSteps");
    statusEl.textContent = `${sophubSteps.length} step(s) captured`;
  } else {
    loginView.style.display = "block";
    recordView.style.display = "none";
  }
}

document.getElementById("loginBtn").addEventListener("click", async () => {
  const serverUrl = serverUrlInput.value.replace(/\/$/, "");
  loginStatus.textContent = "";
  try {
    // Signs in once and gets an extension token (sh_...). It can only upload captures; it is listed
    // in SOP-Hub under Settings > Capture extension sign-ins, where it can be revoked.
    const res = await fetch(`${serverUrl}/auth/extension-token`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      // An account with the second step on sends the code from its authenticator app (or a backup code) too.
      body: JSON.stringify({
        username: emailInput.value,
        password: passwordInput.value,
        code: codeInput.value.trim() || undefined,
        name: "Capture extension",
      }),
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(typeof data.error === "string" ? data.error : "Login failed");
    passwordInput.value = "";
    codeInput.value = "";

    const wsRes = await fetch(`${serverUrl}/workspaces`, { headers: { Authorization: `Bearer ${data.token}` } });
    const wsData = await wsRes.json();

    await chrome.storage.local.set({
      sophubServerUrl: serverUrl,
      sophubToken: data.token,
      sophubWorkspaceId: wsData.workspaces?.[0]?.id,
    });
    await refreshUI();
  } catch (err) {
    loginStatus.textContent = err.message;
  }
});

document.getElementById("logoutBtn").addEventListener("click", async () => {
  const { sophubServerUrl, sophubToken } = await getConfig();
  // Revoke the token on the server too; forget it here even if the server cannot be reached.
  if (sophubServerUrl && sophubToken) {
    await fetch(`${sophubServerUrl}/auth/extension-token`, {
      method: "DELETE",
      headers: { Authorization: `Bearer ${sophubToken}` },
    }).catch(() => undefined);
  }
  await chrome.storage.local.remove(["sophubToken", "sophubWorkspaceId"]);
  await refreshUI();
});

toggleBtn.addEventListener("click", async () => {
  const { recording } = await chrome.runtime.sendMessage({ type: "SOPHUB_GET_STATE" });
  await chrome.runtime.sendMessage({ type: "SOPHUB_SET_RECORDING", recording: !recording });
  await refreshUI();
});

document.getElementById("clearBtn").addEventListener("click", async () => {
  await chrome.storage.local.set({ sophubSteps: [] });
  await refreshUI();
});

document.getElementById("uploadBtn").addEventListener("click", async () => {
  const { sophubServerUrl, sophubToken, sophubWorkspaceId, sophubSteps = [] } = await chrome.storage.local.get([
    "sophubServerUrl",
    "sophubToken",
    "sophubWorkspaceId",
    "sophubSteps",
  ]);
  if (!sophubSteps.length) {
    statusEl.textContent = "Nothing to upload yet.";
    return;
  }
  statusEl.textContent = "Uploading...";
  try {
    const res = await fetch(`${sophubServerUrl}/capture/batch`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Authorization: `Bearer ${sophubToken}` },
      body: JSON.stringify({
        workspaceId: sophubWorkspaceId,
        guideTitle: guideTitleInput.value || "Captured Guide",
        steps: sophubSteps,
      }),
    });
    if (res.status === 401) {
      await chrome.storage.local.remove(["sophubToken", "sophubWorkspaceId"]);
      await refreshUI();
      throw new Error("Signed out (the sign-in was revoked). Log in again; your captured steps are kept.");
    }
    if (!res.ok) throw new Error((await res.json()).error || "Upload failed");
    const data = await res.json();
    await chrome.storage.local.set({ sophubSteps: [] });
    statusEl.textContent = `Uploaded! Open SOP-Hub to edit guide ${data.guideId}.`;
  } catch (err) {
    statusEl.textContent = "Error: " + err.message;
  }
});

refreshUI();
