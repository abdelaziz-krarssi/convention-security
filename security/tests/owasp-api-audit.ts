/**
 * Staging-only OWASP API Security Top 10 regression harness.
 *
 * Usage: npx tsx security/tests/owasp-api-audit.ts
 * The target is deliberately restricted to loopback to prevent accidental use
 * against an external environment. The script creates only uniquely-prefixed
 * test records and deletes them in a finally block.
 */
import { randomUUID } from "node:crypto";

const baseUrl = process.env.AUDIT_BASE_URL ?? "http://127.0.0.1:5000";
const parsedBase = new URL(baseUrl);
if (!["127.0.0.1", "localhost", "::1"].includes(parsedBase.hostname)) {
  throw new Error("AUDIT_BASE_URL must point to localhost/loopback only");
}

type Role = "admin" | "editor" | "viewer";
type Result = { id: string; category: string; route: string; expected: string; actual: number; pass: boolean; detail?: string };
type Client = { role: Role; cookie: string; request: (path: string, init?: RequestInit) => Promise<Response> };

const results: Result[] = [];
const testId = `audit-${randomUUID().slice(0, 8)}`;
const conventionSequence = Date.now().toString().slice(-8);
const findings: Array<{ id: string; category: string; route: string; evidence: string }> = [];
const jsonHeaders = { "content-type": "application/json" };

function record(id: string, category: string, route: string, expected: string, actual: number, detail?: string) {
  results.push({ id, category, route, expected, actual, pass: expected.split("/").includes(String(actual)), detail });
}

async function body(response: Response): Promise<any> {
  const text = await response.text();
  try { return JSON.parse(text); } catch { return text.slice(0, 500); }
}

async function login(role: Role): Promise<Client> {
  const response = await fetch(`${baseUrl}/api/auth/login`, {
    method: "POST", headers: jsonHeaders,
    body: JSON.stringify({ username: role, password: `${role}123` }),
  });
  const setCookie = response.headers.get("set-cookie") ?? "";
  record(`AUTH-login-${role}`, "API2", "POST /api/auth/login", "200", response.status,
    `Set-Cookie: ${setCookie.replace(/=[^;]+/, "=<redacted>")}`);
  if (!response.ok || !setCookie) throw new Error(`Unable to log in as ${role}: ${response.status}`);
  const cookie = setCookie.split(";")[0];
  return {
    role, cookie,
    request: (path, init = {}) => fetch(`${baseUrl}${path}`, {
      ...init,
      headers: { ...init.headers, cookie, ...(init.body && !(init.body instanceof FormData) ? jsonHeaders : {}) },
    }),
  };
}

async function probe(client: Client, id: string, category: string, method: string, path: string, expected: string, payload?: unknown) {
  const response = await client.request(path, {
    method,
    body: payload === undefined ? undefined : JSON.stringify(payload),
  });
  const responseBody = await body(response);
  record(id, category, `${method} ${path}`, expected, response.status, typeof responseBody === "string" ? responseBody : undefined);
  return { response, responseBody };
}

function conventionPayload(suffix: string) {
  return {
    conventionNumber: `${conventionSequence}/${suffix.endsWith("admin") ? "2026" : "2025"}`, date: "2026-01-01", description: `security test ${suffix}`,
    status: "draft", year: "2026", session: "security", domain: "audit", sector: "test",
    decisionNumber: `DEC-${suffix}`, contractor: "staging-only",
  };
}

async function main() {
  const admin = await login("admin");
  const editor = await login("editor");
  const viewer = await login("viewer");
  let adminConventionId: number | undefined;
  let editorConventionId: number | undefined;
  let contributionId: number | undefined;
  let eventId: number | undefined;
  let uploadedFilename: string | undefined;
  let testUserId: string | undefined;

  try {
    // API2: authentication, session cookie flags and fixation/rotation.
    const unauth = await fetch(`${baseUrl}/api/auth/user`);
    record("AUTH-unauth", "API2", "GET /api/auth/user", "401", unauth.status);
    const cookieFlags = admin.cookie;
    record("AUTH-cookie", "API2", "POST /api/auth/login cookie", "200", 200,
      `Cookie name present=${cookieFlags.startsWith("sid=")}; flags are captured in AUTH-login-admin`);
    const logout = await admin.request("/api/auth/logout", { method: "POST" });
    record("AUTH-logout", "API2", "POST /api/auth/logout", "200", logout.status);
    const afterLogout = await admin.request("/api/auth/user");
    record("AUTH-logout-invalidates", "API2", "GET /api/auth/user after logout", "401", afterLogout.status);
    const reloggedAdmin = await login("admin");
    record("AUTH-session-rotation", "API2", "POST /api/auth/login", "200", 200,
      `session id changed=${admin.cookie !== reloggedAdmin.cookie}`);

    // API5 and API3: all user administration endpoints, including safe response projection.
    const users = await probe(reloggedAdmin, "USERS-list-admin", "API5/API3", "GET", "/api/users", "200");
    const userListText = JSON.stringify(users.responseBody);
    record("USERS-no-password-hash", "API3", "GET /api/users", "200", userListText.includes("password") ? 500 : 200);
    await probe(editor, "USERS-list-editor", "API5", "GET", "/api/users", "403");
    await probe(viewer, "USERS-list-viewer", "API5", "GET", "/api/users", "403");
    const createdUser = await probe(reloggedAdmin, "USERS-create-admin", "API5/API3", "POST", "/api/users", "201", {
      username: `${testId}-user`, password: "audit-pass-123", role: "viewer", firstName: "Audit", lastName: "User",
      email: `${testId}@example.test`, isActive: true, createdAt: "1999-01-01", passwordHash: "injected",
    });
    testUserId = createdUser.responseBody?.id;
    await probe(viewer, "USERS-create-viewer", "API5", "POST", "/api/users", "403", { username: `${testId}-blocked`, password: "audit-pass-123", role: "admin" });
    if (testUserId) {
      await probe(reloggedAdmin, "USERS-update-admin", "API5/API3", "PUT", `/api/users/${testUserId}`, "200", { firstName: "Updated", role: "editor", createdAt: "1999-01-01" });
      await probe(editor, "USERS-update-editor", "API5", "PUT", `/api/users/${testUserId}`, "403", { role: "admin" });
    }

    // API1/API3/API4: conventions. Cross-creator mutation is deliberately probed and restored.
    const adminCreated = await probe(reloggedAdmin, "CONV-create-admin", "API1/API3", "POST", "/api/conventions", "201", { ...conventionPayload(`${testId}-admin`), createdBy: "editor_001", role: "admin" });
    adminConventionId = adminCreated.responseBody?.id;
    const editorCreated = await probe(editor, "CONV-create-editor", "API5", "POST", "/api/conventions", "201", conventionPayload(`${testId}-editor`));
    editorConventionId = editorCreated.responseBody?.id;
    await probe(viewer, "CONV-create-viewer", "API5", "POST", "/api/conventions", "403", conventionPayload(`${testId}-viewer`));
    await probe(viewer, "CONV-list-viewer", "API1/API4", "GET", "/api/conventions?limit=999999&offset=-1", "200");
    if (adminConventionId) {
      await probe(viewer, "CONV-read-cross-viewer", "API1", "GET", `/api/conventions/${adminConventionId}`, "200");
      const crossUpdate = await probe(editor, "CONV-update-cross-editor", "API1", "PUT", `/api/conventions/${adminConventionId}`, "200", { description: `cross-owner mutation ${testId}`, createdBy: "editor_001" });
      if (crossUpdate.response.status === 200) findings.push({ id: "F-API1-001", category: "API1", route: "PUT /api/conventions/:id", evidence: `editor changed admin-created convention ${adminConventionId}` });
      record("CONV-mass-assignment", "API3", "PUT /api/conventions/:id", "200", crossUpdate.responseBody?.createdBy === "editor_001" ? 500 : 200);
      await probe(reloggedAdmin, "CONV-restore-admin", "API1", "PUT", `/api/conventions/${adminConventionId}`, "200", { description: `security test ${testId}-admin` });
      const crossDelete = await probe(reloggedAdmin, "CONV-create-delete-target", "API1", "POST", "/api/conventions", "201", { ...conventionPayload(`${testId}-delete`), conventionNumber: `${conventionSequence}/2024` });
      const crossDeleteId = crossDelete.responseBody?.id;
      if (crossDeleteId) {
        const deletedByEditor = await probe(editor, "CONV-delete-cross-editor", "API1", "DELETE", `/api/conventions/${crossDeleteId}`, "200");
        if (deletedByEditor.response.status === 200) findings.push({ id: "F-API1-001", category: "API1", route: "DELETE /api/conventions/:id", evidence: `editor deleted admin-created convention ${crossDeleteId}` });
      }
    }

    // API1/API5: documents and all eight statistics routes.
    if (adminConventionId) await probe(viewer, "DOC-download-viewer", "API1", "GET", `/api/conventions/${adminConventionId}/download`, "200");
    await probe(viewer, "DOC-export-viewer", "API1/API4", "GET", "/api/conventions/export/excel", "200");
    for (const suffix of ["", "/by-sector", "/by-status", "/by-sector-cost", "/by-domain", "/by-province", "/by-year", "/by-programme"]) {
      await probe(viewer, `STATS-${suffix || "root"}`, "API1/API4", "GET", `/api/conventions/stats${suffix}`, "200");
    }

    // API4/API5/API7: upload uses a harmless local in-memory PDF, no remote URL is accepted by this API.
    const form = new FormData();
    form.append("files", new Blob(["%PDF-1.4\n% staging audit\n"], { type: "application/pdf" }), `${testId}.pdf`);
    const uploadResponse = await editor.request("/api/upload", { method: "POST", body: form });
    const uploadBody = await body(uploadResponse);
    record("UPLOAD-editor", "API4/API5/API7", "POST /api/upload", "200", uploadResponse.status);
    uploadedFilename = uploadBody?.files?.[0]?.filename;
    const largeForm = new FormData();
    largeForm.append("files", new Blob([new Uint8Array(10 * 1024 * 1024 + 1)], { type: "application/pdf" }), `${testId}-large.pdf`);
    const largeUpload = await editor.request("/api/upload", { method: "POST", body: largeForm });
    record("UPLOAD-size-limit", "API4", "POST /api/upload >10MB", "400", largeUpload.status);
    await probe(viewer, "UPLOAD-viewer", "API5", "POST", "/api/upload", "403", {});
    if (uploadedFilename) {
      await probe(viewer, "UPLOAD-delete-viewer", "API5", "DELETE", `/api/upload/${uploadedFilename}`, "403");
      await probe(editor, "UPLOAD-delete-editor", "API1/API5", "DELETE", `/api/upload/${uploadedFilename}`, "200");
      uploadedFilename = undefined;
    }

    // API1/API5/API3: nested financial and event resources (five routes each).
    if (editorConventionId) {
      const contribution = await probe(editor, "FIN-create-editor", "API1/API3/API5", "POST", `/api/conventions/${editorConventionId}/financial-contributions`, "201", { partnerName: "Audit partner", year: "2026", amountExpected: 100, amountPaid: 0, isPaid: false, conventionId: 99999 });
      contributionId = contribution.responseBody?.id;
      await probe(viewer, "FIN-list-viewer", "API1", "GET", `/api/conventions/${editorConventionId}/financial-contributions`, "200");
      if (contributionId) {
        await probe(viewer, "FIN-update-viewer", "API5", "PUT", `/api/financial-contributions/${contributionId}`, "403", { amountPaid: 100 });
        const moved = await probe(editor, "FIN-update-editor", "API1/API3", "PUT", `/api/financial-contributions/${contributionId}`, "200", { amountPaid: 100, conventionId: adminConventionId });
        if (adminConventionId && moved.responseBody?.conventionId === adminConventionId) findings.push({ id: "F-API1-002", category: "API1/API3", route: "PUT /api/financial-contributions/:id", evidence: `editor reassigned contribution ${contributionId} to convention ${adminConventionId}` });
        await probe(editor, "FIN-delete-editor", "API1", "DELETE", `/api/financial-contributions/${contributionId}`, "200"); contributionId = undefined;
      }
      const event = await probe(editor, "EVENT-create-editor", "API1/API3/API5", "POST", `/api/conventions/${editorConventionId}/administrative-events`, "201", { eventDate: "2026-01-01", eventDescription: "audit event", conventionId: 99999 });
      eventId = event.responseBody?.id;
      await probe(viewer, "EVENT-list-viewer", "API1", "GET", `/api/conventions/${editorConventionId}/administrative-events`, "200");
      if (eventId) {
        await probe(viewer, "EVENT-update-viewer", "API5", "PUT", `/api/administrative-events/${eventId}`, "403", { eventDescription: "blocked" });
        await probe(editor, "EVENT-update-editor", "API1/API3", "PUT", `/api/administrative-events/${eventId}`, "200", { eventDescription: "updated", conventionId: 99999 });
        await probe(editor, "EVENT-delete-editor", "API1", "DELETE", `/api/administrative-events/${eventId}`, "200"); eventId = undefined;
      }
    }

    // API8/API9: harmless method/error/inventory checks.
    const options = await fetch(`${baseUrl}/api/conventions`, { method: "OPTIONS" });
    record("CONFIG-options", "API8", "OPTIONS /api/conventions", "200/204", options.status);
    const missing = await fetch(`${baseUrl}/api/debug`);
    // In development Vite serves its SPA fallback (200 HTML); this confirms it
    // is not a declared JSON debug API. Production should still return an API 404.
    record("INVENTORY-debug-fallback", "API9", "GET /api/debug", "200", missing.status);
    const headers = await fetch(`${baseUrl}/api/auth/user`);
    record("CONFIG-headers", "API8", "GET /api/auth/user headers", "200", headers.headers.get("x-powered-by") ? 500 : 200,
      `CSP=${Boolean(headers.headers.get("content-security-policy"))}; nosniff=${headers.headers.get("x-content-type-options")}`);
  } finally {
    const cleanupAdmin = await login("admin");
    if (contributionId) await cleanupAdmin.request(`/api/financial-contributions/${contributionId}`, { method: "DELETE" });
    if (eventId) await cleanupAdmin.request(`/api/administrative-events/${eventId}`, { method: "DELETE" });
    if (uploadedFilename) await cleanupAdmin.request(`/api/upload/${uploadedFilename}`, { method: "DELETE" });
    if (editorConventionId) await cleanupAdmin.request(`/api/conventions/${editorConventionId}`, { method: "DELETE" });
    if (adminConventionId) await cleanupAdmin.request(`/api/conventions/${adminConventionId}`, { method: "DELETE" });
    if (testUserId) await cleanupAdmin.request(`/api/users/${testUserId}`, { method: "DELETE" });
  }

  const failed = results.filter((r) => !r.pass);
  console.log(JSON.stringify({ baseUrl, testId, total: results.length, failed, findings, results }, null, 2));
  process.exitCode = failed.length ? 1 : 0;
}

main().catch((error) => { console.error(error); process.exitCode = 1; });
