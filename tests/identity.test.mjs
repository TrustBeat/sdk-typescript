/** EU Digital Identity Verification: session creation, polling and the wait helper. */

import { describe, it, afterEach } from "node:test";
import assert from "node:assert/strict";

import { TrustBeat, NotFoundError, TrustBeatError } from "../dist/index.js";

const CREATED = {
  session_id: "01SES", state: "PENDING", expires_at: "2026-11-28T10:05:00Z",
  qr_code_payload: "openid4vp://?client_id=x509_hash%3Aabc&request_uri=https%3A%2F%2Fapi.trustbeat.eu%2Frequest%2F01SES",
  client_id: "x509_hash:abc", request_uri: "https://api.trustbeat.eu/request/01SES", response_mode: "DIRECT_POST_JWT",
};
const PENDING = { session_id: "01SES", state: "PENDING" };
const COMPLETED = { session_id: "01SES", state: "COMPLETED", result: {
  status: "SUCCESS", claims: { given_name: "Erika", address: { locality: "Berlin" }, nationalities: ["DE"] } } };
const FAILED = { session_id: "01SES", state: "FAILED", result: { status: "FAILURE", reason: "UNTRUSTED_ISSUER" } };

let originalFetch;
let calls;

/** Answers call n with replies[n] (the last one repeats): [status, body]. */
function stub(...replies) {
  originalFetch = globalThis.fetch;
  calls = [];
  globalThis.fetch = async (url, init = {}) => {
    const [status, body] = replies[Math.min(calls.length, replies.length - 1)];
    calls.push({ url: String(url), method: init.method ?? "GET", body: init.body });
    return { ok: status >= 200 && status < 300, status, headers: new Headers(),
             text: async () => JSON.stringify(body) };
  };
}

function restore() {
  if (originalFetch !== undefined) { globalThis.fetch = originalFetch; originalFetch = undefined; }
}

function client() {
  const c = new TrustBeat({ apiKey: "tb_live_test" });
  const sleeps = [];
  c.sleep = async (ms) => { sleeps.push(ms); };
  return { c, sleeps };
}

describe("Identity sessions", () => {
  afterEach(restore);

  it("creates a session sending only the given fields", async () => {
    stub([201, CREATED]);
    const s = await client().c.createIdentitySession(["SD_JWT_VC", "PID_MDOC"]);
    assert.equal(calls[0].method, "POST");
    assert.ok(calls[0].url.endsWith("/v1/identity/sessions"));
    assert.deepEqual(JSON.parse(calls[0].body), { cred_types: ["SD_JWT_VC", "PID_MDOC"] });
    assert.equal(s.id, "01SES");
    assert.equal(s.clientId, "x509_hash:abc");
    assert.equal(s.responseMode, "DIRECT_POST_JWT");
    assert.ok(s.qrCodePayload.startsWith("openid4vp://"));
  });

  it("maps every option to the API's field names", async () => {
    stub([201, CREATED]);
    await client().c.createIdentitySession(["SD_JWT_VC"], {
      claims: ["given_name"], redirectUri: "https://shop.example/done", responseMode: "DIRECT_POST",
      transactionData: [{ type: "payment" }] });
    assert.deepEqual(JSON.parse(calls[0].body), {
      cred_types: ["SD_JWT_VC"], claims: ["given_name"], redirect_uri: "https://shop.example/done",
      response_mode: "DIRECT_POST", transaction_data: [{ type: "payment" }] });
  });

  it("needs a credential type", async () => {
    await assert.rejects(client().c.createIdentitySession([]), /at least one/);
  });

  it("raises invalid_request with its code", async () => {
    stub([400, { error: { code: "invalid_request", message: "unknown claim" } }]);
    await assert.rejects(client().c.createIdentitySession(["SD_JWT_VC"], { claims: ["x-y"] }),
      (e) => e instanceof TrustBeatError && e.status === 400 && e.code === "invalid_request");
  });

  it("returns typed claims of a completed session", async () => {
    stub([200, COMPLETED]);
    const r = await client().c.getIdentitySession("01SES");
    assert.equal(r.verified, true);
    assert.equal(r.finished, true);
    assert.deepEqual(r.claims.address, { locality: "Berlin" });
    assert.deepEqual(r.claims.nationalities, ["DE"]);
  });

  it("returns the reason of a failed session", async () => {
    stub([200, FAILED]);
    const r = await client().c.getIdentitySession("01SES");
    assert.equal(r.verified, false);
    assert.equal(r.finished, true);
    assert.equal(r.reason, "UNTRUSTED_ISSUER");
    assert.equal(r.claims, undefined);
  });

  it("passes the response code URL-encoded", async () => {
    stub([200, COMPLETED]);
    await client().c.getIdentitySession("01 SES", { responseCode: "a+b/c" });
    assert.ok(calls[0].url.endsWith("/v1/identity/sessions/01%20SES?response_code=a%2Bb%2Fc"));
  });

  it("raises response_code_required for a same-device session without the code", async () => {
    stub([403, { error: { code: "response_code_required", message: "pass it" } }]);
    await assert.rejects(client().c.getIdentitySession("01SES"),
      (e) => e instanceof TrustBeatError && e.status === 403 && e.code === "response_code_required");
  });

  it("raises NotFoundError for an unknown session", async () => {
    stub([404, {}]);
    await assert.rejects(client().c.getIdentitySession("nope"), NotFoundError);
  });

  it("waits until the session is finished", async () => {
    stub([200, PENDING], [200, PENDING], [200, COMPLETED]);
    const { c, sleeps } = client();
    const r = await c.identitySessionWait("01SES", { pollIntervalSecs: 1.5 });
    assert.equal(r.verified, true);
    assert.equal(calls.length, 3);
    assert.deepEqual(sleeps, [1500, 1500]);
  });

  it("returns an expired session without waiting", async () => {
    stub([200, { session_id: "01SES", state: "EXPIRED" }]);
    const { c, sleeps } = client();
    const r = await c.identitySessionWait("01SES");
    assert.equal(r.state, "EXPIRED");
    assert.equal(r.verified, false);
    assert.deepEqual(sleeps, []);
  });

  it("times out while still pending", async () => {
    stub([200, PENDING]);
    const { c } = client();
    await assert.rejects(c.identitySessionWait("01SES", { timeoutSecs: 0 }), { name: "TimeoutError" });
  });
});
