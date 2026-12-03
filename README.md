# TrustBeat TypeScript / JavaScript SDK

Qualified electronic timestamps and Merkle anchoring — eIDAS-compliant, over a simple API.

Part of **[TrustBeat](https://trustbeat.eu)** — digital trust infrastructure for the EU.
All SDKs (Python, TypeScript, Java, C#, Go): **[trustbeat.eu/en/sdks](https://trustbeat.eu/en/sdks)**.

## Install

```bash
npm install trustbeat
```

## Quickstart

```typescript
import { TrustBeat } from "trustbeat";

const tb = new TrustBeat({ apiKey: "tb_live_..." });

// Anchor a file (SHA-256 computed locally, file never leaves your machine).
// anchorFileWait() blocks until the proof is ready (next batch, up to 11 min).
const proof = await tb.anchorFileWait("contract.pdf");
console.log(proof.id);          // tracking ID
console.log(proof.anchoredAt);  // ISO 8601 timestamp
console.log(proof.merkleRoot);  // Merkle root of the batch

// Verify locally — no network call
const valid = tb.verify(proof);

// Or anchor a raw SHA-256 hash without blocking, then wait for the proof.
const job = await tb.anchor("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
const waited = await tb.anchorWait(job.id);  // polls up to 11 min

```

## Tamper-Evident Logs (NIS2)

Anchor a log hash together with canonical metadata for NIS2 Article 21 audit trails.
The server seals the metadata into the Merkle leaf, so the proof covers both the log
content and its context.

```typescript
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { TrustBeat } from "trustbeat";

const tb = new TrustBeat({ apiKey: "tb_live_..." });

// Hash the log yourself — content never leaves your machine.
const logHash = createHash("sha256").update(readFileSync("app.log")).digest("hex");

const job = await tb.anchorLog(logHash, {
  logSource: { uri: "/var/log/app.log", name: "Application log" },
  sourceIdentity: { hostname: "web-01", serviceName: "payments" },
  timeEnvelope: { startAt: "2026-04-15T00:00:00Z", endAt: "2026-04-15T23:59:59Z" },
}, { label: "incident-2026-05" });
console.log(job.id, job.combinedHash);

// Wait for the qualified anchor (next batch, up to 11 min).
const proof = await tb.anchorLogWait(job.id);
console.log(proof.verificationStatus); // "VERIFIED"
```

## Signature Preservation

Preserves the electronic signatures of a signed file (PAdES, XAdES, CAdES, ASiC-E, ASiC-S) for 30
years. **The signed file never reaches TrustBeat, and this SDK does not read it:** the
`trustbeat-signature` extractor reads it on your machine and writes a submission JSON (the signatures and the digests that
bind them to the file), which the SDK sends unchanged.

```bash
trustbeat-signature extract contract.pdf --out contract.submission.json
```

```ts
import { readFile, writeFile } from "node:fs/promises";

const submission = await readFile("contract.submission.json", "utf8");

let rec = await tb.preserveSignatures(submission, { clientRef: "contract-17" }); // one preserved file of your Signature Preservation plan
rec = await tb.getSignaturePreservation(rec.id);       // status: pending -> anchored -> preserved
const recs = await tb.listSignaturePreservations({ limit: 50 });

await writeFile("package.zip", await tb.downloadSignaturePreservationPackage(rec.id)); // offline verification

// Years later: the file presented now, extracted again
const now = await readFile("now.submission.json", "utf8");
const report = await tb.verifySignaturePreservation(rec.id, now);
console.log(report.result, report.steps.map((s) => [s.step, s.name, s.result]));
const pdf = await tb.verifySignaturePreservationPdf(rec.id, now);

// Delete a record — final; the id is repeated as a guard, and the account is emailed
await tb.deleteSignaturePreservation(rec.id, rec.id);
```

Verifying later works with the original file only: `trustbeat-signature extract` it again and pass that
submission. A file that does not match is a report with failed steps, not an error. Offline, without
TrustBeat: `trustbeat-signature verify contract.pdf --package package.zip`.

Preserving needs a Signature Preservation subscription (Starter €19 / month for 100 files, Business €299 /
month for 2,000; no free trial). Without one the call fails with HTTP 402 — `QuotaError`, whose message
says `SUBSCRIPTION_REQUIRED` and gives the billing link. Over the monthly allowance the file is still preserved
and billed per file. It does not use Document Anchoring quota, and reading, downloading, verifying and
deleting records never need a plan.

## EU Digital Identity (EUDI Wallet)

Ask the user's EU Digital Identity Wallet for a credential (OpenID4VP 1.0, HAIP): TrustBeat runs the
protocol and checks signature, issuer trust and revocation, and you get verified claims or a failure reason.

> **Pilot.** TrustBeat signs its requests with a development certificate until it holds an EUDI
> relying-party access certificate, so production wallets do not accept them yet. Use it with the EU
> reference wallet and test credentials.

```typescript
// Cross-device: show the link as a QR code, then wait for the wallet (sessions last 5 minutes).
const session = await tb.createIdentitySession(["SD_JWT_VC"], { claims: ["given_name", "family_name", "birthdate"] });
showQr(session.qrCodePayload);
const result = await tb.identitySessionWait(session.id);
if (result.verified) console.log(result.claims?.given_name);
else console.log(result.state, result.reason);   // e.g. FAILED WALLET_ERROR (the user declined)

// Same-device (recommended): open the link on the phone; the wallet returns the user to your page
// with #response_code=… — pass it to read the result.
const s2 = await tb.createIdentitySession(["SD_JWT_VC"], { redirectUri: "https://shop.example/identity/done" });
const r2 = await tb.getIdentitySession(s2.id, { responseCode: codeFromRedirect });
```

Credential types: `SD_JWT_VC` (EUDI PID as SD-JWT VC), `PID_MDOC` (PID as ISO mdoc), `MDL_CBOR`
(mobile driving licence), `JWT_VC`. Claims are typed: `address` is an object, `nationalities` a list.
A completed same-device session read without its response code is an error with code
`response_code_required` (HTTP 403).

## Webhooks

If your account has a webhook secret configured, every delivery is signed with
an `X-TrustBeat-Signature` header. Verify it with the raw request body —
before any JSON parsing:

```ts
import { verifyWebhookSignature } from "trustbeat";

// body must be the raw bytes/string as received (e.g. express.raw())
if (!verifyWebhookSignature(rawBody, signatureHeader, webhookSecret)) {
  throw new Error("Invalid webhook signature");
}
```

Also available as `TrustBeat.verifyWebhookSignature(...)`. Rejects replays
older than 5 minutes by default (`toleranceSecs` option to override).

Portable proof bundles for offline verification: `exportAiDecision(id)`,
`exportVerification(id)`, `exportLog(id)` — each returns raw JSON bundle bytes.

## Batches and rate limits

A batch carries up to **1,000** hashes and is all-or-nothing: if the call fails, none of them
was queued. (API servers deployed before 26 Sep 2026 accept at most 100.)

Anchoring is rate-limited per account (see your plan). A rate-limited request (HTTP 429) is
**retried automatically**, waiting the `Retry-After` the server sends — twice by default.
Retrying is always safe: a refused submission was never queued. When the retries run out you
get the rate-limit error, carrying the wait the server asked for.

```ts
import { TrustBeat, RateLimitError } from "trustbeat";

const tb = new TrustBeat({ apiKey: "tb_live_...", maxRetries: 2 }); // 0 turns retrying off

try {
  const submission = await tb.anchorBatch(hashes);                  // up to 1,000
} catch (err) {
  if (err instanceof RateLimitError) console.log(`still limited; wait ${err.retryAfter} s`);
  else throw err;
}
```

## Requirements

- Node.js 18+ (uses native `fetch` and `crypto`)
- Zero runtime dependencies (stdlib only)

## Documentation

Full API reference and guides at [api.trustbeat.eu/docs](https://api.trustbeat.eu/docs)

## License

MIT — see [LICENSE](LICENSE)


### Merkle algorithm

Every proof declares how it must be folded, in `proof.merkleAlgorithm`:

| Value | Construction |
|---|---|
| `trustbeat-legacy-sha256` | leaf = your hash, parent = `SHA-256(left \|\| right)` |
| `rfc6962-sha256` | leaf = `SHA-256(0x00 \|\| hash)`, parent = `SHA-256(0x01 \|\| left \|\| right)` |

`verifyProof()` dispatches on it for you. A proof with no label was issued before
the field existed and is legacy. An algorithm this SDK version does not implement
throws `UnsupportedAlgorithmError` rather than returning `false` — "cannot check"
is not "invalid".

### Audit event proofs

`verifyAuditEvent()` folds an audit event proof the same way:

```ts
import { IncompleteProofError } from "@trustbeat/sdk";

const proof = await tb.getAuditEventProof(eventId);
try {
  console.log(await tb.verifyAuditEvent(proof));
} catch (e) {
  if (!(e instanceof IncompleteProofError)) throw e;
  // The server predates API 1.46 and sent no merkleRoot, so there is nothing to
  // fold against. The proof is not invalid — verify it server-side instead.
}
```

Treating that error as a failed proof would be wrong: it means "cannot check",
not "tampered".
