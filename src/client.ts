/**
 * TrustBeat HTTP client.
 *
 * Zero runtime dependencies — uses globalThis.fetch (Node 18+ / browser).
 */

import { createHash } from "node:crypto";
import { readFile } from "node:fs/promises";
import { basename } from "node:path";
import {
  TrustBeatError,
  AuthError,
  NotFoundError,
  QuotaError,
  RateLimitError,
} from "./exceptions.js";
import {
  AnchorJob,
  AnchorProof,
  BatchSubmission,
  BatchStatus,
  AiDecisionMetadata,
  AiDecisionJob,
  AiDecisionProof,
  VerificationReport,
  VerificationJob,
  CertificateValidationResult,
  AuditEvent,
  AuditEventProof,
  AuditExportJob,
  LogMetadata,
  LogAnchorJob,
  LogStatus,
  LogAnchorListItem,
  LogProof,
  parseAnchorJob,
  parseProof,
  parseBatchSubmission,
  parseBatchStatus,
  parseAiDecisionJob,
  parseAiDecisionProof,
  parseVerificationReport,
  parseVerificationJob,
  parseCertValidationResult,
  parseAuditEvent,
  parseAuditEventProof,
  parseAuditExportJob,
  parseLogAnchorJob,
  parseLogStatus,
  parseLogAnchorListItem,
  parseLogProof,
  logMetadataToJson,
  looksLikeProof,
  SignaturePreservationRecord,
  SignaturePreservationReport,
  SignaturePreservationDeletion,
  parseSignaturePreservationRecord,
  parseSignaturePreservationReport,
  parseSignaturePreservationDeletion,
  CredentialType,
  IdentitySession,
  IdentitySessionResult,
  parseIdentitySession,
  parseIdentitySessionResult,
} from "./models.js";
import { verifyProof, verifyAuditEventProof } from "./verify.js";
import { verifyWebhookSignature, WebhookVerifyOptions } from "./webhook.js";

// ── Options types ─────────────────────────────────────────────────────────────

export interface TrustBeatOptions {
  /** Your TrustBeat API key (tb_live_... or tb_test_...). */
  apiKey: string;
  /**
   * Base URL of the TrustBeat API.
   * Defaults to "https://api.trustbeat.eu/v1".
   */
  baseUrl?: string;
  /** Request timeout in milliseconds. Defaults to 30 000. */
  timeoutMs?: number;
  /**
   * How many times a rate-limited (HTTP 429) request is retried, waiting the `Retry-After`
   * the server sends (1 s, 2 s, 4 s … if it sends none). `0` disables retrying. Defaults to 2.
   * Only 429 is retried: the API refuses a rate-limited submission before queuing it, so a
   * retry cannot anchor a hash twice.
   */
  maxRetries?: number;
}

/** Most hashes one `anchorBatch` call may carry — the API's limit. */
export const MAX_BATCH_SIZE = 1000;

/** A 429 asking to wait longer than this is thrown at once rather than waited out. */
const MAX_RETRY_WAIT_SECS = 60;

/** The `Retry-After` header in seconds, or undefined when absent or not a number. */
function retryAfterSecs(response: Response): number | undefined {
  const value = response.headers?.get?.("Retry-After");
  if (value === null || value === undefined || value.trim() === "") return undefined;
  const secs = Number(value);
  return Number.isFinite(secs) ? Math.max(0, secs) : undefined;
}

export interface AnchorOptions {
  /** Your own reference ID, stored and echoed back in proof responses. */
  clientRef?: string;
  /** Human-readable description of the content being anchored. */
  description?: string;
}

export interface AnchorWaitOptions {
  /** Maximum seconds to wait for proof. Defaults to 660 (11 min). */
  timeoutSecs?: number;
  /** Polling interval in seconds. Defaults to 15. */
  pollIntervalSecs?: number;
}

export interface IdentitySessionOptions {
  /** Claim names to request instead of the default set; every one must be presented. */
  claims?: string[];
  /**
   * Same-device flow (recommended): your https page the wallet returns the user to, with
   * `#response_code=…` appended. The result is then only released with that code.
   */
  redirectUri?: string;
  /** `DIRECT_POST_JWT` (default, encrypted, HAIP) or `DIRECT_POST`. */
  responseMode?: "DIRECT_POST_JWT" | "DIRECT_POST";
  /** OpenID4VP transaction data the wallet signs into the presentation. */
  transactionData?: Array<Record<string, unknown>>;
}

export interface IdentitySessionWaitOptions {
  /** For a session created with `redirectUri`: the `response_code` from the redirect. */
  responseCode?: string;
  /** Maximum seconds to wait. Defaults to 330 — a session ends by itself after 5 minutes. */
  timeoutSecs?: number;
  /** Polling interval in seconds. Defaults to 2. */
  pollIntervalSecs?: number;
}

// ── Client ────────────────────────────────────────────────────────────────────

export class TrustBeat {
  private readonly apiKey: string;
  private readonly baseUrl: string;
  private readonly timeoutMs: number;
  private readonly maxRetries: number;
  /** How the client waits between 429 retries. Replaced in tests. */
  private sleep: (ms: number) => Promise<void> = (ms) => new Promise((r) => setTimeout(r, ms));

  constructor(options: TrustBeatOptions) {
    if (!options.apiKey) throw new Error("apiKey must not be empty");
    if ((options.maxRetries ?? 0) < 0) throw new Error("maxRetries must not be negative");
    this.apiKey = options.apiKey;
    this.baseUrl = (options.baseUrl ?? "https://api.trustbeat.eu/v1").replace(/\/$/, "");
    this.timeoutMs = options.timeoutMs ?? 30_000;
    this.maxRetries = options.maxRetries ?? 2;
  }

  // ── Low-level HTTP ─────────────────────────────────────────────────────────

  /** One request, retrying HTTP 429 up to `maxRetries` times; any other outcome is returned. */
  private async request<T>(method: string, path: string, body?: unknown): Promise<T> {
    for (let attempt = 0; ; attempt++) {
      try {
        return await this.requestOnce<T>(method, path, body);
      } catch (err) {
        if (!(err instanceof RateLimitError) || attempt >= this.maxRetries) throw err;
        const wait = err.retryAfter ?? 2 ** attempt;
        if (wait > MAX_RETRY_WAIT_SECS) throw err;
        await this.sleep(wait * 1000);
      }
    }
  }

  private async requestOnce<T>(
    method: string,
    path: string,
    body?: unknown
  ): Promise<T> {
    const url = `${this.baseUrl}${path}`;
    const headers: Record<string, string> = {
      Authorization: `Bearer ${this.apiKey}`,
      Accept: "application/json",
    };
    if (body !== undefined) headers["Content-Type"] = "application/json";

    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), this.timeoutMs);

    let response: Response;
    try {
      response = await fetch(url, {
        method,
        headers,
        body: body !== undefined ? JSON.stringify(body) : undefined,
        signal: controller.signal,
      });
    } finally {
      clearTimeout(timer);
    }

    let data: unknown;
    const text = await response.text();
    try {
      data = JSON.parse(text);
    } catch {
      data = { error: { message: text } };
    }

    if (!response.ok) {
      const msg =
        // eslint-disable-next-line @typescript-eslint/no-explicit-any
        (data as any)?.error?.message ?? `HTTP ${response.status}`;
      switch (response.status) {
        case 401: throw new AuthError(msg);
        case 402: throw new QuotaError(msg);
        // eslint-disable-next-line @typescript-eslint/no-explicit-any
        case 404: throw new NotFoundError(msg, (data as any)?.error?.code ?? "NOT_FOUND");
        case 429: throw new RateLimitError(msg, retryAfterSecs(response));
        // eslint-disable-next-line @typescript-eslint/no-explicit-any
        default:  throw new TrustBeatError(msg, response.status, (data as any)?.error?.code);
      }
    }

    return data as T;
  }

  // ── Public API ─────────────────────────────────────────────────────────────

  /**
   * Submit a single SHA-256 hash for anchoring.
   * Returns an AnchorJob; use getProof() or anchorWait() to retrieve the proof.
   */
  async anchor(hash: string, options: AnchorOptions = {}): Promise<AnchorJob> {
    const body: Record<string, unknown> = {
      hash,
      hash_algorithm: "SHA-256",
    };
    if (options.clientRef) body.client_ref = options.clientRef;
    if (options.description) body.description = options.description;

    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    const data = await this.request<any>("POST", "/anchor", body);
    return parseAnchorJob(data);
  }

  /**
   * Submit up to 1,000 SHA-256 hashes in a single batch request.
   * Returns a BatchSubmission with a submission_id grouping all items.
   *
   * The submission is all-or-nothing: if the call fails, none of the hashes was queued.
   * Servers deployed before 2026-09-26 accept at most 100 and answer a larger batch with 400.
   */
  async anchorBatch(hashes: string[], options: AnchorOptions = {}): Promise<BatchSubmission> {
    if (hashes.length === 0) return { submissionId: "", items: [] };
    if (hashes.length > MAX_BATCH_SIZE) {
      throw new Error(`anchorBatch: maximum ${MAX_BATCH_SIZE} hashes per request`);
    }
    const body: Record<string, unknown> = {
      hashes: hashes.map((h) => ({ hash: h, hash_algorithm: "SHA-256" })),
    };
    if (options.clientRef) body.client_ref = options.clientRef;
    if (options.description) body.description = options.description;

    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    const data = await this.request<any>("POST", "/anchor/batch", body);
    return parseBatchSubmission(data);
  }

  /**
   * Return anchored/pending counts for a batch submission.
   */
  async getBatchStatus(submissionId: string): Promise<BatchStatus> {
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    const data = await this.request<any>("GET", `/anchor/batch/${encodeURIComponent(submissionId)}/status`);
    return parseBatchStatus(data);
  }

  /**
   * Return all anchored inclusion proofs for a batch submission.
   */
  async getBatchProofs(submissionId: string): Promise<AnchorProof[]> {
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    const data = await this.request<any>("GET", `/anchor/batch/${encodeURIComponent(submissionId)}/proofs`);
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    return (data.proofs ?? []).map((p: any) => parseProof(p));
  }

  /**
   * Poll until all hashes in a batch submission are anchored, then return all proofs.
   * Accepts either a BatchSubmission object or a raw submission_id string.
   */
  async anchorBatchWait(
    submission: BatchSubmission | string,
    options: AnchorWaitOptions = {},
  ): Promise<AnchorProof[]> {
    const submissionId = typeof submission === "string" ? submission : submission.submissionId;
    const timeoutSecs = options.timeoutSecs ?? 900;
    const pollIntervalSecs = options.pollIntervalSecs ?? 15;
    const deadline = Date.now() + timeoutSecs * 1000;

    while (true) {
      const status = await this.getBatchStatus(submissionId);
      if (status.pending === 0 && status.total > 0) {
        return this.getBatchProofs(submissionId);
      }
      if (Date.now() >= deadline) {
        throw Object.assign(
          new Error(`anchorBatchWait timed out after ${timeoutSecs}s for submission ${submissionId}`),
          { name: "TimeoutError" },
        );
      }
      await new Promise((resolve) => setTimeout(resolve, pollIntervalSecs * 1000));
    }
  }

  /**
   * Retrieve a proof by tracking ID.
   * Returns null if the anchor is still pending (not yet included in a batch).
   */
  async getProof(trackingId: string): Promise<AnchorProof | null> {
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    const data = await this.request<any>("GET", `/anchor/${encodeURIComponent(trackingId)}/proof`);
    if (!looksLikeProof(data)) return null;
    return parseProof(data);
  }

  /**
   * Poll until the proof is ready, then return it.
   * Throws TimeoutError if the proof is not ready within timeoutSecs.
   */
  async anchorWait(
    trackingId: string,
    options: AnchorWaitOptions = {}
  ): Promise<AnchorProof> {
    const timeoutSecs = options.timeoutSecs ?? 660;
    const pollIntervalSecs = options.pollIntervalSecs ?? 15;
    const deadline = Date.now() + timeoutSecs * 1000;

    while (true) {
      const proof = await this.getProof(trackingId);
      if (proof !== null) return proof;
      if (Date.now() >= deadline) {
        throw Object.assign(new Error(`anchorWait timed out after ${timeoutSecs}s`), {
          name: "TimeoutError",
        });
      }
      await new Promise((resolve) =>
        setTimeout(resolve, pollIntervalSecs * 1000)
      );
    }
  }

  /**
   * Verify a proof locally — no network call.
   * Returns true if the Merkle path and root are consistent, false otherwise.
   */
  async verify(proof: AnchorProof): Promise<boolean> {
    return verifyProof(proof);
  }

  /**
   * Verify an audit event's Merkle inclusion proof locally. The audit
   * counterpart of {@link verify}.
   *
   * Throws `IncompleteProofError` if the proof has no `merkleRoot`, which is
   * what a server older than API 1.46 returns. That is "cannot check", not
   * "invalid" — verify server-side, or re-fetch from an upgraded server.
   */
  async verifyAuditEvent(proof: AuditEventProof): Promise<boolean> {
    return verifyAuditEventProof(proof);
  }

  // ── File helpers (Node.js only) ────────────────────────────────────────────

  /**
   * SHA-256 hash of a local file, returned as a lowercase hex string.
   * The file is never uploaded — only the digest is sent to the API.
   * Requires Node.js (uses node:fs/promises + node:crypto).
   */
  static async hashFile(path: string): Promise<string> {
    const buf = await readFile(path);
    return createHash("sha256").update(buf).digest("hex");
  }

  /**
   * Hash a local file with SHA-256 and submit it for anchoring.
   * `description` defaults to the filename if not provided.
   * Requires Node.js.
   */
  async anchorFile(path: string, options: AnchorOptions = {}): Promise<AnchorJob> {
    const hash = await TrustBeat.hashFile(path);
    const desc = options.description ?? basename(path);
    return this.anchor(hash, { ...options, description: desc });
  }

  /**
   * Hash a local file, submit for anchoring, and wait for the proof.
   * Convenience wrapper around anchorFile() + anchorWait().
   * Requires Node.js.
   */
  async anchorFileWait(
    path: string,
    options: AnchorOptions = {},
    waitOptions: AnchorWaitOptions = {},
  ): Promise<AnchorProof> {
    const job = await this.anchorFile(path, options);
    return this.anchorWait(job.id, waitOptions);
  }

  // ── AI Act Audit Anchoring ─────────────────────────────────────────────────

  /**
   * Submit an AI decision for EU AI Act Article 12 anchoring.
   *
   * Privacy-safe: only hashes are sent — raw model inputs and outputs are never uploaded.
   * Returns immediately with a tracking ID. Use getAiDecisionProof() or
   * anchorAiDecisionWait() to retrieve the proof once anchored (~10 minutes).
   */
  async anchorAiDecision(
    inputHash: string,
    outputHash: string,
    metadata: AiDecisionMetadata,
    options: { callbackUrl?: string } = {},
  ): Promise<AiDecisionJob> {
    const body: Record<string, unknown> = {
      input_hash: inputHash,
      output_hash: outputHash,
      metadata: {
        model_id: metadata.modelId,
        system_name: metadata.systemName,
        risk_category: metadata.riskCategory,
        decision_type: metadata.decisionType,
        human_oversight: metadata.humanOversight,
        time_envelope: {
          started_at: metadata.timeEnvelope.startedAt,
          completed_at: metadata.timeEnvelope.completedAt,
        },
        ...(metadata.modelVersion        ? { model_version:         metadata.modelVersion }        : {}),
        ...(metadata.operatorId          ? { operator_id:           metadata.operatorId }          : {}),
        ...(metadata.deploymentEnv       ? { deployment_env:        metadata.deploymentEnv }       : {}),
        ...(metadata.externalRef         ? { external_ref:          metadata.externalRef }         : {}),
        ...(metadata.decisionOutcome     ? { decision_outcome:      metadata.decisionOutcome }     : {}),
        ...(metadata.modelArtifactHash   ? { model_artifact_hash:   metadata.modelArtifactHash }   : {}),
        ...(metadata.dataSubjectCategory ? { data_subject_category: metadata.dataSubjectCategory } : {}),
      },
    };
    if (options.callbackUrl) body.callback_url = options.callbackUrl;
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    const data = await this.request<any>("POST", "/ai/decisions/anchor", body);
    return parseAiDecisionJob(data);
  }

  /**
   * Retrieve the verification result for a previously submitted AI decision.
   * Returns null if the decision is still pending (not yet anchored).
   * Throws NotFoundError if the tracking ID is unknown.
   */
  async getAiDecisionProof(trackingId: string): Promise<AiDecisionProof | null> {
    try {
      // eslint-disable-next-line @typescript-eslint/no-explicit-any
      const data = await this.request<any>("GET", `/ai/decisions/verify/${encodeURIComponent(trackingId)}`);
      // Before anchoring the API returns 200 with verification_status "PENDING"
      // and no proof — treat that as "not ready yet" so pollers keep waiting.
      if (data.verification_status === "PENDING") return null;
      return parseAiDecisionProof(data);
    } catch (err) {
      if (err instanceof NotFoundError && err.code === "NOT_ANCHORED") return null;
      throw err;
    }
  }

  /**
   * Poll until the AI decision proof is ready, then return it.
   * Throws TimeoutError if not ready within timeoutSecs (default 660).
   */
  async anchorAiDecisionWait(
    trackingId: string,
    options: AnchorWaitOptions = {},
  ): Promise<AiDecisionProof> {
    const timeoutSecs = options.timeoutSecs ?? 660;
    const pollIntervalSecs = options.pollIntervalSecs ?? 15;
    const deadline = Date.now() + timeoutSecs * 1000;

    while (true) {
      const proof = await this.getAiDecisionProof(trackingId);
      if (proof !== null) return proof;
      if (Date.now() >= deadline) {
        throw Object.assign(
          new Error(`anchorAiDecisionWait timed out after ${timeoutSecs}s`),
          { name: "TimeoutError" },
        );
      }
      await new Promise((resolve) => setTimeout(resolve, pollIntervalSecs * 1000));
    }
  }

  /**
   * Download a portable AI Act proof bundle (bundle_type "trustbeat.ai.proof").
   * Returns the raw JSON bundle bytes. Throws NotFoundError if the ID is
   * unknown or the decision is not yet anchored.
   */
  async exportAiDecision(trackingId: string): Promise<Uint8Array> {
    const res = await fetch(
      `${this.baseUrl}/ai/decisions/${encodeURIComponent(trackingId)}/export`,
      { headers: { Authorization: `Bearer ${this.apiKey}`, Accept: "application/json" } },
    );
    if (res.status === 404) throw new NotFoundError(`AI decision ${trackingId} not found`);
    if (!res.ok) throw new TrustBeatError(`AI decision export failed: HTTP ${res.status}`, res.status);
    return new Uint8Array(await res.arrayBuffer());
  }

  // ── Signature & certificate verification ──────────────────────────────────

  /**
   * Verify eIDAS electronic signatures on a document.
   *
   * Validates PAdES (PDF), CAdES (CMS), or XAdES (XML) signatures against
   * the EU Trusted List. Returns a full report with per-signature details
   * and a top-level verdict.
   *
   * @param documentBytes - Raw document bytes.
   * @param format - Signature format: "pades" | "cades" | "xades".
   * @param callbackUrl - Optional webhook URL.
   */
  async verifySignature(
    documentBytes: Uint8Array | Buffer,
    format: "pades" | "cades" | "xades",
    options: { callbackUrl?: string } = {},
  ): Promise<VerificationReport> {
    const body: Record<string, unknown> = {
      document_base64: Buffer.from(documentBytes).toString("base64"),
      format,
    };
    if (options.callbackUrl) body.callback_url = options.callbackUrl;
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    const data = await this.request<any>("POST", "/verify/signature", body);
    return parseVerificationReport(data);
  }

  /**
   * Verify eIDAS signatures and anchor the verification event.
   *
   * Returns immediately (202 Accepted) with a tracking ID. The verification
   * event is queued for Merkle batch anchoring. Use getVerification() to
   * retrieve the completed report.
   *
   * @param documentBytes - Raw document bytes.
   * @param format - Signature format: "pades" | "cades" | "xades".
   * @param callbackUrl - Optional webhook URL called when anchoring completes.
   */
  async verifyAndAnchor(
    documentBytes: Uint8Array | Buffer,
    format: "pades" | "cades" | "xades",
    options: { callbackUrl?: string } = {},
  ): Promise<VerificationJob> {
    const body: Record<string, unknown> = {
      document_base64: Buffer.from(documentBytes).toString("base64"),
      format,
    };
    if (options.callbackUrl) body.callback_url = options.callbackUrl;
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    const data = await this.request<any>("POST", "/verify/signature/anchored", body);
    return parseVerificationJob(data);
  }

  /**
   * Retrieve a saved verification report by tracking ID.
   */
  async getVerification(trackingId: string): Promise<VerificationReport> {
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    const data = await this.request<any>("GET", `/verify/${encodeURIComponent(trackingId)}`);
    return parseVerificationReport(data);
  }

  /**
   * Download a portable verification proof bundle
   * (bundle_type "trustbeat.verification.proof"). Returns the raw JSON bundle
   * bytes. Throws NotFoundError if the tracking ID is unknown.
   */
  async exportVerification(trackingId: string): Promise<Uint8Array> {
    const res = await fetch(
      `${this.baseUrl}/verify/${encodeURIComponent(trackingId)}/export`,
      { headers: { Authorization: `Bearer ${this.apiKey}`, Accept: "application/json" } },
    );
    if (res.status === 404) throw new NotFoundError(`Verification ${trackingId} not found`);
    if (!res.ok) throw new TrustBeatError(`Verification export failed: HTTP ${res.status}`, res.status);
    return new Uint8Array(await res.arrayBuffer());
  }

  /**
   * Validate a standalone X.509 certificate against the EU Trusted List.
   *
   * @param certBytes - DER- or PEM-encoded certificate bytes.
   */
  async validateCertificate(certBytes: Uint8Array | Buffer): Promise<CertificateValidationResult> {
    const body = { certificate_base64: Buffer.from(certBytes).toString("base64") };
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    const data = await this.request<any>("POST", "/validate/certificate", body);
    return parseCertValidationResult(data);
  }

  // ── Audit Trail ─────────────────────────────────────────────────────────────

  /**
   * Submit a single audit event for tamper-evident Merkle anchoring.
   * Returns the `eventId` immediately (202 Accepted).
   */
  async submitAuditEvent(params: {
    trailCategory: string;
    actor: string;
    action: string;
    ts: string;
    system?: string;
    subsystem?: string;
    resource?: string;
    subresource?: string;
    metadata?: Record<string, unknown>;
    clientRef1?: string;
    clientRef2?: string;
    clientRef3?: string;
    clientRef4?: string;
    clientRef5?: string;
  }): Promise<string> {
    const body: Record<string, unknown> = {
      trail_category: params.trailCategory,
      actor:          params.actor,
      action:         params.action,
      ts:             params.ts,
    };
    if (params.system)      body.system      = params.system;
    if (params.subsystem)   body.subsystem   = params.subsystem;
    if (params.resource)    body.resource    = params.resource;
    if (params.subresource) body.subresource = params.subresource;
    if (params.metadata)    body.metadata    = params.metadata;
    if (params.clientRef1)  body.client_ref_1 = params.clientRef1;
    if (params.clientRef2)  body.client_ref_2 = params.clientRef2;
    if (params.clientRef3)  body.client_ref_3 = params.clientRef3;
    if (params.clientRef4)  body.client_ref_4 = params.clientRef4;
    if (params.clientRef5)  body.client_ref_5 = params.clientRef5;
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    const data = await this.request<any>("POST", "/audit/events", body);
    return data.event_id as string;
  }

  /**
   * Submit up to 1,000 audit events in a single batch request.
   * Returns the list of `eventId` strings in submission order.
   */
  async submitAuditEvents(events: Array<Record<string, unknown>>): Promise<string[]> {
    // The API decodes the body as a bare JSON array of events — do NOT wrap it
    // in an object.
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    const data = await this.request<any>("POST", "/audit/events/batch", events);
    return (data.event_ids ?? []) as string[];
  }

  /**
   * Fetch the Merkle inclusion proof for an anchored audit event.
   * Returns `null` if the event exists but is not yet anchored.
   */
  async getAuditEventProof(eventId: string): Promise<AuditEventProof | null> {
    try {
      // eslint-disable-next-line @typescript-eslint/no-explicit-any
      const data = await this.request<any>("GET", `/audit/events/${eventId}/proof`);
      if (data.status === "pending") return null;
      return parseAuditEventProof(data);
    } catch (err) {
      if (err instanceof NotFoundError) throw err;
      return null;
    }
  }

  /**
   * Query audit events with optional filters. Returns one page of results.
   */
  async listAuditEvents(params?: {
    trailCategory?: string;
    actor?: string;
    action?: string;
    resource?: string;
    system?: string;
    from?: string;
    to?: string;
    page?: number;
    pageSize?: number;
  }): Promise<AuditEvent[]> {
    const p = params ?? {};
    const qs = new URLSearchParams();
    if (p.trailCategory) qs.set("trail_category", p.trailCategory);
    if (p.actor)         qs.set("actor",          p.actor);
    if (p.action)        qs.set("action",         p.action);
    if (p.resource)      qs.set("resource",       p.resource);
    if (p.system)        qs.set("system",         p.system);
    if (p.from)          qs.set("from",           p.from);
    if (p.to)            qs.set("to",             p.to);
    qs.set("page",      String(p.page     ?? 1));
    qs.set("page_size", String(p.pageSize ?? 25));
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    const data = await this.request<any>("GET", `/audit/events?${qs}`);
    return (data.events ?? []).map(parseAuditEvent);
  }

  /**
   * Export audit events as a court-admissible ZIP and return the raw bytes.
   * Blocks until the export job completes (polls every 3 s, up to 5 min).
   */
  async exportAuditEvents(params: {
    from: string;
    to: string;
    trailCategory?: string;
  }): Promise<Uint8Array> {
    if (!params?.from || !params?.to) {
      throw new TrustBeatError("exportAuditEvents requires both from and to");
    }
    const body: Record<string, string> = { from: params.from, to: params.to };
    if (params.trailCategory) body.trail_category = params.trailCategory;
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    const jobData = await this.request<any>("POST", "/audit/export", body);
    const jobId: string = jobData.job_id;
    const deadline = Date.now() + 300_000;
    while (true) {
      const res = await fetch(`${this.baseUrl}/audit/export/${jobId}`, {
        headers: { Authorization: `Bearer ${this.apiKey}` },
      });
      if (!res.ok) throw new TrustBeatError(`Export poll failed: HTTP ${res.status}`);
      const ct = res.headers.get("content-type") ?? "";
      if (ct.startsWith("application/zip")) {
        return new Uint8Array(await res.arrayBuffer());
      }
      const status = (await res.json() as AuditExportJob);
      if (status.status === "failed") throw new TrustBeatError(status.error ?? "Export failed");
      if (Date.now() > deadline) throw new TrustBeatError(`Export job ${jobId} timed out`);
      await new Promise(r => setTimeout(r, 3000));
    }
  }

  // ── Tamper-Evident Logs (NIS2) ─────────────────────────────────────────────

  /**
   * Submit a log hash for NIS2 Article 21 tamper-evident anchoring. Returns
   * immediately (202) with a tracking ID; the log is anchored in the next batch
   * (~10 min). The server binds `metadata` into the Merkle leaf.
   */
  async anchorLog(
    logHash: string,
    metadata: LogMetadata,
    options: { label?: string } = {},
  ): Promise<LogAnchorJob> {
    const body: Record<string, unknown> = { log_hash: logHash, metadata: logMetadataToJson(metadata) };
    if (options.label !== undefined) body.label = options.label;
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    const data = await this.request<any>("POST", "/logs/anchor", body);
    return parseLogAnchorJob(data);
  }

  /**
   * Fetch the verification result for a log anchor. Returns `null` while the log
   * is still pending (verification_status "PENDING"). Throws NotFoundError if the
   * tracking ID is unknown.
   */
  async getLogProof(trackingId: string): Promise<LogProof | null> {
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    const data = await this.request<any>("GET", `/logs/verify/${encodeURIComponent(trackingId)}`);
    if (data.verification_status === "PENDING") return null;
    return parseLogProof(data);
  }

  /** Get the lightweight status of a log anchor submission (cheap polling). */
  async getLogStatus(trackingId: string): Promise<LogStatus> {
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    const data = await this.request<any>("GET", `/logs/${encodeURIComponent(trackingId)}/status`);
    return parseLogStatus(data);
  }

  /** List recent log anchor submissions, with optional filters. */
  async listLogs(params?: {
    status?: "pending" | "anchored";
    from?: string;
    to?: string;
  }): Promise<LogAnchorListItem[]> {
    const qs = new URLSearchParams();
    if (params?.status) qs.set("status", params.status);
    if (params?.from)   qs.set("from", params.from);
    if (params?.to)     qs.set("to", params.to);
    const suffix = qs.toString() ? `?${qs}` : "";
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    const data = await this.request<any>("GET", `/logs${suffix}`);
    return (data.logs ?? []).map(parseLogAnchorListItem);
  }

  /**
   * Download a portable NIS2 log proof bundle (bundle_type "trustbeat.log.proof").
   * Returns the raw JSON bundle bytes. Throws NotFoundError if unknown/not anchored.
   */
  async exportLog(trackingId: string): Promise<Uint8Array> {
    const res = await fetch(`${this.baseUrl}/logs/${encodeURIComponent(trackingId)}/export`, {
      headers: { Authorization: `Bearer ${this.apiKey}`, Accept: "application/json" },
    });
    if (res.status === 404) throw new NotFoundError(`Log ${trackingId} not found`);
    if (!res.ok) throw new TrustBeatError(`Log export failed: HTTP ${res.status}`, res.status);
    return new Uint8Array(await res.arrayBuffer());
  }

  /**
   * Poll getLogProof() until the log is anchored, then return the proof.
   * Throws TimeoutError if not ready within timeoutSecs (default 660).
   */
  async anchorLogWait(
    trackingId: string,
    options: AnchorWaitOptions = {},
  ): Promise<LogProof> {
    const timeoutSecs = options.timeoutSecs ?? 660;
    const pollIntervalSecs = options.pollIntervalSecs ?? 15;
    const deadline = Date.now() + timeoutSecs * 1000;
    while (true) {
      const proof = await this.getLogProof(trackingId);
      if (proof !== null) return proof;
      if (Date.now() >= deadline) {
        throw Object.assign(
          new Error(`anchorLogWait timed out after ${timeoutSecs}s`),
          { name: "TimeoutError" },
        );
      }
      await new Promise((resolve) => setTimeout(resolve, pollIntervalSecs * 1000));
    }
  }

  // ── Signature Preservation ──

  /**
   * Preserve the signatures of a signed file.
   *
   * `submission` is the JSON that `trustbeat-signature extract <file>` writes — as text or an already
   * parsed object. It holds the signatures and the digests binding them to the file; the signed file
   * itself never reaches TrustBeat, and this SDK does not read signed files. Counts as one preserved
   * file of the account's Signature Preservation plan; without a plan it is a QuotaError (402,
   * SUBSCRIPTION_REQUIRED in its message). A submission the API does not accept is a TrustBeatError (HTTP 400,
   * INVALID_SUBMISSION).
   */
  async preserveSignatures(
    submission: string | Record<string, unknown>,
    options: { clientRef?: string } = {},
  ): Promise<SignaturePreservationRecord> {
    const q = options.clientRef !== undefined ? `?client_ref=${encodeURIComponent(options.clientRef)}` : "";
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    const data = await this.request<any>("POST", `/signature-preservation${q}`, submissionBody(submission));
    return parseSignaturePreservationRecord(data);
  }

  /** One preserved signed file, with its signatures and their EU DSS findings. */
  async getSignaturePreservation(recordId: string): Promise<SignaturePreservationRecord> {
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    const data = await this.request<any>("GET", `/signature-preservation/${encodeURIComponent(recordId)}`);
    return parseSignaturePreservationRecord(data);
  }

  /** The account's preserved signed files, newest first (without their signatures). */
  async listSignaturePreservations(options: { limit?: number } = {}): Promise<SignaturePreservationRecord[]> {
    const q = options.limit !== undefined ? `?limit=${options.limit}` : "";
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    const data = await this.request<any>("GET", `/signature-preservation${q}`);
    return (data.records ?? []).map(parseSignaturePreservationRecord);
  }

  /**
   * The record's package (ZIP) for verification without TrustBeat. Keep it next to the original file;
   * `trustbeat-signature verify <file> --package <zip>` checks both offline.
   */
  async downloadSignaturePreservationPackage(recordId: string): Promise<Uint8Array> {
    return this.requestBinary("GET", `/signature-preservation/${encodeURIComponent(recordId)}/package`);
  }

  /**
   * Delete a record before the end of its preservation period. **Final**: the Preservation Evidence
   * Object, the signatures and the record are removed and its evidence record is no longer served;
   * download the package first if you may need it. The account's email address is notified.
   *
   * @param confirm The record id again — a guard against deleting the wrong record. A mismatch is a
   *   `TrustBeatError` with status 400 and code `CONFIRMATION_REQUIRED`.
   */
  async deleteSignaturePreservation(recordId: string, confirm: string): Promise<SignaturePreservationDeletion> {
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    const data = await this.request<any>("DELETE",
      `/signature-preservation/${encodeURIComponent(recordId)}?confirm=${encodeURIComponent(confirm)}`);
    return parseSignaturePreservationDeletion(data);
  }

  /**
   * Verify a signed file presented now against its record: the eight-step report. `submission` is
   * `trustbeat-signature extract` of the file presented now. A file that does not match gives a
   * report with failed steps, not an error. Does not count against the quota.
   */
  async verifySignaturePreservation(
    recordId: string,
    submission: string | Record<string, unknown>,
  ): Promise<SignaturePreservationReport> {
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    const data = await this.request<any>("POST", `/signature-preservation/${encodeURIComponent(recordId)}/verify`,
      submissionBody(submission));
    return parseSignaturePreservationReport(data);
  }

  /** The same report as {@link verifySignaturePreservation}, as a PDF document. */
  async verifySignaturePreservationPdf(
    recordId: string,
    submission: string | Record<string, unknown>,
  ): Promise<Uint8Array> {
    return this.requestBinary("POST", `/signature-preservation/${encodeURIComponent(recordId)}/verify?format=pdf`,
      submissionBody(submission));
  }

  /** A request whose success body is binary (ZIP, PDF); errors are mapped as in requestOnce. */
  // ── EU Digital Identity Verification (EUDI Wallet) ─────────────────────────

  /**
   * Start an OpenID4VP 1.0 session asking the user's EU Digital Identity Wallet for a credential.
   * `credTypes`: `SD_JWT_VC` (EUDI PID as SD-JWT VC), `PID_MDOC` (PID as ISO mdoc), `MDL_CBOR`
   * (mobile driving licence), `JWT_VC`; with several, the wallet presents any one. An unknown type
   * or claim name is a TrustBeatError (HTTP 400, code `invalid_request`).
   */
  async createIdentitySession(
    credTypes: CredentialType[],
    options: IdentitySessionOptions = {},
  ): Promise<IdentitySession> {
    if (credTypes.length === 0) throw new Error("credTypes must name at least one credential type");
    const body: Record<string, unknown> = { cred_types: credTypes };
    if (options.claims !== undefined) body.claims = options.claims;
    if (options.redirectUri !== undefined) body.redirect_uri = options.redirectUri;
    if (options.responseMode !== undefined) body.response_mode = options.responseMode;
    if (options.transactionData !== undefined) body.transaction_data = options.transactionData;
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    return parseIdentitySession(await this.request<any>("POST", "/identity/sessions", body));
  }

  /**
   * The current state of an identity session, with the verified claims once it is completed.
   * A completed same-device session needs `responseCode` (from the redirect's fragment); without
   * it this is a TrustBeatError with status 403 and code `response_code_required`.
   */
  async getIdentitySession(
    sessionId: string,
    options: { responseCode?: string } = {},
  ): Promise<IdentitySessionResult> {
    const q = options.responseCode !== undefined ? `?response_code=${encodeURIComponent(options.responseCode)}` : "";
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    const data = await this.request<any>("GET", `/identity/sessions/${encodeURIComponent(sessionId)}${q}`);
    return parseIdentitySessionResult(data);
  }

  /**
   * Poll until the session is no longer PENDING, then return it — completed, failed or expired;
   * check `verified`. Meant for the cross-device (QR) flow; for same-device read the result on your
   * redirect page with the `response_code` instead. Throws a TimeoutError if still pending.
   */
  async identitySessionWait(
    sessionId: string,
    options: IdentitySessionWaitOptions = {},
  ): Promise<IdentitySessionResult> {
    const timeoutSecs = options.timeoutSecs ?? 330;
    const pollIntervalSecs = options.pollIntervalSecs ?? 2;
    const deadline = Date.now() + timeoutSecs * 1000;
    while (true) {
      const result = await this.getIdentitySession(sessionId, { responseCode: options.responseCode });
      if (result.finished) return result;
      const remaining = deadline - Date.now();
      if (remaining <= 0) {
        throw Object.assign(new Error(`identitySessionWait timed out after ${timeoutSecs}s`), {
          name: "TimeoutError",
        });
      }
      await this.sleep(Math.min(pollIntervalSecs * 1000, remaining));
    }
  }

  private async requestBinary(method: string, path: string, body?: unknown): Promise<Uint8Array> {
    const headers: Record<string, string> = { Authorization: `Bearer ${this.apiKey}` };
    if (body !== undefined) headers["Content-Type"] = "application/json";
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), this.timeoutMs);
    let res: Response;
    try {
      res = await fetch(`${this.baseUrl}${path}`, {
        method, headers, body: body !== undefined ? JSON.stringify(body) : undefined, signal: controller.signal,
      });
    } finally {
      clearTimeout(timer);
    }
    if (!res.ok) {
      let msg = `HTTP ${res.status}`;
      let code: string | undefined;
      try {
        const e = JSON.parse(await res.text())?.error;
        msg = e?.message ?? msg;
        code = e?.code;
      } catch { /* not JSON */ }
      switch (res.status) {
        case 401: throw new AuthError(msg);
        case 402: throw new QuotaError(msg);
        case 404: throw new NotFoundError(msg, code ?? "NOT_FOUND");
        case 429: throw new RateLimitError(msg, retryAfterSecs(res));
        default:  throw new TrustBeatError(msg, res.status, code);
      }
    }
    return new Uint8Array(await res.arrayBuffer());
  }

  // ── Webhooks ───────────────────────────────────────────────────────────────

  /**
   * Verify the `X-TrustBeat-Signature` header of a webhook delivery.
   *
   * Pass the **raw request body** exactly as received. Returns `true` if the
   * signature is valid and the timestamp is within tolerance. See
   * {@link verifyWebhookSignature} for details.
   */
  static verifyWebhookSignature(
    payload: Uint8Array | string,
    signatureHeader: string,
    secret: string,
    options: WebhookVerifyOptions = {},
  ): boolean {
    return verifyWebhookSignature(payload, signatureHeader, secret, options);
  }

}

/** The extractor's submission as an object; text is parsed, nothing is changed. */
function submissionBody(submission: string | Record<string, unknown>): Record<string, unknown> {
  const parsed = typeof submission === "string" ? JSON.parse(submission) : submission;
  if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new Error("a submission is a JSON object, as written by `trustbeat-signature extract`");
  }
  return parsed as Record<string, unknown>;
}

