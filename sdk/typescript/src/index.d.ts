export type TrustLevel = "untrusted_external" | "internal_trusted" | "privileged_egress";

export const TRUST_UNTRUSTED_EXTERNAL: TrustLevel;
export const TRUST_INTERNAL_TRUSTED: TrustLevel;
export const TRUST_PRIVILEGED_EGRESS: TrustLevel;

export interface SpanContext {
  traceId: string;
  spanId: string;
  principal: string;
  trustLevel: TrustLevel;
  taintInherited: boolean;
  oauthScopes: string[];
}

export function createRootContext(opts?: Partial<SpanContext>): SpanContext;
export function formatTraceParent(sc: SpanContext): string;
export function formatTraceState(sc: SpanContext, secret?: string): string;
export function parseTraceContext(traceParent: string, traceState?: string, secret?: string): SpanContext | null;
export function injectHTTPHeaders(sc: SpanContext, headers?: Record<string, string>, secret?: string): Record<string, string>;
export function extractHTTPHeaders(headers?: Record<string, string | string[] | undefined>, secret?: string): SpanContext | null;
export function injectMCPMeta(sc: SpanContext, meta?: Record<string, unknown>, secret?: string): Record<string, unknown>;
export function extractMCPMeta(meta?: Record<string, unknown>, secret?: string): SpanContext | null;

export interface DFIRClientOptions {
  endpoint?: string;
  authToken?: string;
  serviceName?: string;
  timeoutMs?: number;
  dropOnError?: boolean;
}

export interface DFIRSpanStatus {
  code: number;
  message?: string;
}

export interface DFIRSpanInput {
  traceId: string;
  spanId: string;
  parentSpanId?: string;
  name: string;
  startTimeUnixNano?: bigint | string;
  endTimeUnixNano?: bigint | string;
  attributes?: Record<string, unknown>;
  status?: DFIRSpanStatus;
}

export class DFIRClient {
  droppedEvents: number;
  constructor(opts?: DFIRClientOptions);
  recordSnapshot(snapshot: Record<string, unknown>): Promise<string>;
  recordSpans(spans: DFIRSpanInput[]): Promise<number>;
  recordMemoryWAL(entry: Record<string, unknown>): Promise<{ seq_id: number; wal_hash: string } | null>;
}

export function withDFIRMiddleware<TReq extends Record<string, unknown>, TRes>(
  client: DFIRClient,
  spanCtx: SpanContext,
  fn: (req: TReq) => Promise<TRes>
): (req: TReq) => Promise<{ result: TRes; snapshotRef: string; spanId: string }>;
