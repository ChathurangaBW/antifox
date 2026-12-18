// Real backend client. /api/* is proxied to the Go backend (next.config rewrites).
// Returns the domain types in lib/types.ts. Shapes match the backend handlers;
// a few fields the backend serializes differently (e.g. created_at as a unix int)
// are passed through and formatted at the call site.

import i18n from "@/i18n/config";
import { auth, TOKEN_KEY } from "@/lib/auth";
import { MOCK } from "@/lib/mock/enabled";
import { mockHandle } from "@/lib/mock/handler";
import type {
  Task, Stats, Asset, AssetDomainCoverage, Edge, Company, TaskNode, TaskGoalOutcome, Finding, Activity,
  Audit, TrafficResp, TrafficDetail, TrafficExchange, Settings, LLMProfile, LocalGatewayPreset, LLMPoolStatus, Agent, AgentDetail, PromptVar,
  PromptVersion, MCPServer, MCPStatsResp, MCPTool, SkillItem, SkillStatsResp, TokenUsage, TokenTotal, DailyTokenBucket,
  Tool, Conversation, AgentTrigger, ToolUsage,
  InterceptRule, InterceptPending, InterceptApprovalRow,
  SSProject, SSTask, ConvTokenSummary,
  RBACUser, RBACRole, RBACMe, AuditLog, ReportJob, Enrichment, FindingDetailResp, EnrichJob, FindingEvidenceItem, FindingReviewHistory, FindingReviewVerdict,
  ReportSettings, ReportRecord, ReportTemplate,
  KnowledgeDoc, KnowledgeHit, KnowledgeConfig, KnowledgeLog,
  UpdateCheck,
  SecuritySource, SecurityIntelDecision, SecurityIntelIndicator, SecurityPolicyBundle, SecurityPolicyTrust, SecurityTrustManifest, SecurityPolicyActivation, TaxiiCollection, SecurityTimelineSegment, SecurityReleaseGate, TrustedPolicyKey,
  SecurityChangeBody, SecurityChangeRevision, SecurityReviewHandoff, SecurityValidationRun, SecurityOfflineEvidence, ConnectorResult, RuleParseResult, RuleQuarantineRecord, HoneypotAssessment, AssetHoneypotReview, SafetyLabReport,
} from "@/lib/types";

function getToken(): string | null {
  if (typeof window === "undefined") return null;
  return localStorage.getItem(TOKEN_KEY);
}

async function http<T>(path: string, init?: RequestInit): Promise<T> {
  if (MOCK) return mockHandle<T>(init?.method ?? "GET", path, init?.body ?? null);
  const token = getToken();
  const r = await fetch(`/api${path}`, {
    ...init,
    headers: {
      ...(init?.body ? { "Content-Type": "application/json" } : {}),
      ...(token ? { Authorization: `Bearer ${token}` } : {}),
      ...(init?.headers as Record<string, string> | undefined),
    },
  });
  // Backend slide extension: new when active token,Replace Local Storage cookie Source SSE).
  const refreshed = r.headers.get("X-Refresh-Token");
  if (refreshed && typeof window !== "undefined") {
    auth.setToken(refreshed);
  }
  if (r.status === 401) {
    // Authentication request (/auth/login and similar). A 401 is a document error: the caller shows a hint and must not trigger a refresh, otherwise the login-failure message is lost.
    // Other Ends 401 = Session expired, clear token And back to the login page.
    if (!path.startsWith("/auth/") && typeof window !== "undefined") {
      auth.clearToken();
      window.location.href = "/login";
    }
    const msg = await r.json().then((j) => j?.error).catch(() => null);
    throw new Error(msg || i18n.t("common.unauthorized"));
  }
  if (!r.ok) {
    const msg = await r.json().then((j) => j?.error).catch(() => null);
    throw new Error(msg || `${init?.method ?? "GET"} ${path}: ${r.status}`);
  }
  if (r.status === 204) return undefined as T;
  return r.json();
}

// sseUrl builds a URL for Server-Sent Events streams. SSE must NOT go through the
// Next.js dev `/api` rewrite: that proxy buffers the streamed response, so event
// frames never reach the browser (the EventSource opens but receives 0 messages).
// We therefore connect straight to the Go backend, whose CORS is open. Override
// with NEXT_PUBLIC_SSE_BASE; set it to "" to force same-origin (e.g. behind a
// production reverse proxy that flushes SSE correctly).
// Token is appended as ?token= because SSE bypasses the Next.js proxy and the
// browser does not send cookies cross-port.
// mockReport returns a canned Markdown report for the demo.
function mockReport(_task?: string): string {
  return `# AntiFox Penetration Test Report - Acme Corp

## Overview
- Scope:acme.com(Ham www / admin / api / shop / vpn Subdo)
- It was confirmed that:6 Item (high risk) 3 · It's dangerous. 3 · Low risk. 2)
- Engine mode:exploring

## Key findings
1. **[High] Default password for background** admin.acme.com admin/admin123 → We can take over the backstage completely.
2. **[High] SQL Injection** www.acme.com/search?q= → Readable acme_prod The library.
3. **[High] IDOR** api.acme.com/v1/orders?id= → Overstepping access to other people ' s orders (including cell phone numbers)/Address.
4. **[Medium] Reflection type XSS**, **Exposure .git Source**, **Login no speed limit**.

## Recommendations
- Forced redacting backstage + Enable MFA, Ban the default password.
- search Interface parameterized query, output code.
- API Add Object Level Authorization ValidationIDOR), Replace Strong JWT Key.

> (demo)The present report is submitted by mock Data generation, only for interface presentations.`;
}

export function sseUrl(path: string): string {
  const base =
    process.env.NEXT_PUBLIC_SSE_BASE ??
    (typeof window !== "undefined"
      ? `${window.location.protocol}//${window.location.hostname}:8787`
      : "");
  const token = getToken();
  const sep = path.includes("?") ? "&" : "?";
  return token ? `${base}${path}${sep}token=${encodeURIComponent(token)}` : `${base}${path}`;
}

const get = <T>(p: string, signal?: AbortSignal) => http<T>(p, { signal });
const post = <T>(p: string, body?: unknown) => http<T>(p, { method: "POST", body: body ? JSON.stringify(body) : undefined });
const put = <T>(p: string, body?: unknown) => http<T>(p, { method: "PUT", body: body ? JSON.stringify(body) : undefined });
const patch = <T>(p: string, body?: unknown) => http<T>(p, { method: "PATCH", body: body ? JSON.stringify(body) : undefined });
const del = <T>(p: string) => http<T>(p, { method: "DELETE" });

// Go serializes nil slices as JSON null — coerce to [].
const arr = <T>(x: T[] | null | undefined): T[] => x ?? [];
const tq = (task?: string, sep: "?" | "&" = "?") => (task ? `${sep}task=${encodeURIComponent(task)}` : "");

export const api = {
  // Optional intelligence registry. Tokens are write-only; no source pull is
  // enabled by registering a feed.
  securitySources: () =>
    get<{ sources: SecuritySource[] }>("/v1/security/intel/sources").then((r) => arr(r.sources)),
  securityCreateSource: (source: { name: string; source_type: SecuritySource["source_type"]; source_uri: string; collection_id?: string; auth_token: string }) =>
    post<SecuritySource>("/v1/security/intel/sources", source),
  securityDiscoverSource: (id: number) =>
    post<{ collections: TaxiiCollection[] }>(`/v1/security/intel/sources/${id}/discover`).then((r) => arr(r.collections)),
  securitySetSourceCollection: (id: number, collectionId: string) =>
    put<SecuritySource>(`/v1/security/intel/sources/${id}/collection`, { collection_id: collectionId }),
  securitySetSourceEnabled: (id: number, enabled: boolean) =>
    put<SecuritySource>(`/v1/security/intel/sources/${id}/enabled`, { enabled }),
  securitySetSourceInterval: (id: number, pollIntervalSeconds: number) =>
    put<SecuritySource>(`/v1/security/intel/sources/${id}/interval`, { poll_interval_seconds: pollIntervalSeconds }),
  securityRunFeedPass: () =>
    post<{ pulled: number; failed: number }>("/v1/security/intel/scheduler/run"),
  securityReplaceSourceCredential: (id: number, authToken: string) =>
    put<SecuritySource>(`/v1/security/intel/sources/${id}/credential`, { auth_token: authToken }),
  securityPullSource: (id: number) =>
    post<SecurityIntelDecision>(`/v1/security/intel/sources/${id}/pull`),
  securityIntelDecisions: () =>
    get<{ decisions: SecurityIntelDecision[] }>("/v1/security/intel/decisions").then((r) => arr(r.decisions)),
  securityIntelIndicators: (importId: number) =>
    get<{ indicators: SecurityIntelIndicator[]; total: number }>(`/v1/security/intel/indicators?import_id=${importId}`),
  securitySetIndicatorTags: (id: number, tags: string[]) =>
    put<SecurityIntelIndicator>(`/v1/security/intel/indicators/${id}/tags`, { tags }),
  securityImportIntel: (sourceId: number, subject: string) =>
    post<SecurityIntelDecision>("/v1/security/intel/imports", { source_id: sourceId, subject }),
  securityIntelVerdict: (id: number, verdict: "allow" | "deny" | "promote", override = false) =>
    post<SecurityIntelDecision>(`/v1/security/intel/decisions/${id}/verdict`, { verdict, override }),
  securityIntelRollback: (id: number) =>
    post<SecurityIntelDecision>(`/v1/security/intel/decisions/${id}/rollback`),
  securityPolicyBundles: () =>
    get<{ bundles: SecurityPolicyBundle[] }>("/v1/security/policy-bundles").then((r) => arr(r.bundles)),
  securitySubmitPolicyBundle: (bundle: string, signature: string) =>
    post<SecurityPolicyBundle>("/v1/security/policy-bundles", { bundle, signature }),
  securityPolicyKeys: () =>
    get<{ keys: TrustedPolicyKey[] }>("/v1/security/policy-keys").then((r) => arr(r.keys)),
  securityPolicyTrust: (id: number) => get<SecurityPolicyTrust>(`/v1/security/policy-bundles/${id}/trust`),
  securityTrustManifests: () =>
    get<{ manifests: SecurityTrustManifest[] }>("/v1/security/policy-trust/manifests").then((r) => arr(r.manifests)),
  securitySubmitTrustManifest: (manifest: string, signature: string) =>
    post<SecurityTrustManifest>("/v1/security/policy-trust/manifests", { manifest, signature }),
  securityPolicyActivations: () =>
    get<{ activations: SecurityPolicyActivation[] }>("/v1/security/policy-activations").then((r) => arr(r.activations)),
  securityActivatePolicyBundle: (id: number, reason: string) =>
    post<SecurityPolicyActivation>(`/v1/security/policy-bundles/${id}/activate`, { reason }),
  securityRevokePolicyActivation: (id: number, reason: string) =>
    post<SecurityPolicyActivation>(`/v1/security/policy-activations/${id}/revoke`, { reason }),
  securityTimeline: () =>
    get<{ segments: SecurityTimelineSegment[]; verified: boolean }>("/v1/security/timeline"),
  securitySealTimeline: () => post<SecurityTimelineSegment>("/v1/security/timeline/seal"),
  securityReleaseGates: () =>
    get<{ gates: SecurityReleaseGate[] }>("/v1/security/release-gates").then((r) => arr(r.gates)),
  securityEvaluateReleaseGate: (kind: "proposal" | "validation_plan", id: number) =>
    post<SecurityReleaseGate>(kind === "proposal"
      ? `/v1/security/proposals/${id}/gate`
      : `/v1/security/validation/plans/${id}/gate`),
  securityEmergencyStop: (reason: string) =>
    post<{ ok: boolean; revoked: number; disabled_sources: number; paused_tasks: number }>("/v1/security/runtime/emergency-stop", { reason }),
  securityEmergencyStatus: () => get<{ stopped: boolean }>("/v1/security/runtime/emergency-stop"),
  securityEmergencyResume: (reason: string) =>
    post<{ ok: boolean; stopped: boolean }>("/v1/security/runtime/emergency-resume", { reason }),
  securityChangeRevisions: (kind: "proposal" | "validation_plan") =>
    get<{ revisions: SecurityChangeRevision[] }>(kind === "proposal" ? "/v1/security/proposals" : "/v1/security/validation/plans")
      .then((r) => arr(r.revisions)),
  securityCreateRevision: (kind: "proposal" | "validation_plan", body: SecurityChangeBody, previousID?: number) => {
    const base = kind === "proposal" ? "/v1/security/proposals" : "/v1/security/validation/plans";
    return post<SecurityChangeRevision>(previousID ? `${base}/${previousID}/revision` : base, body);
  },
  securityDecideRevision: (kind: "proposal" | "validation_plan", id: number, approve: boolean) => {
    const base = kind === "proposal" ? "/v1/security/proposals" : "/v1/security/validation/plans";
    return post<{ revision: SecurityChangeRevision; vote: { status: string; approvals: number; required: number; mode: string } }>(
      `${base}/${id}/${approve ? "approve" : "reject"}`);
  },
  securityReviewHandoffs: (kind: "proposal" | "validation_plan") =>
    get<{ handoffs: SecurityReviewHandoff[] }>(`/v1/security/review-handoffs?kind=${kind}`)
      .then((r) => arr(r.handoffs)),
  securityRequestReleaseGates: (id: number) =>
    post<SecurityReviewHandoff>(`/v1/security/proposals/${id}/release-request`),
  securityOpenOfflineEvidence: (id: number) =>
    post<SecurityReviewHandoff>(`/v1/security/validation/plans/${id}/evidence`),
  securityExecuteValidation: (id: number) =>
    post<SecurityValidationRun>(`/v1/security/validation/plans/${id}/execute`),
  securityValidationRuns: () =>
    get<{ runs: SecurityValidationRun[] }>("/v1/security/validation/runs").then((r) => arr(r.runs)),
  securityValidationChecks: () =>
    get<{ checks: { id: string; description: string }[] }>("/v1/security/validation/checks").then((r) => arr(r.checks)),
  securityParseEvidence: (content: string) =>
    post<ConnectorResult>("/v1/security/validation/evidence/parse", { content }),
  securityImportOfflineEvidence: (handoffID: number, content: string) =>
    post<SecurityOfflineEvidence>(`/v1/security/validation/evidence/${handoffID}/records`, { content }),
  securityListOfflineEvidence: (handoffID: number) =>
    get<{ evidence: SecurityOfflineEvidence[] }>(`/v1/security/validation/evidence/${handoffID}/records`)
      .then((r) => arr(r.evidence)),
  securityReadOfflineEvidence: (id: number) =>
    get<{ evidence: SecurityOfflineEvidence; result: ConnectorResult }>(`/v1/security/validation/offline-records/${id}`),
  securityParseRules: (content: string) =>
    post<RuleParseResult>("/v1/security/rules/parse", { content }),
  securityQuarantineRules: (content: string) =>
    post<RuleQuarantineRecord>("/v1/security/rules/quarantine", { content }),
  securityRuleQuarantine: () =>
    get<{ rules: RuleQuarantineRecord[] }>("/v1/security/rules/quarantine").then((r) => arr(r.rules)),
  securityAssessHoneypot: (evidence: unknown) =>
    post<HoneypotAssessment>("/v1/security/honeypot/assessment", evidence),
  securityRecordAssetHoneypot: (assetID: number, evidence: unknown) =>
    post<AssetHoneypotReview>(`/v1/security/honeypot/assets/${assetID}/reviews`, evidence),
  securityListAssetHoneypot: (assetID: number) =>
    get<{ reviews: AssetHoneypotReview[] }>(`/v1/security/honeypot/assets/${assetID}/reviews`)
      .then((r) => arr(r.reviews)),
  securityReadAssetHoneypot: (id: number) =>
    get<{ review: AssetHoneypotReview; evidence: unknown }>(`/v1/security/honeypot/reviews/${id}`),
  securityReviewAssetHoneypot: (id: number, status: "confirmed" | "dismissed", reason: string) =>
    post<AssetHoneypotReview>(`/v1/security/honeypot/reviews/${id}/review`, { status, reason }),
  securityRunSafetyLab: () => post<SafetyLabReport>("/v1/security/safety-lab/run"),
  securityAudit: () =>
    get<{ logs: AuditLog[]; total: number }>("/v1/security/audit").then((r) => ({ logs: arr(r.logs), total: r.total ?? 0 })),
  securityAuditExport: () =>
    get<{ logs: AuditLog[]; total: number }>("/v1/security/audit/export").then((r) => ({ logs: arr(r.logs), total: r.total ?? 0 })),
  securityCloseOfflineEvidence: (id: number, reason: string, cancel: boolean) =>
    post<SecurityReviewHandoff>(`/v1/security/validation/evidence/${id}/${cancel ? "cancel" : "close"}`, { reason }),
  // ---- auth ----
  authStatus: () => get<{ initialized: boolean }>("/auth/status"),
  login: (username: string, password: string) =>
    post<{ token: string }>("/auth/login", { username, password }),
  initPassword: (password: string, setupToken: string) =>
    post<{ token: string }>("/auth/init", { password, setup_token: setupToken }),
  changePassword: (oldPassword: string, newPassword: string) =>
    post<{ ok: boolean; token?: string }>("/auth/change-password", { old_password: oldPassword, new_password: newPassword }).then((r) => {
      // It'll be obsolete. token(Including this session; backend to send a new token,Here, replace local storage instantaneously.
      // Avoid the next user request to be posted (other equipment used) token It's still not working.
      if (r.token && typeof window !== "undefined") {
        auth.setToken(r.token);
      }
      return r;
    }),

  // ---- tasks ----
  tasks: (signal?: AbortSignal) => get<{ tasks: Task[]; active: string }>("/tasks", signal).then((r) => ({ tasks: arr(r.tasks), active: r.active ?? "" })),
  createTask: (name: string, description: string, goal: string, llmProfileId?: number, timeoutSeconds?: number, egress?: string) =>
    post<Task>("/tasks", { name, description, goal, llm_profile_id: llmProfileId ?? null, timeout_seconds: timeoutSeconds ?? 0, egress: egress ?? "" }),
  deleteTask: (id: string) => del<{ deleted: number }>(`/tasks/${id}`),
  controlTask: (id: string, action: "pause" | "resume" | "rerun") => post<{ id: string; paused: boolean; status?: string }>(`/tasks/${id}/control`, { action }),
  updateTask: (id: string, body: { name?: string; description?: string; goal?: string; timeout_seconds?: number; llm_profile_id?: number | null; egress?: string }) =>
    patch<{ id: string; ok: boolean }>(`/tasks/${id}`, body),
  setActive: (id: string) => post<{ active: string }>("/active", { id }),
  // ---- stats ----
  stats: (task?: string, signal?: AbortSignal) => get<Stats>(`/stats${tq(task)}`, signal),

  // ---- assets ----
  // Server-side paginated: pass limit/offset, get back the page + full match total.
  assets: (type = "", limit = 50, offset = 0) =>
    get<{ count: number; total: number; assets: Asset[] }>(`/assets?type=${type}&limit=${limit}&offset=${offset}`)
      .then((r) => ({ assets: r?.assets ?? [], total: r?.total ?? r?.count ?? 0 })),
  searchAssets: (dsl: string, type = "", limit = 50, offset = 0) =>
    get<{ count: number; total: number; assets: Asset[] }>(
      `/assets?dsl=${encodeURIComponent(dsl)}${type ? `&type=${encodeURIComponent(type)}` : ""}&limit=${limit}&offset=${offset}`,
    ).then((r) => ({ assets: r?.assets ?? [], total: r?.total ?? r?.count ?? 0 })),
  assetCounts: (task = 0) => get<Record<string, number>>(`/assets/counts${task ? `?task=${task}` : ""}`),
  assetCoverage: (id: number) =>
    get<{ coverage: AssetDomainCoverage[]; domains: string[]; statuses: string[] }>(`/assets/${id}/coverage`),
  setAssetCoverage: (id: number, domain: string, status: string) =>
    put<AssetDomainCoverage>(`/assets/${id}/coverage`, { domain, status }),
  deleteAssets: (ids: number[]) =>
    http<{ deleted: number }>("/assets", { method: "DELETE", body: JSON.stringify({ ids }) }),
  // legacy — kept for task-specific views; hits the same endpoint with task_id filter
  taskAssets: (taskId: string, type = "") =>
    get<{ count: number; assets: Asset[] }>(`/assets?task_id=${taskId}&type=${type}`)
      .then((r) => r?.assets ?? []),

  // ---- companies (Enterprise + Scope of assets; attribution to sole source) ----
  companies: (task = 0) => get<Company[]>(`/companies${task ? `?task=${task}` : ""}`).then(arr),
  createCompany: (name: string, logo: string, scope: string) =>
    post<{ id: number; created: boolean; scope_added?: number; scope_invalid?: number; scope_errors?: string[] }>(
      "/companies",
      { name, logo, scope: scope.trim() ? scope.split("\n").map((s) => s.trim()).filter(Boolean) : [] },
    ),
  addCompanyScope: (id: number, scope: string, reason = "") =>
    post<{ added: number; skipped: number; invalid: number; errors?: string[] }>(
      `/companies/${id}/scope`,
      { scope: scope.trim() ? scope.split("\n").map((s) => s.trim()).filter(Boolean) : [], reason },
    ),
  updateCompanyScope: (id: number, scope: string, reason = "") =>
    post<{ added: number; skipped: number; invalid: number; errors?: string[] }>(
      `/companies/${id}/scope`,
      { scope: scope.trim() ? scope.split("\n").map((s) => s.trim()).filter(Boolean) : [], reason, reset: true },
    ),
  deleteCompany: (id: number, deleteAssets = false) =>
    http<{ deleted: number; assets_deleted: number }>(`/companies/${id}`, {
      method: "DELETE",
      body: JSON.stringify({ delete_assets: deleteAssets }),
    }),

  // ---- exploration (per task) ----
  frontier: (task?: string) => get<TaskNode[]>(`/exploration/frontier${tq(task)}`).then(arr),
  findings: (task?: string) => get<Finding[]>(`/exploration/findings${tq(task)}`).then(arr),
  intents: (task?: string) => get<TaskNode[]>(`/exploration/intents${tq(task)}`).then(arr),
  taskGoals: (task: string) => get<TaskGoalOutcome[]>(`/tasks/${encodeURIComponent(task)}/goals`).then(arr),
  tokenStats: (task?: string) =>
    get<{ workers: TokenUsage[]; total: TokenTotal }>(`/exploration/tokens${tq(task)}`).then((r) => ({
      workers: arr(r.workers),
      total: r.total,
    })),
  tokenDaily: (days = 30) =>
    get<DailyTokenBucket[]>(`/tokens/daily?days=${days}`).then(arr),
  conversationTokens: () =>
    get<ConvTokenSummary[]>("/tokens/conversations").then(arr).catch(() => [] as ConvTokenSummary[]),
  explorationGraph: (task?: string) => get<{ nodes: TaskNode[]; edges: Edge[] }>(`/exploration/graph${tq(task)}`),
  activity: (task?: string, opts?: { intent?: string; since?: number; limit?: number }) => {
    const q = new URLSearchParams();
    if (task) q.set("task", task);
    if (opts?.intent) q.set("intent", opts.intent);
    if (opts?.since) q.set("since", String(opts.since));
    if (opts?.limit) q.set("limit", String(opts.limit));
    return get<{ items: Activity[]; cursor: number }>(`/exploration/activity?${q.toString()}`).then((r) => ({ items: arr(r.items), cursor: r.cursor ?? 0 }));
  },
  activityDetail: (id: number, task?: string) => get<{ detail: string }>(`/exploration/activity/${id}${tq(task)}`),

  // ---- traffic / audit / report / chat ----
  audit: (task?: string) => get<Audit>(`/audit${tq(task)}`),
  traffic: (
    page = 0,
    size = 100,
    host = "",
    method = "",
    q = "",
    task = 0,
    adv?: { path?: string; status?: string; respMin?: number; respMax?: number; body?: string },
  ) =>
    get<TrafficResp>(
      `/traffic?page=${page}&size=${size}` +
        (task ? `&task=${task}` : "") +
        (host ? `&host=${encodeURIComponent(host)}` : "") +
        (method && method !== "all" ? `&method=${encodeURIComponent(method)}` : "") +
        (q ? `&q=${encodeURIComponent(q)}` : "") +
        (adv?.path ? `&path=${encodeURIComponent(adv.path)}` : "") +
        (adv?.status && adv.status !== "all" ? `&status=${adv.status}` : "") +
        (adv?.respMin ? `&resp_min=${adv.respMin}` : "") +
        (adv?.respMax ? `&resp_max=${adv.respMax}` : "") +
        (adv?.body ? `&body=${encodeURIComponent(adv.body)}` : ""),
    ),
  trafficExchange: (id: string) =>
    get<TrafficDetail>(`/traffic/exchange?id=${encodeURIComponent(id)}`),
  // One exchange's metadata by id — for deep-linking from a finding to the exact packet.
  trafficMeta: (id: string) =>
    get<TrafficExchange>(`/traffic/meta?id=${encodeURIComponent(id)}`),

  // ---- app settings (runtime toggles) ----
  settings: () => get<Settings>(`/settings`),
  setSettings: (patch: Partial<Settings>) => put<Settings>(`/settings`, patch),
  // Run a real "test" search with the given (or saved) config to verify it works.
  testWebSearch: (patch: { web_search_backend?: string; web_search_proxy?: string; searxng_url?: string; brave_search_api_key?: string; tavily_search_api_key?: string }) =>
    post<{ ok: boolean; error?: string; count?: number; backend?: string }>(`/settings/web-search/test`, patch),
  // Verify a global egress proxy works + report the egress IP (confirms source IP is hidden).
  testGlobalProxy: (proxy: string) =>
    post<{ ok: boolean; error?: string; egress_ip?: string; latency_ms?: number }>(`/settings/global-proxy/test`, { global_proxy: proxy }),

  // ---- Update One KeyGitHub Release → Verify → Pending → Guard script restarting)----
  updateCheck: (force = false) => get<UpdateCheck>(`/update/check${force ? "?force=1" : ""}`),
  updateApply: () => post<{ ok: boolean; target: string }>(`/update/apply`, {}),
  updateRollback: () => post<{ ok: boolean }>(`/update/rollback`, {}),
  updateStreamUrl: () => sseUrl("/update/stream"),
  report: async (task?: string) => {
    if (MOCK) return mockReport(task);
    const token = getToken();
    const r = await fetch(`/api/report${tq(task)}`, {
      headers: token ? { Authorization: `Bearer ${token}` } : {},
    });
    if (!r.ok) throw new Error(`report: ${r.status}`);
    return r.text();
  },
  // ---- Word (.docx) report: AI narrative + python-docx pipeline ----
  reportGenerate: (
    task?: string,
    opts?: {
      company?: string;
      client?: string;
      title?: string;
      locale?: string;
      findingIds?: string[];
      templateId?: number;
      format?: string; // "" / docx | md
    },
  ) => {
    const qs = new URLSearchParams();
    if (task) qs.set("task", task);
    if (opts?.company) qs.set("company", opts.company);
    if (opts?.client) qs.set("client", opts.client);
    if (opts?.title) qs.set("title", opts.title);
    if (opts?.locale) qs.set("locale", opts.locale);
    if (opts?.findingIds?.length) qs.set("finding_ids", opts.findingIds.join(","));
    if (opts?.templateId) qs.set("template_id", String(opts.templateId));
    if (opts?.format) qs.set("format", opts.format);
    return post<ReportJob>(`/report/generate?${qs.toString()}`, {});
  },
  reportStatus: (task?: string) => get<ReportJob>(`/report/status${tq(task)}`),
  reportDownloadUrl: (task?: string) => `/api/report/download${tq(task)}`,
  // Filling bugs from task session(s)AI Extract description but undefeated confirmation leaks Hole → finding Node)
  extractFindings: (taskId: string) =>
    post<{ extracted: number; created: number }>(`/tasks/${taskId}/extract-findings`, {}),
  // ---- Reporting management (organizational set-up) + List of reports)----
  reportSettings: () => get<ReportSettings>(`/report-settings`),
  saveReportSettings: (patch: Partial<ReportSettings>) => put<ReportSettings>(`/report-settings`, patch),
  reports: () => get<ReportRecord[]>(`/reports`).then(arr),
  reportRecordDownloadUrl: (id: number) => `/api/reports/${id}/download`,
  deleteReport: (id: number) => del<{ ok: boolean }>(`/reports/${id}`),
  // ---- named report templates (reusable cover/org presets) ----
  reportTemplates: () => get<ReportTemplate[]>(`/report-templates`).then(arr),
  createReportTemplate: (body: Partial<ReportTemplate>) => post<ReportTemplate>(`/report-templates`, body),
  updateReportTemplate: (id: number, body: Partial<ReportTemplate>) => put<ReportTemplate>(`/report-templates/${id}`, body),
  deleteReportTemplate: (id: number) => del<{ ok: boolean }>(`/report-templates/${id}`),
  // ---- Knowledge base (two floors) RAG:Global + )----
  knowledgeDocs: (scope = "", task = 0) =>
    get<KnowledgeDoc[]>(`/knowledge?scope=${encodeURIComponent(scope)}&task=${task}`).then(arr),
  knowledgeDoc: (id: number) => get<KnowledgeDoc>(`/knowledge/${id}`),
  createKnowledgeDoc: (body: Partial<KnowledgeDoc>) => post<KnowledgeDoc>(`/knowledge`, body),
  updateKnowledgeDoc: (id: number, body: Partial<KnowledgeDoc>) => put<KnowledgeDoc>(`/knowledge/${id}`, body),
  deleteKnowledgeDoc: (id: number) => del<{ ok: boolean }>(`/knowledge/${id}`),
  knowledgeCategories: (task = 0) => get<string[]>(`/knowledge/categories?task=${task}`).then(arr),
  knowledgeSearch: (query: string, taskId = 0, topK = 5) =>
    post<{ mode: string; hits: KnowledgeHit[] }>(`/knowledge/search`, { query, task_id: taskId, top_k: topK }),
  knowledgeLogs: () => get<KnowledgeLog[]>(`/knowledge/logs`).then(arr),
  knowledgeConfig: () => get<KnowledgeConfig>(`/knowledge/config`),
  saveKnowledgeConfig: (body: Partial<KnowledgeConfig>) => put<{ ok: boolean }>(`/knowledge/config`, body),
  testKnowledgeEmbedder: () => post<{ ok: boolean; dim: number }>(`/knowledge/config/test`, {}),
  reindexKnowledge: () => post<{ ok: boolean; indexed: number }>(`/knowledge/reindex`, {}),
  uploadKnowledgeDoc: async (file: File, scope: string, taskId: number, category: string) => {
    const fd = new FormData();
    fd.append("file", file);
    fd.append("scope", scope);
    fd.append("task_id", String(taskId));
    fd.append("category", category);
    const token = getToken();
    const r = await fetch(`/api/knowledge/upload`, {
      method: "POST",
      body: fd,
      headers: token ? { Authorization: `Bearer ${token}` } : {},
    });
    const body = await r.json().catch(() => ({}));
    if (!r.ok) throw new Error(body?.error || `Upload failed(${r.status})`);
    return body as KnowledgeDoc;
  },
  uploadReportLogo: async (file: File) => {
    const fd = new FormData();
    fd.append("file", file);
    const token = getToken();
    const r = await fetch(`/api/report-assets/logo`, {
      method: "POST",
      body: fd,
      headers: token ? { Authorization: `Bearer ${token}` } : {},
    });
    const body = await r.json().catch(() => ({}));
    if (!r.ok) throw new Error(body?.error || `Upload failed(${r.status})`);
    return body as { logo_path: string; url: string };
  },
  // ---- finding enrichment (Gap management deepening) — keyed by exploration node_id ----
  findingDetail: (nodeId: string) => get<FindingDetailResp>(`/findings/${nodeId}`),
  findingReviews: (nodeId: string, signal?: AbortSignal) => get<FindingReviewHistory>(`/findings/${nodeId}/reviews`, signal),
  recordFindingReview: (nodeId: string, review: { evidence_version: string; verdict: FindingReviewVerdict; note: string }) =>
    post<{ ok: boolean }>(`/findings/${nodeId}/reviews`, review),
  setFindingGroup: (nodeId: string, primary: string) =>
    put<{ primary_node_id: string }>(`/findings/${nodeId}/group`, { primary_node_id: primary }),
  // AI Analysis is async: POST starts (or re-attaches to) the job, GET status polls it.
  // The generation runs server-side on the app ctx, so switching pages can't abort it.
  findingEnrich: (nodeId: string, locale?: string) =>
    post<EnrichJob>(`/findings/${nodeId}/enrich${locale ? `?locale=${encodeURIComponent(locale)}` : ""}`, {}),
  findingEnrichStatus: (nodeId: string) => get<EnrichJob>(`/findings/${nodeId}/enrich/status`),
  // Returns the saved enrichment + `enriching`: true when setting status→confirmed
  // kicked off an automatic background AI Vulcanization (Affection is confirmation.). Poll findingEnrichStatus then.
  findingUpdate: (
    nodeId: string,
    patch: { name?: string; target?: string; severity?: string; status?: string; locale?: string },
  ) => put<{ enrichment: Enrichment; enriching: boolean }>(`/findings/${nodeId}`, patch),
  // ---- Anecdotal evidence cut-off ----
  findingEvidenceList: (nodeId: string) =>
    get<{ items: FindingEvidenceItem[] }>(`/findings/${nodeId}/evidence`).then((r) => r.items ?? []),
  findingEvidenceUpload: async (nodeId: string, file: File, caption = "", stepIndex = 0) => {
    const fd = new FormData();
    fd.append("file", file);
    if (caption) fd.append("caption", caption);
    fd.append("step_index", String(stepIndex));
    const token = getToken();
    const r = await fetch(`/api/findings/${nodeId}/evidence`, {
      method: "POST",
      body: fd,
      headers: token ? { Authorization: `Bearer ${token}` } : {},
    });
    const body = await r.json().catch(() => ({}));
    if (!r.ok) throw new Error(body?.error || `Upload failed(${r.status})`);
    return body as FindingEvidenceItem;
  },
  findingEvidenceUpdate: (nodeId: string, eid: number, patch: { caption: string; step_index: number; sort_order: number }) =>
    put<{ ok: boolean }>(`/findings/${nodeId}/evidence/${eid}`, patch),
  findingEvidenceDelete: (nodeId: string, eid: number) =>
    del<{ deleted: number }>(`/findings/${nodeId}/evidence/${eid}`),
  // ---- Hole↔Flow Link ----
  findingTrafficList: (nodeId: string) =>
    get<{ exchanges: TrafficExchange[] }>(`/findings/${nodeId}/traffic`).then((r) => r.exchanges ?? []),
  findingTrafficLink: (nodeId: string, exchangeIds: string[]) =>
    post<{ ok: boolean; linked: number }>(`/findings/${nodeId}/traffic`, { exchange_ids: exchangeIds }),
  findingTrafficUnlink: (nodeId: string, exchangeId: string) =>
    del<{ ok: boolean }>(`/findings/${nodeId}/traffic/${encodeURIComponent(exchangeId)}`),
  chat: (message: string, task?: string) => post<{ reply: string; mode: string }>(`/chat${tq(task)}`, { message }),
  stopChat: (taskId: string) => post<{ status: string }>(`/tasks/${taskId}/chat/stop`, {}),
  gc: (ttl = 86400) => post<{ removed: number }>(`/gc?ttl=${ttl}`, {}),

  // ---- LLM ----
  getLLM: () => get<{ configured: boolean; provider: string; model: string; base_url: string; proxy?: string; key_set: boolean; rate_per_second?: number; rate_per_minute?: number; context_window_k?: number; reasoning_effort?: string }>("/llm"),
  setLLM: (provider: string, model: string, base_url: string, api_key: string, rate_per_second = 0, rate_per_minute = 0, proxy = "", context_window_k = 0) =>
    post("/llm", { provider, model, base_url, proxy, api_key, rate_per_second, rate_per_minute, context_window_k }),
  testLLM: (
    provider: string,
    model: string,
    base_url: string,
    api_key: string,
    proxy = "",
    reasoning_effort = "",
    profile_id?: number,
  ) =>
    post<{ ok: boolean; error?: string; latency_ms?: number; model?: string }>("/llm/test", {
      provider,
      model,
      base_url,
      proxy,
      api_key,
      reasoning_effort,
      profile_id,
    }),
  llmProfiles: () => get<{ profiles: LLMProfile[] }>("/llm/profiles").then((r) => arr(r.profiles)),
  llmPresets: () => get<{ presets: LocalGatewayPreset[] }>("/llm/presets").then((r) => arr(r.presets)),
  saveLLMProfile: (p: {
    id?: number; // omit/0 = create; set = update that profile
    name: string;
    format: string;
    model: string;
    base_url?: string;
    proxy?: string;
    session_header_key?: string;
    api_key?: string; // blank on update keeps the existing key
    rate_per_second?: number;
    rate_per_minute?: number;
    context_window_k?: number;
    reasoning_effort?: string; // ""|"off"|"low"|"medium"|"high"|"max"
  }) => post<{ id: number }>("/llm/profiles", p),
  deleteLLMProfile: (id: string) => del<{ deleted: number }>(`/llm/profiles/${id}`),
  activateLLMProfile: (id: string) => post<{ ok: boolean }>("/llm/profiles/active", { id: Number(id) }),
  // LLM Rotation(Fragmentation)
  llmPool: () => get<LLMPoolStatus>("/llm/pool"),
  setLLMPool: (enabled: boolean) => post<{ ok: boolean; enabled: boolean }>("/llm/pool", { enabled }),
  resetLLMPool: (profileId?: string) =>
    post<{ ok: boolean }>("/llm/pool/reset", { profile_id: profileId ? Number(profileId) : 0 }),
  setProfilePool: (id: string, priority: number, exclude: boolean) =>
    post<{ ok: boolean }>(`/llm/profiles/${id}/pool`, { priority, exclude }),
  // LLM Role segregation (the roles are mapped to a certain configuration);profile_id="0"=Follow global activation)
  llmRoles: () => get<{ roles: { role: string; profile_id: string }[] }>("/llm/roles").then((r) => arr(r.roles)),
  setLLMRole: (role: string, profileId: string) =>
    post<{ ok: boolean }>("/llm/roles", { role, profile_id: Number(profileId) || 0 }),

  // ---- agents ----
  agents: () => get<{ agents: Agent[] }>("/agents").then((r) => arr(r.agents)),
  getAgent: (key: string) => get<AgentDetail>(`/agents/${key}`),
  createAgent: (key: string, name: string, description = "") =>
    post<Agent>("/agents", { key, name, description }),
  updateAgent: (key: string, name: string, description = "") =>
    patch<{ ok: boolean }>(`/agents/${key}`, { name, description }),
  deleteAgent: (key: string) => del<{ deleted: string }>(`/agents/${key}`),

  // ---- conversations (chat page) ----
  conversations: () => get<{ conversations: Conversation[] }>("/conversations").then((r) => arr(r.conversations)),
  createConversation: (agent_key: string, title = "", llm_profile_id?: number | null, task_id?: number | null) =>
    post<Conversation>("/conversations", { agent_key, title, llm_profile_id: llm_profile_id ?? null, task_id: task_id ?? null }),
  setConversationTask: (id: number, task_id: number | null) =>
    patch<{ ok: boolean }>(`/conversations/${id}/task`, { task_id }),
  renameConversation: (id: number, title: string) => patch<{ ok: boolean }>(`/conversations/${id}`, { title }),
  updateConversationProfile: (id: number, llm_profile_id: number | null) =>
    patch<{ ok: boolean }>(`/conversations/${id}/profile`, { llm_profile_id }),
  deleteConversation: (id: number) => del<{ deleted: number }>(`/conversations/${id}`),
  conversationMessages: (id: number, since = 0) =>
    get<{ items: Activity[]; cursor: number; running: boolean }>(`/conversations/${id}/messages?since=${since}`).then(
      (r) => ({ items: arr(r.items), cursor: r.cursor ?? 0, running: !!r.running }),
    ),
  conversationMsgDetail: (id: number, seq: number) =>
    get<{ detail: string }>(`/conversations/${id}/messages/${seq}`).then((r) => r.detail ?? ""),
  sendConversationMessage: (id: number, message: string) =>
    post<{ status: string }>(`/conversations/${id}/messages`, { message }),
  stopConversation: (id: number) => post<{ status: string }>(`/conversations/${id}/stop`, {}),
  saveAgentPrompt: (key: string, template: string, note = "") => put<{ version: number }>(`/agents/${key}/prompt`, { template, note }),
  resetAgentPrompt: (key: string) => post<{ version: number }>(`/agents/${key}/prompt/reset`, {}),
  // Endnote(Timeout/We're running out of steps. settlement Hint);prompt Empty string=Clear Overwrite, Use Internal Default;
  // max_turns It's not moving. 0=Use internal default wheel
  saveAgentWrapup: (key: string, prompt: string, maxTurns?: number) =>
    put<{ ok: boolean }>(`/agents/${key}/wrapup`, { prompt, max_turns: maxTurns }),
  resetAgentWrapup: (key: string) =>
    post<{ ok: boolean; wrapup_default: string; wrapup_max_turns_default: number }>(`/agents/${key}/wrapup/reset`, {}),
  // Task Level Overtime(Only worker/planner);prompt Empty=Clear, use built-in default
  saveAgentTaskTimeoutWrapup: (key: string, prompt: string, maxTurns?: number) =>
    put<{ ok: boolean }>(`/agents/${key}/wrapup/task-timeout`, { prompt, max_turns: maxTurns }),
  resetAgentTaskTimeoutWrapup: (key: string) =>
    post<{ ok: boolean; task_timeout_wrapup_default: string; task_timeout_wrapup_max_turns_default: number }>(`/agents/${key}/wrapup/task-timeout/reset`, {}),
  // P3 triggers (Custom only agent)
  agentTriggers: (key: string) =>
    get<{ triggers: AgentTrigger[] }>(`/agents/${key}/triggers`).then((r) => arr(r.triggers)),
  createTrigger: (key: string, t: Omit<AgentTrigger, "id" | "agent_key" | "last_fire">) =>
    post<AgentTrigger>(`/agents/${key}/triggers`, t),
  updateTrigger: (id: number, t: Omit<AgentTrigger, "id" | "agent_key" | "last_fire">) =>
    patch<{ ok: boolean }>(`/triggers/${id}`, t),
  deleteTrigger: (id: number) => del<{ deleted: number }>(`/triggers/${id}`),
  saveAgentConfig: (key: string, patch: { max_turns: number; run_seconds?: number; web_search?: boolean; interactive_shell?: boolean; llm_profile_id?: number }) =>
    put<{ ok: boolean }>(`/agents/${key}/config`, patch),
  agentPromptVersions: (key: string) => get<{ versions: PromptVersion[] }>(`/agents/${key}/prompts`).then((r) => arr(r.versions)),
  agentVariables: (key: string) => get<{ variables: PromptVar[] }>(`/agents/${key}/variables`).then((r) => arr(r.variables)),
  previewAgentPrompt: (key: string, template: string, sample?: Record<string, string>) =>
    post<{ rendered: string; error?: string }>(`/agents/${key}/prompt/preview`, { template, sample }),
  getAgentVisibility: (key: string) => get<{ mcp: number[]; skill: string[] }>(`/agents/${key}/visibility`),
  setAgentVisibility: (key: string, mcp: number[], skill: string[]) => put<{ ok: boolean }>(`/agents/${key}/visibility`, { mcp, skill }),

  // ---- tools (Internal Tool Directory) ----
  tools: () => get<{ tools: Tool[] }>("/tools").then((r) => arr(r.tools)),
  toolUsage: () => get<{ tools: ToolUsage[]; basis: string }>("/tools/usage"),
  saveTool: (key: string, patch: Pick<Tool, "description" | "schema" | "agents" | "enabled">) =>
    put<{ ok: boolean }>(`/tools/${key}`, patch),
  resetTool: (key: string) => post<{ ok: boolean }>(`/tools/${key}/reset`, {}),
  // custom tools (Custom Tools)
  createCustomTool: (t: Pick<Tool, "key" | "description" | "schema" | "agents" | "enabled" | "kind" | "exec" | "deferred">) =>
    post<{ key: string }>("/tools/custom", t),
  updateCustomTool: (key: string, t: Pick<Tool, "description" | "schema" | "agents" | "enabled" | "kind" | "exec" | "deferred">) =>
    put<{ ok: boolean }>(`/tools/custom/${key}`, t),
  deleteCustomTool: (key: string) => del<{ deleted: string }>(`/tools/custom/${key}`),
  testCustomTool: (body: { kind: string; exec: Record<string, unknown>; params: Record<string, unknown> }) =>
    post<{ output: string; is_error: boolean }>("/tools/custom/test", body),
  detectPython: () => post<{ python_interpreter: string }>("/settings/python/detect", {}),

  // ---- mcp ----
  mcpServers: () => get<{ servers: MCPServer[] }>("/mcp").then((r) => arr(r.servers)),
  saveMcpServer: (m: Partial<MCPServer>) => post<{ id: number }>("/mcp", m),
  deleteMcpServer: (id: number) => del<{ deleted: number }>(`/mcp/${id}`),
  mcpTools: (id: number) => get<{ tools: MCPTool[] }>(`/mcp/${id}/tools`).then((r) => arr(r.tools)),
  refreshMcpServer: (id: number) => post<{ tools: MCPTool[] }>(`/mcp/${id}/refresh`, {}).then((r) => arr(r.tools)),
  mcpStats: () => get<MCPStatsResp>("/mcp/stats"),
  mcpHealthCheck: (id: number) => post<{ status: string; error?: string }>(`/mcp/${id}/health`, {}),

  // ---- Asset Sync (ScopeSentry Data Sources) ----
  ssStatus: () =>
    get<{ exists: boolean; configured: boolean; enabled: boolean; reachable: boolean; url?: string; tools: string[] }>(
      "/sync/scopesentry/status",
    ),
  ssDatasource: (body: { url?: string; api_key?: string }) =>
    post<{ id: number; enabled: boolean }>("/sync/scopesentry/datasource", body),
  ssProjects: (page = 1, size = 50, search = "") =>
    get<{ projects: SSProject[]; tag: Record<string, number> }>(
      `/sync/scopesentry/projects?page=${page}&size=${size}${search ? `&search=${encodeURIComponent(search)}` : ""}`,
    ).then((r) => ({ projects: arr(r.projects), tag: r.tag ?? {} })),
  ssTasks: (page = 1, size = 50, search = "") =>
    get<{ tasks: SSTask[] }>(
      `/sync/scopesentry/tasks?page=${page}&size=${size}${search ? `&search=${encodeURIComponent(search)}` : ""}`,
    ).then((r) => arr(r.tasks)),
  ssSync: (body: {
    dimension: "project" | "task";
    targets: string[];
    asset_types: string[];
    create_company?: boolean;
    page_size?: number;
  }) =>
    post<{
      synced: Record<string, number>;
      companies: string[] | null;
      warnings: string[] | null;
      errors: string[] | null;
    }>("/sync/scopesentry/sync", body),

  // ---- skills (File System) ----
  skills: () => get<{ skills: SkillItem[] }>("/skills").then((r) => arr(r.skills)),
  // Call statistics (re-use detectability)
  skillStats: () => get<SkillStatsResp>("/skills/stats"),
  createSkill: (s: { name: string; description: string; license?: string; compatibility?: string; mcps?: string[]; instructions?: string }) =>
    post<{ name: string }>("/skills", s),
  // uploadSkill installs a skill from a .zip (multipart). Surfaces the backend
  // error text (e.g. Exists / Missing SKILL.md) so the UI can show a precise message.
  uploadSkill: async (file: File, overwrite = false): Promise<{ name: string; files: number }> => {
    if (MOCK) return { name: file.name.replace(/\.zip$/i, ""), files: 1 };
    const fd = new FormData();
    fd.append("file", file);
    const token = getToken();
    const r = await fetch(`/api/skills/upload${overwrite ? "?overwrite=true" : ""}`, {
      method: "POST",
      body: fd,
      headers: token ? { Authorization: `Bearer ${token}` } : {},
    });
    const body = await r.json().catch(() => ({}));
    if (!r.ok) throw new Error(body?.error || i18n.t("common.uploadFailed", { status: r.status }));
    return body;
  },
  deleteSkill: (name: string) => del<{ deleted: string }>(`/skills/${name}`),
  updateSkillMeta: (name: string, meta: { mcps?: string[]; description?: string; license?: string; compatibility?: string }) =>
    put<{ ok: boolean }>(`/skills/${name}/meta`, meta),
  createSkillDir: (skill: string, path: string) =>
    post<{ dir: string }>(`/skills/${skill}/dirs`, { path }),
  skillFiles: (name: string) => get<{ files: string[] }>(`/skills/${name}/files`).then((r) => r.files),
  readSkillFile: (name: string, file: string) =>
    get<{ content: string; file: string }>(`/skills/${name}/files/${file}`).then((r) => r.content),
  writeSkillFile: (name: string, file: string, content: string) =>
    put<{ ok: boolean }>(`/skills/${name}/files/${file}`, { content }),
  deleteSkillPath: (skill: string, path: string) =>
    del<{ deleted: string }>(`/skills/${skill}/files/${path}`),

  // ---- visibility (MCP resource side) ---- (agent ids are strings per spec)
  resourceVisibility: (kind: string, id: number) => get<{ agents: string[] }>(`/visibility/${kind}/${id}`).then((r) => arr(r.agents)),
  toggleVisibility: (agentId: string, kind: string, resourceId: number, visible: boolean) =>
    post<{ ok: boolean }>("/visibility/toggle", { agent_id: agentId, kind, resource_id: resourceId, visible }),

  // ---- visibility (Skill,By Name) ----
  skillVisibility: (name: string) => get<{ agents: string[] }>(`/visibility/skill/${name}`).then((r) => arr(r.agents)),
  toggleSkillVisibility: (agentId: string, skillName: string, visible: boolean) =>
    post<{ ok: boolean }>("/visibility/skill/toggle", { agent_id: agentId, skill_name: skillName, visible }),

  // ---- intercept rules ----
  interceptRules: () => get<{ rules: InterceptRule[] }>("/intercept/rules").then((r) => arr(r.rules)),
  createInterceptRule: (rule: Omit<InterceptRule, "id" | "created_at" | "updated_at">) =>
    post<InterceptRule>("/intercept/rules", rule),
  updateInterceptRule: (id: number, rule: Omit<InterceptRule, "id" | "created_at" | "updated_at">) =>
    put<InterceptRule>(`/intercept/rules/${id}`, rule),
  deleteInterceptRule: (id: number) => del<{ deleted: number }>(`/intercept/rules/${id}`),
  toggleInterceptRule: (id: number, enabled: boolean) =>
    post<{ ok: boolean; enabled: boolean }>(`/intercept/rules/${id}/toggle`, { enabled }),
  setInterceptRuleExpiry: (id: number, expiresAt: string | null) =>
    put<{ ok: boolean; expires_at?: string }>(`/intercept/rules/${id}/expiry`, { expires_at: expiresAt }),

  // ---- intercept pending (ask) ----
  interceptPending: () => get<{ pending: InterceptPending[] }>("/intercept/pending").then((r) => arr(r.pending)),
  interceptGetOne: (id: number) => get<InterceptPending>(`/intercept/pending/${id}`),
  interceptDecide: (id: number, decision: "allowed" | "denied") =>
    post<{ ok: boolean }>(`/intercept/pending/${id}/decide`, { decision }),
  interceptHistory: () => get<{ items: InterceptApprovalRow[] }>("/intercept/history").then((r) => arr(r.items)),
  interceptTask: (taskId: string) => get<{ items: InterceptApprovalRow[] }>(`/intercept/task/${taskId}`).then((r) => arr(r.items)),

  // ---- intercept tool-config (Global tool intercept range) ----
  interceptGetToolConfig: async (): Promise<{ enabled_tools: string[] }> => {
    if (MOCK) return { enabled_tools: ["bash"] };
    const token = getToken();
    const r = await fetch("/api/intercept/tool-config", {
      headers: token ? { Authorization: `Bearer ${token}` } : {},
    });
    if (!r.ok) throw new Error(await r.text());
    return r.json();
  },
  interceptSetToolConfig: async (enabledTools: string[]): Promise<void> => {
    if (MOCK) return;
    const token = getToken();
    const r = await fetch("/api/intercept/tool-config", {
      method: "PUT",
      headers: {
        "Content-Type": "application/json",
        ...(token ? { Authorization: `Bearer ${token}` } : {}),
      },
      body: JSON.stringify({ enabled_tools: enabledTools }),
    });
    if (!r.ok) throw new Error(await r.text());
  },

  // ---- Platform Permissions RBAC ----
  rbacMe: () => get<RBACMe>("/rbac/me"),
  rbacMetadata: () =>
    get<{ permissions: Record<string, string>; roles: RBACRole[]; scopes: string[] }>("/rbac/metadata"),
  rbacUsers: () => get<{ users: RBACUser[] }>("/rbac/users").then((r) => arr(r.users)),
  rbacCreateUser: (b: { username: string; display_name: string; password: string; enabled?: boolean; role_ids: string[] }) =>
    post<{ user: RBACUser }>("/rbac/users", b),
  rbacUpdateUser: (id: string, b: { display_name?: string; enabled?: boolean; role_ids?: string[]; password?: string }) =>
    put<{ ok: boolean }>(`/rbac/users/${id}`, b),
  rbacDeleteUser: (id: string) => del<{ ok: boolean }>(`/rbac/users/${id}`),
  rbacRoles: () => get<{ roles: RBACRole[] }>("/rbac/roles").then((r) => arr(r.roles)),
  rbacCreateRole: (b: { name: string; description: string; scope: string; permissions: string[] }) =>
    post<{ role: RBACRole }>("/rbac/roles", b),
  rbacUpdateRole: (id: string, b: { name: string; description: string; scope: string; permissions: string[] }) =>
    put<{ role: RBACRole }>(`/rbac/roles/${id}`, b),
  rbacDeleteRole: (id: string) => del<{ ok: boolean }>(`/rbac/roles/${id}`),
  auditLogs: (opts: { category?: string; action?: string; result?: string; actor?: string; limit?: number; offset?: number; through?: number } = {}) => {
    const p = new URLSearchParams();
    if (opts.category) p.set("category", opts.category);
    if (opts.action) p.set("action", opts.action);
    if (opts.result) p.set("result", opts.result);
    if (opts.actor) p.set("actor", opts.actor);
    if (opts.through) p.set("through", String(opts.through));
    p.set("limit", String(opts.limit ?? 50));
    p.set("offset", String(opts.offset ?? 0));
    return get<{ logs: AuditLog[]; total: number }>(`/audit/logs?${p.toString()}`);
  },
};
