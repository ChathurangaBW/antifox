"use client";

import * as React from "react";
import Image from "next/image";

import { CameraIcon, CheckIcon, ChevronDownIcon, CopyIcon, ExternalLinkIcon, ImagePlusIcon, Link2Icon, Loader2Icon, PencilIcon, ShieldAlertIcon, ShieldCheckIcon, ShieldQuestionIcon, ShieldXIcon, SparklesIcon, Trash2Icon, XIcon } from "lucide-react";
import { useTranslation } from "react-i18next";
import { toast } from "sonner";

import { PacketShotModal } from "@/components/packet-shot-modal";
import { FindingReviews } from "@/components/finding-reviews";
import { FindingGroup } from "@/components/finding-group";
import { StatusBadge } from "@/components/status-badge";
import { Button } from "@/components/ui/button";
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuRadioGroup,
  DropdownMenuRadioItem,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";
import { Input } from "@/components/ui/input";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { api } from "@/lib/api";
import type { Enrichment, Finding, FindingEvidenceItem, FindingStatus, Reproduction, TrafficExchange } from "@/lib/types";
import { stableEntries } from "@/lib/stable-keys";
import { cn } from "@/lib/utils";

const STATUSES: FindingStatus[] = ["open", "confirmed", "fixed", "false_positive", "ignored"];
const SEVERITIES = ["critical", "high", "medium", "low"];

// openPacket opens the exact recorded packet in the Traffic page in a NEW TAB (so the
// finding stays open for side-by-side screenshotting).
function statusTone(status: number): string {
  if (status >= 500) return "text-red-500";
  if (status >= 400) return "text-amber-500";
  if (status >= 300) return "text-blue-500";
  return "text-emerald-500";
}

function openPacket(exchangeId: string) {
  window.open(`/function/traffic?exchange=${encodeURIComponent(exchangeId)}`, "_blank", "noopener");
}

// FindingDetail is the shared rich body for a finding — used by both the global
// findings page and the task-detail findings tab. It lazy-loads the enrichment,
// offers "AI Analysis", editable name/target/severity/status, and renders the
// structured sections (description / risk / remediation / evidence).
export function FindingDetail({ finding, onChanged }: { finding: Finding; onChanged?: () => void }) {
  const { t, i18n } = useTranslation();
  const nodeId = [finding.node_id, finding.id].find(Boolean) ?? "";
  const [enr, setEnr] = React.useState<Enrichment | null>(null);
  const [repro, setRepro] = React.useState<Reproduction | null>(null);
  const [analyzing, setAnalyzing] = React.useState(false);
  const [editing, setEditing] = React.useState(false);
  const [form, setForm] = React.useState({ name: "", target: "", severity: "", status: "open" });
  const descriptionParagraphs: string[] = [];
  if (enr?.description?.length) descriptionParagraphs.push(...enr.description);
  else if (finding.summary) descriptionParagraphs.push(finding.summary);
  let analyzeLabel = t("findings.aiAnalyze");
  if (analyzing) analyzeLabel = t("findings.analyzing");
  else if (enr) analyzeLabel = t("findings.reanalyze");

  // Load persisted enrichment; also detect an in-flight AI-Analysis job so returning to
  // this finding mid-analysis resumes the spinner (the job runs server-side and is
  // never lost to a page switch).
  React.useEffect(() => {
    let alive = true;
    api
      .findingDetail(nodeId)
      .then((r) => {
        if (!alive) return;
        setEnr(r.enrichment);
        setRepro(r.reproduction ?? null);
      })
      .catch((e) => { if (alive) toast.error((e as Error).message, { id: `finding-detail-${nodeId}` }); });
    api
      .findingEnrichStatus(nodeId)
      .then((j) => {
        if (alive && j.status === "analyzing") setAnalyzing(true);
      })
      .catch((e) => { if (alive) toast.error((e as Error).message, { id: `finding-enrichment-${nodeId}` }); });
    return () => {
      alive = false;
    };
  }, [nodeId]);

  // While a job is analyzing, poll status until it terminates. Runs whether the job
  // was started here (button) or detected on mount (resume). The generation can take
  // minutes for stored findings; polling keeps the UI honest without holding a request.
  React.useEffect(() => {
    if (!analyzing) return;
    let alive = true;
    const iv = setInterval(() => {
      api
        .findingEnrichStatus(nodeId)
        .then((j) => {
          if (!alive) return;
          if (j.status === "done") {
            if (j.enrichment) setEnr(j.enrichment);
            setAnalyzing(false);
            toast.success(t("findings.analyzeDone"));
            onChanged?.();
          } else if (j.status === "failed") {
            setAnalyzing(false);
            toast.error(t("findings.analyzeFailed", { msg: j.error || "" }));
          } else if (j.status === "idle") {
            setAnalyzing(false); // job dropped (e.g. server restart) — stop the spinner
          }
        })
        .catch((e) => { if (alive) toast.error((e as Error).message, { id: `finding-enrichment-${nodeId}` }); });
    }, 3000);
    return () => {
      alive = false;
      clearInterval(iv);
    };
  }, [analyzing, nodeId, t, onChanged]);

  const name = enr?.name || finding.enr_name || finding.vulnclass;
  const target = enr?.target || finding.enr_target || "";
  const severity = enr?.severity || finding.severity;
  const status = (enr?.status || finding.status || "open") as FindingStatus;

  // Kick off async AI Analysis. Returns immediately; the polling effect (driven by the
  // analyzing flag) picks up the result — so switching pages can't abort it.
  function analyze() {
    setAnalyzing(true);
    api.findingEnrich(nodeId, i18n.language).catch((err) => {
      setAnalyzing(false);
      toast.error(t("findings.analyzeFailed", { msg: (err as Error).message }));
    });
  }

  function startEdit() {
    setForm({ name, target, severity, status });
    setEditing(true);
  }
  function save() {
    persist(form);
    setEditing(false);
  }

  // persist writes the triage fields and, when confirming an un-enriched finding,
  // seamlessly picks up the auto-started Vulcanization (Affection is confirmation.): the server kicks the job,
  // we flip on the analyzing spinner and the existing poll streams in the result.
  function persist(patch: { name: string; target: string; severity: string; status: string }) {
    api
      .findingUpdate(nodeId, { ...patch, locale: i18n.language })
      .then((r) => {
        setEnr(r.enrichment);
        toast.success(t("findings.saved"));
        if (r.enriching) {
          setAnalyzing(true);
          toast.info(t("findings.autoEnriching"));
        }
        onChanged?.();
      })
      .catch((err) => toast.error((err as Error).message));
  }

  // setStatus flips just the status from the header pill (no edit mode) — the common
  // "triage → Confirmed" action; confirming auto-enriches via persist().
  function setStatus(next: string) {
    if (next === status) return;
    persist({ name, target, severity, status: next });
  }

  // copyReport assembles a plain-markdown version of the whole finding (Name/Severity/
  // Objective/CVSS + Description/Risk/Rehabilitation + Structured recurrence) to the clipboard — the Copy button, for
  // pasting a single vuln into tickets/chat without exporting a full report.
  function copyReport() {
    const L: string[] = [`# ${name}`];
    const meta = [`${t("findings.colSeverity")}:${t(`status.severity.${severity}`)}`];
    if (target) meta.push(`${t("findings.colTarget")}:${target}`);
    if (enr && enr.cvss_score > 0) meta.push(`CVSS ${enr.cvss_score.toFixed(1)}${enr.cvss_vector ? ` ${enr.cvss_vector}` : ""}`);
    L.push(meta.join("　·　"));
    const desc: string[] = [];
    if (enr?.description?.length) desc.push(...enr.description);
    else if (finding.summary) desc.push(finding.summary);
    if (desc.length) L.push(`\n## ${t("findings.descLabel")}`, ...desc);
    if (enr?.risk_analysis?.length) L.push(`\n## ${t("findings.riskAnalysis")}`, ...enr.risk_analysis.map((r, i) => `${i + 1}. ${r}`));
    if (enr?.remediation?.length) L.push(`\n## ${t("findings.remediation")}`, ...enr.remediation.map((r, i) => `${i + 1}. ${r}`));
    if (repro?.entry_point || (repro?.steps?.length ?? 0) > 0) {
      L.push(`\n## ${t("findings.testProcess")}`);
      if (repro?.entry_point) L.push(`${t("findings.reproEntry")}:${repro.entry_point}`);
      (repro?.steps ?? []).forEach((st, i) => {
        const d = [st.expected, st.proves].filter(Boolean).join(" | ");
        L.push(`\n${t("findings.reproStep")} ${i + 1}${d ? ` — ${d}` : ""}`);
        if (st.request?.trim()) L.push(st.request.trim());
        if (st.response?.trim()) L.push(`${t("findings.reproResponse")}:\n${st.response.trim()}`);
      });
    }
    navigator.clipboard.writeText(L.join("\n")).then(
      () => toast.success(t("findings.copied")),
      () => toast.error(t("findings.copyFailed")),
    );
  }

  return (
    <div className="min-w-0 space-y-3 px-2 py-2">
      {/* ── header: name + badges + actions ── */}
      {editing ? (
        <div className="flex flex-col gap-2 rounded-md border bg-background p-3">
          <Input value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })} placeholder={t("findings.colName")} />
          <div className="flex flex-wrap gap-2">
            <Input
              value={form.target}
              onChange={(e) => setForm({ ...form, target: e.target.value })}
              placeholder={t("findings.colTarget")}
              className="w-56"
            />
            <Select value={form.severity} onValueChange={(v) => setForm({ ...form, severity: v })}>
              <SelectTrigger size="sm" className="w-28">
                <SelectValue placeholder={t("findings.colSeverity")} />
              </SelectTrigger>
              <SelectContent>
                {SEVERITIES.map((s) => (
                  <SelectItem key={s} value={s}>
                    {t(`status.severity.${s}`)}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
            <Select value={form.status} onValueChange={(v) => setForm({ ...form, status: v })}>
              <SelectTrigger size="sm" className="w-32">
                <SelectValue placeholder={t("findings.statusLabel")} />
              </SelectTrigger>
              <SelectContent>
                {STATUSES.map((s) => (
                  <SelectItem key={s} value={s}>
                    {t(`status.findingStatus.${s}`)}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
            <Button size="sm" onClick={save}>
              <CheckIcon /> {t("common.save")}
            </Button>
            <Button size="sm" variant="outline" onClick={() => setEditing(false)}>
              <XIcon /> {t("common.cancel")}
            </Button>
          </div>
        </div>
      ) : (
        <div className="flex flex-col gap-2">
          {/* row 1: name + severity + interactive status pill + actions */}
          <div className="flex items-center gap-2.5">
            <span className="min-w-0 flex-1 truncate text-base font-semibold tracking-tight" title={name}>
              {name}
            </span>
            <StatusBadge domain="severity" value={severity} dot />
            {/* Pull in status. pill:Direct Status Change/Confirm, no editing; select"Confirmed"Initiating automatic eutrophication of backstage */}
            <DropdownMenu>
              <DropdownMenuTrigger asChild>
                <button
                  type="button"
                  className="inline-flex shrink-0 items-center gap-0.5 rounded-md outline-none focus-visible:ring-2 focus-visible:ring-ring/50"
                  title={t("findings.statusLabel")}
                >
                  <StatusBadge domain="findingStatus" value={status} dot className="cursor-pointer transition hover:brightness-95" />
                  <ChevronDownIcon className="size-3.5 text-muted-foreground" />
                </button>
              </DropdownMenuTrigger>
              <DropdownMenuContent align="end" className="min-w-[8.5rem]">
                <DropdownMenuRadioGroup value={status} onValueChange={setStatus}>
                  {STATUSES.map((sv) => (
                    <DropdownMenuRadioItem key={sv} value={sv} className="gap-2">
                      <StatusBadge domain="findingStatus" value={sv} dot />
                    </DropdownMenuRadioItem>
                  ))}
                </DropdownMenuRadioGroup>
              </DropdownMenuContent>
            </DropdownMenu>
            <div className="flex shrink-0 gap-1.5">
              <Button size="sm" variant="ghost" onClick={copyReport} title={t("findings.copyReport")}>
                <CopyIcon /> <span className="hidden lg:inline">{t("findings.copyReport")}</span>
              </Button>
              <Button size="sm" variant="outline" onClick={startEdit}>
                <PencilIcon /> {t("findings.edit")}
              </Button>
              <Button size="sm" onClick={analyze} disabled={analyzing}>
                {analyzing ? <Loader2Icon className="animate-spin" /> : <SparklesIcon />}
                {analyzeLabel}
              </Button>
            </div>
          </div>
          {/* row 2: target + CVSS (wraps freely, never affects the actions) */}
          {(target || (enr && enr.cvss_score > 0) || finding.verification_status) && (
            <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-xs text-muted-foreground">
              {target && <code className="max-w-full break-all rounded bg-muted px-1.5 py-0.5 font-mono">{target}</code>}
              {enr && enr.cvss_score > 0 && (
                <span className="break-all">
                  {t("findings.cvss")} {enr.cvss_score.toFixed(1)}
                  {enr.cvss_vector ? ` · ${enr.cvss_vector}` : ""}
                </span>
              )}
              {finding.verification_status && <VerificationLine finding={finding} />}
            </div>
          )}
        </div>
      )}

      {/* ── analyzing / not-analyzed hint ── */}
      {analyzing && (
        <p className="flex items-center gap-1.5 text-muted-foreground text-xs">
          <Loader2Icon className="size-3 animate-spin" /> {t("findings.analyzingHint")}
        </p>
      )}
      {!enr && !analyzing && !editing && <p className="text-muted-foreground text-xs">{t("findings.analyzeHint")}</p>}

      {/* ── description (enriched) or raw summary ── */}
      {descriptionParagraphs.length > 0 && (
        <Section label={t("findings.descLabel")}>
          {stableEntries(descriptionParagraphs, (p) => p).map(({ item: p, key }) => (
            <p key={key} className="text-sm leading-relaxed break-words">
              {p}
            </p>
          ))}
        </Section>
      )}

      {enr?.module && <Meta label={t("findings.module")}>{enr.module}</Meta>}

      {/* ── risk analysis ── */}
      {enr?.risk_analysis?.length ? (
        <Section label={t("findings.riskAnalysis")}>
          <ol className="ml-4 list-decimal space-y-1 text-sm break-words">
            {stableEntries(enr.risk_analysis, (r) => r).map(({ item: r, key }) => (
              <li key={key}>{r}</li>
            ))}
          </ol>
        </Section>
      ) : null}

      {/* ── remediation ── */}
      {enr?.remediation?.length ? (
        <Section label={t("findings.remediation")}>
          <ol className="ml-4 list-decimal space-y-1 text-sm break-words">
            {stableEntries(enr.remediation, (r) => r).map(({ item: r, key }) => (
              <li key={key}>{r}</li>
            ))}
          </ol>
        </Section>
      ) : null}

      <FindingReviews key={nodeId} nodeId={nodeId} />
      <FindingGroup key={`group-${nodeId}`} finding={finding} onChanged={onChanged} />
      {/* ── Recurrence process: structured reproduction Show by step + Evidence per step; otherwise flatten test_process + Single evidence area ── */}
      <ReproductionSection nodeId={String(nodeId)} repro={repro} blocks={enr?.test_process ?? []} />

      {/* ── raw evidence / PoC ── When there is a structured recovery step, steps+Request/Response+The screenshot is a solid piece of evidence.
           Original PoC Collapse into"Source/Original"Audit items; in the absence of a structured structure, it remains the primary evidence and continues as usual. */}
      {(() => {
        const hasRepro = (repro?.steps?.length ?? 0) > 0 || !!repro?.entry_point;
        const pre = (
          <pre className="max-w-full min-w-0 overflow-x-auto rounded-md bg-muted px-3 py-2 font-mono text-xs break-words whitespace-pre-wrap">
            {finding.evidence || "—"}
          </pre>
        );
        if (hasRepro) {
          return (
            <details className="min-w-0">
              <summary className="cursor-pointer text-muted-foreground text-xs font-medium hover:text-foreground">
                <span className="inline-flex items-center gap-1.5">
                  <ShieldAlertIcon className="size-3.5" />
                  {t("findings.rawEvidence")}
                  {finding.param_id && <code className="rounded bg-muted px-1.5 py-0.5 font-mono">{finding.param_id}</code>}
                </span>
              </summary>
              <div className="mt-1">{pre}</div>
            </details>
          );
        }
        return (
          <Section
            label={
              <span className="inline-flex items-center gap-1.5">
                <ShieldAlertIcon className="size-3.5" />
                {t("findings.evidence")}
                {finding.param_id && <code className="rounded bg-muted px-1.5 py-0.5 font-mono">{finding.param_id}</code>}
              </span>
            }
          >
            {pre}
          </Section>
        );
      })()}

      {/* ── Associated traffic (manual)/Evidentiary sources for automatic engine recording; one-clicked transcribed modeshot)── */}
      <TrafficLinksSection nodeId={String(nodeId)} />
    </div>
  );
}

// TrafficLinksSection lists the real traffic exchanges (evidence sources) for this finding; each one can be unlinked with the "unlink" action.
function TrafficLinksSection({ nodeId }: { nodeId: string }) {
  const { t } = useTranslation();
  const [items, setItems] = React.useState<TrafficExchange[]>([]);
  const [shot, setShot] = React.useState<TrafficExchange | null>(null);

  const load = React.useCallback(() => {
    api.findingTrafficList(nodeId).then(setItems).catch((e) => toast.error((e as Error).message));
  }, [nodeId]);
  React.useEffect(() => {
    load();
  }, [load]);

  if (items.length === 0) return null;

  function unlink(ex: TrafficExchange) {
    api.findingTrafficUnlink(nodeId, ex.id).then(load).catch((e) => toast.error((e as Error).message));
  }

  return (
    <Section
      label={
        <span className="inline-flex items-center gap-1.5">
          <Link2Icon className="size-3.5" />
          {t("findings.linkedTraffic")}
          <span className="tabular-nums">· {items.length}</span>
        </span>
      }
    >
      <div className="min-w-0 space-y-1">
        {items.map((ex) => (
          <div key={ex.id} className="group flex items-center gap-2 rounded-md border px-2 py-1.5">
            <span className="shrink-0 rounded bg-muted px-1.5 py-0.5 font-mono text-[10px]">{ex.method}</span>
            <span
              className={cn(
                "shrink-0 font-mono text-xs font-semibold tabular-nums",
                statusTone(ex.status),
              )}
            >
              {ex.status}
            </span>
            <button
              type="button"
              className="min-w-0 flex-1 truncate text-left font-mono text-xs text-muted-foreground hover:text-primary hover:underline"
              title={t("findings.jumpTrafficHint")}
              onClick={() => openPacket(ex.id)}
            >
              {ex.url}
            </button>
            <Button variant="ghost" size="sm" className="h-7 shrink-0 gap-1" onClick={() => openPacket(ex.id)}>
              <ExternalLinkIcon className="size-3.5" /> {t("findings.jumpTraffic")}
            </Button>
            <Button variant="ghost" size="sm" className="h-7 shrink-0 gap-1" onClick={() => setShot(ex)}>
              <CameraIcon className="size-3.5" /> {t("traffic.shotMode")}
            </Button>
            <button
              type="button"
              aria-label={t("findings.unlinkTraffic")}
              className="shrink-0 rounded p-1 text-destructive opacity-0 transition group-hover:opacity-100 hover:bg-destructive/10"
              onClick={() => unlink(ex)}
            >
              <Trash2Icon className="size-3.5" />
            </button>
          </div>
        ))}
      </div>
      {shot && <PacketShotModal exchange={shot} onClose={() => setShot(null)} />}
    </Section>
  );
}

// ReproductionSection Rendering the recurrence and placing the evidence by [step]:
//  - Structured reproduction(agent On-site records)→ Remarkable step: entrance/Front Header + Every step(Annotations+Word by Word Request) + The step of the evidence upload area + Source footnote + Overview of the evidence area.
//  - Otherwise... → Tiled test_process(Compatibility with old eutrophication)+ Single evidence area.
// Corresponding evidence to steps:finding_evidence.step_index == Step Number(1..N),0 = Overview/Not attributed.
function ReproductionSection({
  nodeId,
  repro,
  blocks,
}: {
  nodeId: string;
  repro: Reproduction | null;
  blocks: { type: string; content: string }[];
}) {
  const { t } = useTranslation();
  const [items, setItems] = React.useState<FindingEvidenceItem[]>([]);
  const [lightbox, setLightbox] = React.useState<string | null>(null);

  const load = React.useCallback(() => {
    api.findingEvidenceList(nodeId).then(setItems).catch((e) => toast.error((e as Error).message));
  }, [nodeId]);
  React.useEffect(() => {
    load();
  }, [load]);

  const byStep = React.useMemo(() => {
    const m = new Map<number, FindingEvidenceItem[]>();
    for (const it of items) {
      const k = it.evidence.step_index || 0;
      const group = m.get(k);
      if (group) group.push(it);
      else m.set(k, [it]);
    }
    return m;
  }, [items]);

  const steps = repro?.steps ?? [];
  const prerequisites = repro?.prerequisites ?? [];
  const hasStructured = steps.length > 0 || !!repro?.entry_point;

  return (
    <Section label={t("findings.testProcess")}>
      <div className="min-w-0 space-y-3">
        {hasStructured ? (
          <>
            {/* Entry point / Precondition */}
            {(repro?.entry_point || (repro?.prerequisites?.length ?? 0) > 0) && (
              <div className="rounded-md border bg-muted/30 px-3 py-2 text-sm">
                {repro?.entry_point && (
                  <p className="break-words">
                    <span className="text-muted-foreground">{t("findings.reproEntry")}:</span>
                    <code className="break-all font-mono">{repro.entry_point}</code>
                  </p>
                )}
                {prerequisites.length > 0 && (
                  <div className="mt-1">
                    <span className="text-muted-foreground">{t("findings.reproPrereq")}:</span>
                    <ul className="ml-4 list-disc break-words">
                      {stableEntries(prerequisites, (p) => p).map(({ item: p, key }) => (
                        <li key={key}>{p}</li>
                      ))}
                    </ul>
                  </div>
                )}
              </div>
            )}
            {/* Step: Each step Description + Word by Word Request + The evidence. */}
            {steps.map((st, i) => {
              const n = i + 1;
              const desc = [st.expected, st.proves].filter(Boolean).join(" | ");
              return (
                <div key={n} className="rounded-md border px-3 py-2">
                  <div className="flex items-baseline gap-2">
                    <span className="shrink-0 rounded bg-primary/10 px-1.5 py-0.5 text-xs font-semibold text-primary tabular-nums">
                      {t("findings.reproStep")} {n}
                    </span>
                    {desc && <span className="min-w-0 flex-1 text-sm break-words">{desc}</span>}
                    {st.exchange_id && (
                      <Button
                        variant="ghost"
                        size="sm"
                        className="ml-auto h-6 shrink-0 gap-1 self-start px-2 text-xs"
                        title={t("findings.jumpTrafficHint")}
                        onClick={() => { if (st.exchange_id) openPacket(st.exchange_id); }}
                      >
                        <ExternalLinkIcon className="size-3.5" /> {t("findings.jumpTraffic")}
                      </Button>
                    )}
                  </div>
                  {/* Critical requests/Responseagent Standard of recording HTTP Key part of the message; complete flow pack jumps on the head of the step "see the flow pack". */}
                  {st.request?.trim() && (
                    <pre className="mt-1.5 max-w-full min-w-0 overflow-x-auto rounded bg-muted px-3 py-2 font-mono text-xs break-words whitespace-pre-wrap">
                      {st.request}
                    </pre>
                  )}
                  {st.response?.trim() && (
                    <>
                      <div className="mt-1.5 text-[11px] font-medium text-muted-foreground">{t("findings.reproResponse")}</div>
                      <pre className="mt-0.5 max-w-full min-w-0 overflow-x-auto rounded bg-muted px-3 py-2 font-mono text-xs break-words whitespace-pre-wrap">
                        {st.response}
                      </pre>
                    </>
                  )}
                  <EvidenceStrip
                    nodeId={nodeId}
                    stepIndex={n}
                    items={byStep.get(n) ?? []}
                    onZoom={setLightbox}
                    onChanged={load}
                    suggestedCaption={
                      (st.proves || st.expected || "").trim()
                        ? `${t("findings.reproStep")} ${n}:${(st.proves || st.expected || "").trim().split("\n")[0].slice(0, 120)}`
                        : undefined
                    }
                  />
                </div>
              );
            })}
            {repro?.provenance && (
              <p className="text-xs text-muted-foreground break-words">
                {t("findings.reproProvenance")}:{repro.provenance}
              </p>
            )}
            {/* Overview/Evidence not attributed */}
            <div className="rounded-md border border-dashed px-3 py-2">
              <div className="mb-1 text-xs font-medium text-muted-foreground">{t("findings.reproOverviewShots")}</div>
              <EvidenceStrip nodeId={nodeId} stepIndex={0} items={byStep.get(0) ?? []} onZoom={setLightbox} onChanged={load} />
            </div>
          </>
        ) : (
          <>
            {/* Extremism: flatting test_process */}
            {blocks.length > 0 && (
              <div className="min-w-0 space-y-1.5">
                {stableEntries(blocks, (b) => `${b.type}:${b.content}`).map(({ item: b, key }) =>
                  b.type === "code" ? (
                    <pre key={key} className="max-w-full min-w-0 overflow-x-auto rounded-md bg-muted px-3 py-2 font-mono text-xs break-words whitespace-pre-wrap">
                      {b.content}
                    </pre>
                  ) : (
                    <p key={key} className="text-sm leading-relaxed break-words">
                      {b.content}
                    </p>
                  ),
                )}
              </div>
            )}
            <div className="rounded-md border border-dashed px-3 py-2">
              <div className="mb-1 inline-flex items-center gap-1.5 text-xs font-medium text-muted-foreground">
                <ImagePlusIcon className="size-3.5" />
                {t("findings.evidenceShots")}
              </div>
              <EvidenceStrip nodeId={nodeId} stepIndex={0} items={byStep.get(0) ?? []} onZoom={setLightbox} onChanged={load} />
            </div>
          </>
        )}
      </div>

      {lightbox && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/80 p-6">
          <button
            type="button"
            aria-label={t("common.close")}
            className="absolute inset-0"
            onClick={() => setLightbox(null)}
          />
          <button type="button" aria-label={t("common.close")} className="relative max-h-full max-w-full" onClick={() => setLightbox(null)}>
            <Image unoptimized src={lightbox} alt="evidence" width={1600} height={900} className="max-h-[calc(100vh-3rem)] max-w-full rounded-md object-contain shadow-2xl" />
          </button>
          <button
            type="button"
            aria-label={t("common.close")}
            className="absolute top-4 right-4 rounded-full bg-background/90 p-2 shadow"
            onClick={() => setLightbox(null)}
          >
            <XIcon className="size-5" />
          </button>
        </div>
      )}
    </Section>
  );
}

// EvidenceStrip Interception of evidence under one step (or overview area): Thumbnail + Figure(Out of focus.) + Delete + Upload(Tie stepIndex).
function EvidenceStrip({
  nodeId,
  stepIndex,
  items,
  onZoom,
  onChanged,
  suggestedCaption,
}: {
  nodeId: string;
  stepIndex: number;
  items: FindingEvidenceItem[];
  onZoom: (url: string) => void;
  onChanged: () => void;
  // Step-derived caption (from the agent's Revert step text); pre-fills empty captions so
  // Figure is auto-written yet editable. New uploads already carry a server-derived caption.
  suggestedCaption?: string;
}) {
  const { t } = useTranslation();
  const [uploading, setUploading] = React.useState(false);
  const fileRef = React.useRef<HTMLInputElement>(null);

  async function doUpload(files: File[]) {
    if (!files.length) return;
    setUploading(true);
    try {
      for (const f of files) {
        await api.findingEvidenceUpload(nodeId, f, "", stepIndex);
      }
      onChanged();
    } catch (e) {
      toast.error((e as Error).message);
    } finally {
      setUploading(false);
      if (fileRef.current) fileRef.current.value = "";
    }
  }
  function onFiles(files: FileList | null) {
    if (files?.length) void doUpload(Array.from(files));
  }
  // Paste screenshot: Right after screenshot Ctrl/Cmd+V Stick to that step. Save it."Save disk before uploading".
  function onPaste(e: React.ClipboardEvent) {
    const imgs = Array.from(e.clipboardData?.items ?? [])
      .filter((it) => it.kind === "file" && it.type.startsWith("image/"))
      .map((it) => it.getAsFile())
      .filter((f): f is File => !!f);
    if (imgs.length) {
      e.preventDefault();
      void doUpload(imgs);
    }
  }
  function onDrop(e: React.DragEvent) {
    const imgs = Array.from(e.dataTransfer?.files ?? []).filter((f) => f.type.startsWith("image/"));
    if (imgs.length) {
      e.preventDefault();
      void doUpload(imgs);
    }
  }

  function saveCaption(it: FindingEvidenceItem, caption: string) {
    if (caption === it.evidence.caption) return;
    api
      .findingEvidenceUpdate(nodeId, it.evidence.id, { caption, step_index: it.evidence.step_index, sort_order: it.evidence.sort_order })
      .then(onChanged)
      .catch((e) => toast.error((e as Error).message));
  }

  function remove(it: FindingEvidenceItem) {
    api.findingEvidenceDelete(nodeId, it.evidence.id).then(onChanged).catch((e) => toast.error((e as Error).message));
  }

  return (
    <div className="mt-2 flex flex-wrap gap-2.5">
      <input ref={fileRef} type="file" accept="image/png,image/jpeg,image/gif" multiple hidden onChange={(e) => onFiles(e.target.files)} />
      {items.map((it) => (
        <figure key={it.evidence.id} className="group relative w-40 overflow-hidden rounded-md border bg-card">
          <button
            type="button"
            className="block w-full cursor-zoom-in"
            onClick={() => onZoom(it.url)}
          >
            <Image
              unoptimized
              src={it.url}
              alt={it.evidence.caption || "evidence"}
              width={320}
              height={192}
              className="h-24 w-full bg-muted object-cover"
            />
          </button>
          <button
            type="button"
            aria-label={t("findings.deleteShot")}
            className="absolute top-1 right-1 rounded bg-background/80 p-1 text-destructive opacity-0 shadow-sm transition group-hover:opacity-100 hover:bg-background focus-visible:opacity-100"
            onClick={() => remove(it)}
          >
            <Trash2Icon className="size-3.5" />
          </button>
          <input
            defaultValue={it.evidence.caption || suggestedCaption || ""}
            placeholder={t("findings.shotCaption")}
            className="w-full border-t bg-transparent px-2 py-1 text-[11px] outline-none placeholder:text-muted-foreground/60 focus:bg-muted/40"
            onBlur={(e) => saveCaption(it, e.target.value.trim())}
            onKeyDown={(e) => {
              if (e.key === "Enter") (e.target as HTMLInputElement).blur();
            }}
          />
        </figure>
      ))}
      {/* Clickable/Drag/Paste Upload Area: Points"Select File"opening file boxes;after focus area Ctrl/Cmd+V Paste screenshot; or drag straight in */}
      <button
        type="button"
        disabled={uploading}
        onClick={() => fileRef.current?.click()}
        onPaste={onPaste}
        onDragOver={(e) => e.preventDefault()}
        onDrop={onDrop}
        aria-label={t("findings.uploadShot")}
        className="flex h-[116px] w-40 flex-col items-center justify-center gap-1 rounded-md border border-dashed text-muted-foreground outline-none transition hover:border-primary hover:text-primary focus:border-primary focus:ring-2 focus:ring-primary/30 aria-disabled:opacity-60"
        aria-disabled={uploading}
      >
        {uploading ? <Loader2Icon className="size-4 animate-spin" /> : <ImagePlusIcon className="size-4" />}
        <span className="px-1 text-center text-[11px] leading-tight">
          {uploading ? t("findings.uploadingShot") : t("findings.pasteOrDrop")}
        </span>
        <span
          className="text-[10px] text-primary underline-offset-2 hover:underline disabled:opacity-60"
        >
          {t("findings.chooseFile")}
        </span>
      </button>
    </div>
  );
}

function Section({ label, children }: { label: React.ReactNode; children: React.ReactNode }) {
  return (
    <div className="min-w-0 space-y-2">
      <div className="flex items-center gap-2 border-b border-border/60 pb-1 text-sm font-semibold tracking-tight text-foreground">
        <span className="h-3.5 w-1 rounded-full bg-primary/70" />
        {label}
      </div>
      {children}
    </div>
  );
}
function Meta({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <div className="flex items-center gap-2 text-xs">
      <span className="text-muted-foreground">{label}</span>
      <span>{children}</span>
    </div>
  );
}

// VerificationLine shows the machine-checked verification state of a finding and,
// when it is not verified, the reason the server recorded (for example "no
// recorded traffic is linked" or "quote not found in linked evidence").
function VerificationLine({ finding }: { finding: Finding }) {
  const { t } = useTranslation();
  const s = finding.verification_status;
  if (s === "verified") {
    return (
      <span
        className="inline-flex items-center gap-1 font-medium text-emerald-700 dark:text-emerald-400"
        title={t("findings.verification.verifiedHint", { level: finding.poe_level ?? 0 })}
      >
        <ShieldCheckIcon className="size-3.5" />
        {t("findings.verification.verified")}
      </span>
    );
  }
  const notAssessed = s === "not_assessed";
  return (
    <span className="inline-flex min-w-0 items-center gap-1">
      {notAssessed ? (
        <ShieldQuestionIcon className="size-3.5 shrink-0 text-amber-600 dark:text-amber-400" />
      ) : (
        <ShieldXIcon className="size-3.5 shrink-0" />
      )}
      <span className="font-medium">
        {notAssessed ? t("findings.verification.notAssessed") : t("findings.verification.unverified")}
      </span>
      {finding.verification_note && <span className="break-words">· {finding.verification_note}</span>}
    </span>
  );
}
