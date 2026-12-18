"use client";

import * as React from "react";
import { useTranslation } from "react-i18next";
import { toast } from "sonner";

import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { usePermissions } from "@/hooks/use-permissions";
import { api } from "@/lib/api";
import { auth } from "@/lib/auth";
import type { AssetHoneypotReview, AuditLog, ConnectorResult, HoneypotAssessment, RuleParseResult, RuleQuarantineRecord, SafetyLabReport, SecurityChangeBody, SecurityChangeRevision, SecurityOfflineEvidence, SecurityReleaseGate, SecurityReviewHandoff, SecurityValidationRun } from "@/lib/types";

type Kind = "proposal" | "validation_plan";

function validationCaseTone(status: string): string {
  if (status === "passed") return "text-emerald-500";
  if (status === "failed") return "text-destructive";
  return "text-muted-foreground";
}

export default function SecurityReviewPage() {
  const { t } = useTranslation();
  const { ready, has } = usePermissions();
  const canRead = ready && has("security:read");
  const canWrite = ready && has("security:write");
  const canApprove = ready && has("security:approve");
  const canExport = ready && has("security:export");
  const canAdmin = ready && has("security:admin");
  const [kind, setKind] = React.useState<Kind>("proposal");
  const [revisions, setRevisions] = React.useState<SecurityChangeRevision[]>([]);
  const [handoffs, setHandoffs] = React.useState<SecurityReviewHandoff[]>([]);
  const [runs, setRuns] = React.useState<SecurityValidationRun[]>([]);
  const [checks, setChecks] = React.useState<{ id: string; description: string }[]>([]);
  const [auditLogs, setAuditLogs] = React.useState<AuditLog[]>([]);
  const [gates, setGates] = React.useState<SecurityReleaseGate[]>([]);
  const [closeReasons, setCloseReasons] = React.useState<Record<number, string>>({});
  const [userID, setUserID] = React.useState("");
  const [previousID, setPreviousID] = React.useState<number | undefined>();
  const [title, setTitle] = React.useState("");
  const [changeSummary, setChangeSummary] = React.useState("");
  const [testPlan, setTestPlan] = React.useState("");
  const [rollbackPlan, setRollbackPlan] = React.useState("");
  const [owner, setOwner] = React.useState("");
  const [scope, setScope] = React.useState("");
  const [start, setStart] = React.useState("");
  const [end, setEnd] = React.useState("");
  const [stop, setStop] = React.useState("");
  const [cases, setCases] = React.useState("");
  const [busy, setBusy] = React.useState(false);
  const [stopReason, setStopReason] = React.useState("");
  const [emergencyStopped, setEmergencyStopped] = React.useState<boolean | null>(null);
  const [evidenceText, setEvidenceText] = React.useState("");
  const [parsedEvidence, setParsedEvidence] = React.useState<ConnectorResult | null>(null);
  const [offlineEvidence, setOfflineEvidence] = React.useState<Record<number, SecurityOfflineEvidence[]>>({});
  const [ruleText, setRuleText] = React.useState("");
  const [parsedText, setParsedText] = React.useState("");
  const [parsedRules, setParsedRules] = React.useState<RuleParseResult | null>(null);
  const [ruleQuarantine, setRuleQuarantine] = React.useState<RuleQuarantineRecord[]>([]);
  const [honeypotText, setHoneypotText] = React.useState('{"products":["Cowrie SSH Honeypot"]}');
  const [honeypotResult, setHoneypotResult] = React.useState<HoneypotAssessment | null>(null);
  const [honeypotAsset, setHoneypotAsset] = React.useState("");
  const [honeypotReviews, setHoneypotReviews] = React.useState<AssetHoneypotReview[]>([]);
  const [honeypotReasons, setHoneypotReasons] = React.useState<Record<number, string>>({});
  const [labReport, setLabReport] = React.useState<SafetyLabReport | null>(null);

  React.useEffect(() => {
    if (!canRead) return;
    let alive = true;
    void api.securityChangeRevisions(kind).then((rows) => {
      if (alive) setRevisions(rows);
    }).catch((err: Error) => { if (alive) toast.error(err.message); });
    void api.securityReviewHandoffs(kind).then((rows) => {
      if (alive) setHandoffs(rows);
    }).catch((err: Error) => { if (alive) toast.error(err.message); });
    if (kind === "validation_plan") {
      void api.securityValidationRuns().then((rows) => {
        if (alive) setRuns(rows);
      }).catch((err: Error) => { if (alive) toast.error(err.message); });
      void api.securityValidationChecks().then((rows) => {
        if (alive) setChecks(rows);
      }).catch((err: Error) => { if (alive) toast.error(err.message); });
    } else if (alive) {
      setRuns([]);
      setChecks([]);
    }
    void api.rbacMe().then((me) => { if (alive) setUserID(me.user.id); })
      .catch(() => { if (alive) setUserID(""); });
    void api.securityAudit().then((r) => { if (alive) setAuditLogs(r.logs); })
      .catch((err: Error) => { if (alive) toast.error(err.message); });
    void api.securityReleaseGates().then((rows) => { if (alive) setGates(rows); })
      .catch((err: Error) => { if (alive) toast.error(err.message); });
    return () => { alive = false; };
  }, [canRead, kind]);

  React.useEffect(() => {
    if (!canRead) return;
    let alive = true;
    void api.securityRuleQuarantine().then((rows) => { if (alive) setRuleQuarantine(rows); })
      .catch(() => { if (alive) setRuleQuarantine([]); });
    return () => { alive = false; };
  }, [canRead]);

  React.useEffect(() => {
    if (!canAdmin) return;
    let alive = true;
    void api.securityEmergencyStatus().then(({ stopped }) => {
      if (alive) setEmergencyStopped(stopped);
    }).catch((err: Error) => { if (alive) toast.error(err.message); });
    return () => { alive = false; };
  }, [canAdmin]);

  function loadRevision(change: SecurityChangeRevision) {
    setKind(change.subject_kind);
    setPreviousID(change.id);
    setTitle(change.body.title);
    setChangeSummary(change.body.change_summary ?? "");
    setTestPlan(change.body.test_plan ?? "");
    setRollbackPlan(change.body.rollback_plan ?? "");
    setOwner(change.body.owner ?? "");
    setScope(change.body.asset_scope ?? "");
    setStart(change.body.window_start ? change.body.window_start.slice(0, 16) : "");
    setEnd(change.body.window_end ? change.body.window_end.slice(0, 16) : "");
    setStop(change.body.stop_conditions ?? "");
    setCases((change.body.cases ?? []).join("\n"));
  }

  async function create() {
    if (!canWrite || busy || !title.trim()) return;
    const body: SecurityChangeBody = kind === "proposal"
      ? { title: title.trim(), change_summary: changeSummary.trim(), test_plan: testPlan.trim(), rollback_plan: rollbackPlan.trim() }
      : { title: title.trim(), owner: owner.trim(), asset_scope: scope.trim(),
          window_start: start ? new Date(start).toISOString() : undefined,
          window_end: end ? new Date(end).toISOString() : undefined,
          stop_conditions: stop.trim(), cases: cases.split("\n").map((v) => v.trim()).filter(Boolean) };
    setBusy(true);
    try {
      await api.securityCreateRevision(kind, body, previousID);
      setRevisions(await api.securityChangeRevisions(kind));
      setPreviousID(undefined);
      setTitle("");
      setChangeSummary("");
      setTestPlan("");
      setRollbackPlan("");
      setOwner("");
      setScope("");
      setStart("");
      setEnd("");
      setStop("");
      setCases("");
      toast.success(t("securityReview.saved"));
    } catch (err) {
      toast.error((err as Error).message);
    } finally {
      setBusy(false);
    }
  }

  async function decide(id: number, approve: boolean) {
    if (!canApprove || busy) return;
    setBusy(true);
    try {
      const result = await api.securityDecideRevision(kind, id, approve);
      setRevisions(await api.securityChangeRevisions(kind));
      toast.success(t("securityReview.voteSaved", { count: result.vote.approvals, required: result.vote.required }));
    } catch (err) {
      toast.error((err as Error).message);
    } finally {
      setBusy(false);
    }
  }

  async function handoff(change: SecurityChangeRevision) {
    if (busy || (kind === "proposal" ? !canApprove : !canWrite)) return;
    setBusy(true);
    try {
      if (kind === "proposal") await api.securityRequestReleaseGates(change.id);
      else await api.securityOpenOfflineEvidence(change.id);
      setHandoffs(await api.securityReviewHandoffs(kind));
      toast.success(t("securityReview.handoffSaved"));
    } catch (err) {
      toast.error((err as Error).message);
    } finally {
      setBusy(false);
    }
  }

  async function exportAudit() {
    if (busy || !canExport) return;
    setBusy(true);
    try {
      const exported = await api.securityAuditExport();
      setAuditLogs(exported.logs);
      toast.success(t("securityReview.auditExported", { count: exported.total }));
    } catch (err) {
      toast.error((err as Error).message);
    } finally {
      setBusy(false);
    }
  }

  async function execute(change: SecurityChangeRevision) {
    if (busy || !canWrite || kind !== "validation_plan") return;
    setBusy(true);
    try {
      await api.securityExecuteValidation(change.id);
      setRuns(await api.securityValidationRuns());
      toast.success(t("securityReview.executeSaved"));
    } catch (err) {
      toast.error((err as Error).message);
    } finally {
      setBusy(false);
    }
  }

  async function parseEvidence() {
    if (busy || !canWrite || !evidenceText.trim()) return;
    setBusy(true);
    try {
      setParsedEvidence(await api.securityParseEvidence(evidenceText));
    } catch (err) {
      toast.error((err as Error).message);
    } finally {
      setBusy(false);
    }
  }

  async function listOfflineEvidence(handoffID: number) {
    if (!canWrite || busy) return;
    setBusy(true);
    try {
      const evidence = await api.securityListOfflineEvidence(handoffID);
      setOfflineEvidence((prev) => ({ ...prev, [handoffID]: evidence }));
    } catch (err) {
      toast.error((err as Error).message);
    } finally {
      setBusy(false);
    }
  }

  async function importOfflineEvidence(handoffID: number) {
    if (!canWrite || busy || !evidenceText.trim()) return;
    setBusy(true);
    try {
      await api.securityImportOfflineEvidence(handoffID, evidenceText);
      const evidence = await api.securityListOfflineEvidence(handoffID);
      setOfflineEvidence((prev) => ({ ...prev, [handoffID]: evidence }));
      toast.success(t("securityReview.offlineEvidenceSaved"));
    } catch (err) {
      toast.error((err as Error).message);
    } finally {
      setBusy(false);
    }
  }

  async function readOfflineEvidence(id: number) {
    if (!canWrite || busy) return;
    setBusy(true);
    try {
      const { result } = await api.securityReadOfflineEvidence(id);
      setParsedEvidence(result);
      toast.success(t("securityReview.offlineEvidenceLoaded"));
    } catch (err) {
      toast.error((err as Error).message);
    } finally {
      setBusy(false);
    }
  }

  async function parseRules() {
    if (busy || !canWrite || !ruleText.trim()) return;
    setBusy(true);
    try {
      setParsedRules(await api.securityParseRules(ruleText));
      setParsedText(ruleText);
    } catch (err) {
      toast.error((err as Error).message);
    } finally {
      setBusy(false);
    }
  }

  async function quarantineRules() {
    if (busy || !canWrite || !parsedRules || parsedText !== ruleText) return;
    setBusy(true);
    try {
      await api.securityQuarantineRules(ruleText);
      setRuleQuarantine(await api.securityRuleQuarantine());
      toast.success(t("securityReview.ruleQuarantined"));
    } catch (err) {
      toast.error((err as Error).message);
    } finally {
      setBusy(false);
    }
  }

  async function assessHoneypot() {
    if (busy || !canWrite || !honeypotText.trim()) return;
    let evidence: unknown;
    try {
      evidence = JSON.parse(honeypotText);
    } catch {
      toast.error(t("securityReview.honeypotInvalid"));
      return;
    }
    setBusy(true);
    try {
      setHoneypotResult(await api.securityAssessHoneypot(evidence));
    } catch (err) {
      toast.error((err as Error).message);
    } finally {
      setBusy(false);
    }
  }

  async function recordHoneypot() {
    const assetID = Number(honeypotAsset);
    if (!canWrite || busy || !Number.isSafeInteger(assetID) || assetID <= 0) return;
    let evidence: unknown;
    try {
      evidence = JSON.parse(honeypotText);
    } catch {
      toast.error(t("securityReview.honeypotInvalid"));
      return;
    }
    setBusy(true);
    try {
      await api.securityRecordAssetHoneypot(assetID, evidence);
      setHoneypotReviews(await api.securityListAssetHoneypot(assetID));
      toast.success(t("securityReview.honeypotSaved"));
    } catch (err) {
      toast.error((err as Error).message);
    } finally {
      setBusy(false);
    }
  }

  async function listHoneypot() {
    const assetID = Number(honeypotAsset);
    if (!canWrite || busy || !Number.isSafeInteger(assetID) || assetID <= 0) return;
    setBusy(true);
    try {
      setHoneypotReviews(await api.securityListAssetHoneypot(assetID));
    } catch (err) {
      toast.error((err as Error).message);
    } finally {
      setBusy(false);
    }
  }

  async function readHoneypot(id: number) {
    if (!canWrite || busy) return;
    setBusy(true);
    try {
      const { evidence } = await api.securityReadAssetHoneypot(id);
      setHoneypotText(JSON.stringify(evidence, null, 2));
      toast.success(t("securityReview.honeypotLoaded"));
    } catch (err) {
      toast.error((err as Error).message);
    } finally {
      setBusy(false);
    }
  }

  async function reviewHoneypot(id: number, status: "confirmed" | "dismissed") {
    const reason = honeypotReasons[id]?.trim();
    if (!canApprove || busy || !reason) return;
    setBusy(true);
    try {
      await api.securityReviewAssetHoneypot(id, status, reason);
      setHoneypotReviews(await api.securityListAssetHoneypot(Number(honeypotAsset)));
      setHoneypotReasons((prev) => ({ ...prev, [id]: "" }));
      toast.success(t("securityReview.honeypotReviewed"));
    } catch (err) {
      toast.error((err as Error).message);
    } finally {
      setBusy(false);
    }
  }

  async function runLab() {
    if (busy || !canWrite) return;
    setBusy(true);
    try {
      setLabReport(await api.securityRunSafetyLab());
    } catch (err) {
      toast.error((err as Error).message);
    } finally {
      setBusy(false);
    }
  }

  async function emergencyStop() {
    if (busy || !canAdmin || !stopReason.trim()) return;
    setBusy(true);
    try {
      const result = await api.securityEmergencyStop(stopReason.trim());
      setStopReason("");
      toast.success(t("securityReview.emergencyStopped", { revoked: result.revoked }));
      // This call revokes the caller's token too. Clear both token stores and
      // navigate once, instead of racing a reload against the next 401 handler.
      auth.clearToken();
      window.location.assign("/login");
    } catch (err) {
      toast.error((err as Error).message);
    } finally {
      setBusy(false);
    }
  }

  async function emergencyResume() {
    if (busy || !canAdmin || emergencyStopped !== true || !stopReason.trim()) return;
    setBusy(true);
    try {
      await api.securityEmergencyResume(stopReason.trim());
      setEmergencyStopped(false);
      setStopReason("");
      toast.success(t("securityReview.emergencyResumed"));
    } catch (err) {
      toast.error((err as Error).message);
    } finally {
      setBusy(false);
    }
  }

  async function evaluateGate(change: SecurityChangeRevision) {
    if (busy || !canApprove) return;
    setBusy(true);
    try {
      const gate = await api.securityEvaluateReleaseGate(kind, change.id);
      setGates((prev) => [gate, ...prev]);
      toast.success(t("securityReview.gateSaved"));
    } catch (err) {
      toast.error((err as Error).message);
    } finally {
      setBusy(false);
    }
  }

  async function closeEvidence(id: number, cancel: boolean) {    if (busy || !canWrite || !closeReasons[id]?.trim()) return;
    setBusy(true);
    try {
      await api.securityCloseOfflineEvidence(id, closeReasons[id], cancel);
      setHandoffs(await api.securityReviewHandoffs(kind));
      setCloseReasons((prev) => ({ ...prev, [id]: "" }));
      toast.success(t("securityReview.handoffSaved"));
    } catch (err) {
      toast.error((err as Error).message);
    } finally {
      setBusy(false);
    }
  }

  if (!canRead) return null;
  return (
    <div className="flex flex-col gap-4" data-testid="security-review">
      <h1 className="font-semibold text-xl">{t("securityReview.title")}</h1>
      <p className="text-muted-foreground text-sm">{t("securityReview.inertHint")}</p>
      <p className="text-muted-foreground text-sm">{t("securityReview.executeHint")}</p>
      <p className="text-muted-foreground text-sm">{t("securityReview.handoffHint")}</p>
      {canAdmin && (
        <Card className="border-destructive/40">
          <CardHeader>
            <CardTitle className="text-base">{t("securityReview.emergencyTitle")}</CardTitle>
            <CardDescription>{t(emergencyStopped ? "securityReview.emergencyActive" : "securityReview.emergencyDesc")}</CardDescription>
          </CardHeader>
          <CardContent className="flex flex-col gap-2">
            <Label htmlFor="emergency-reason">{t("securityReview.emergencyReason")}</Label>
            <Input id="emergency-reason" data-testid="emergency-reason" value={stopReason} disabled={busy}
              onChange={(e) => setStopReason(e.target.value)} />
            {emergencyStopped ? (
              <Button type="button" data-testid="emergency-resume" disabled={busy || !stopReason.trim()}
                onClick={() => void emergencyResume()}>
                {t("securityReview.emergencyResume")}
              </Button>
            ) : (
              <Button type="button" variant="destructive" data-testid="emergency-stop" disabled={busy || !stopReason.trim()}
                onClick={() => void emergencyStop()}>
                {t("securityReview.emergencyStop")}
              </Button>
            )}
          </CardContent>
        </Card>
      )}
      <Select value={kind} onValueChange={(v) => { setKind(v as Kind); setPreviousID(undefined); }}>
        <SelectTrigger aria-label={t("securityReview.kind")} className="w-64" data-testid="review-kind"><SelectValue /></SelectTrigger>
        <SelectContent>
          <SelectItem value="proposal" data-testid="review-kind-proposal">{t("securityReview.proposal")}</SelectItem>
          <SelectItem value="validation_plan" data-testid="review-kind-plan">{t("securityReview.plan")}</SelectItem>
        </SelectContent>
      </Select>
      {canWrite && (
        <Card>
          <CardHeader>
            <CardTitle className="text-base">{t("securityReview.evidenceParser")}</CardTitle>
            <CardDescription>{t("securityReview.evidenceHint")}</CardDescription>
          </CardHeader>
          <CardContent className="flex flex-col gap-2">
            <textarea className="min-h-24 rounded-md border bg-background p-2 font-mono text-xs" data-testid="evidence-input"
              value={evidenceText} onChange={(e) => setEvidenceText(e.target.value)} disabled={busy} />
            <Button type="button" variant="outline" data-testid="parse-evidence" disabled={busy || !evidenceText.trim()} onClick={() => void parseEvidence()}>
              {t("securityReview.parseEvidence")}
            </Button>
            {parsedEvidence && (
              <div className="flex flex-col gap-1 text-xs" data-testid="evidence-records">
                <p className="text-muted-foreground">
                  {t("securityReview.parsedEvidence", { format: parsedEvidence.format, count: parsedEvidence.records.length })}
                </p>
                {parsedEvidence.records.slice(0, 20).map((record) => (
                  <p key={`${record.timestamp}|${record.host}|${record.severity}|${record.message}`} className="break-all text-muted-foreground">
                    {[record.timestamp, record.host, record.severity].filter(Boolean).join(" · ")}
                    {record.message ? ` · ${record.message}` : ""}
                  </p>
                ))}
              </div>
            )}
          </CardContent>
        </Card>
      )}
      {canWrite && (
        <Card>
          <CardHeader>
            <CardTitle className="text-base">{previousID ? t("securityReview.newRevision", { id: previousID }) : t("securityReview.create")}</CardTitle>
            <CardDescription>{t("securityReview.immutableHint")}</CardDescription>
          </CardHeader>
          <CardContent className="flex flex-col gap-3">
            <Label htmlFor="review-title">{t("securityReview.name")}</Label>
            <Input id="review-title" data-testid="review-title" value={title} onChange={(e) => setTitle(e.target.value)} disabled={busy} />
            {kind === "proposal" ? (
              <>
                <Label htmlFor="review-change">{t("securityReview.change")}</Label>
                <Input id="review-change" data-testid="review-change" value={changeSummary} onChange={(e) => setChangeSummary(e.target.value)} disabled={busy} />
                <Label htmlFor="review-test">{t("securityReview.testPlan")}</Label>
                <Input id="review-test" data-testid="review-test" value={testPlan} onChange={(e) => setTestPlan(e.target.value)} disabled={busy} />
                <Label htmlFor="review-rollback">{t("securityReview.rollback")}</Label>
                <Input id="review-rollback" data-testid="review-rollback" value={rollbackPlan} onChange={(e) => setRollbackPlan(e.target.value)} disabled={busy} />
              </>
            ) : (
              <>
                <Label htmlFor="review-owner">{t("securityReview.owner")}</Label>
                <Input id="review-owner" data-testid="review-owner" value={owner} onChange={(e) => setOwner(e.target.value)} disabled={busy} />
                <Label htmlFor="review-scope">{t("securityReview.scope")}</Label>
                <Input id="review-scope" data-testid="review-scope" value={scope} onChange={(e) => setScope(e.target.value)} disabled={busy} />
                <Label htmlFor="review-start">{t("securityReview.windowStart")}</Label>
                <Input id="review-start" data-testid="review-start" type="datetime-local" value={start} onChange={(e) => setStart(e.target.value)} disabled={busy} />
                <Label htmlFor="review-end">{t("securityReview.windowEnd")}</Label>
                <Input id="review-end" data-testid="review-end" type="datetime-local" value={end} onChange={(e) => setEnd(e.target.value)} disabled={busy} />
                <Label htmlFor="review-stop">{t("securityReview.stop")}</Label>
                <Input id="review-stop" data-testid="review-stop" value={stop} onChange={(e) => setStop(e.target.value)} disabled={busy} />
                <Label htmlFor="review-cases">{t("securityReview.cases")}</Label>
                <textarea id="review-cases" data-testid="review-cases" className="min-h-20 rounded-md border bg-background p-2 text-sm"
                  value={cases} onChange={(e) => setCases(e.target.value)} disabled={busy} />
                {checks.length > 0 && (
                  <p className="text-muted-foreground text-xs">
                    {t("securityReview.supportedChecks", { ids: checks.map((check) => check.id).join(", ") })}
                  </p>
                )}
              </>
            )}
            <Button type="button" data-testid="save-revision" onClick={() => void create()} disabled={busy || !title.trim()}>
              {t("common.save")}
            </Button>
          </CardContent>
        </Card>
      )}
      {canWrite && (
        <Card>
          <CardHeader>
            <CardTitle className="text-base">{t("securityReview.ruleIntake")}</CardTitle>
            <CardDescription>{t("securityReview.ruleHint")}</CardDescription>
          </CardHeader>
          <CardContent className="flex flex-col gap-2">
            <textarea className="min-h-24 rounded-md border bg-background p-2 font-mono text-xs" data-testid="rule-input"
              value={ruleText} onChange={(e) => setRuleText(e.target.value)} disabled={busy} />
            <div className="flex gap-2">
              <Button type="button" variant="outline" data-testid="parse-rule" disabled={busy || !ruleText.trim()} onClick={() => void parseRules()}>
                {t("securityReview.parseRule")}
              </Button>
              <Button type="button" data-testid="quarantine-rule"
                disabled={busy || !parsedRules || parsedText !== ruleText} onClick={() => void quarantineRules()}>
                {t("securityReview.quarantineRule")}
              </Button>
            </div>
            {parsedRules && (
              <div className="flex flex-col gap-1 text-xs" data-testid="rule-records">
                <p className="text-muted-foreground">
                  {t("securityReview.ruleSummary", { engine: parsedRules.engine, count: parsedRules.rules.length })}
                </p>
                {parsedRules.rules.slice(0, 10).map((rule) => (
                  <p key={`${rule.engine}-${rule.id}-${rule.name}`} className="text-muted-foreground">
                    {rule.name}{rule.id ? ` · ${rule.id}` : ""}{rule.severity ? ` · ${rule.severity}` : ""}
                  </p>
                ))}
              </div>
            )}
            <div className="flex flex-col gap-1 text-xs" data-testid="rule-quarantine-list">
              {ruleQuarantine.map((row) => (
                <p key={row.id} className="break-all text-muted-foreground">
                  {row.engine} · {row.rules[0]?.name ?? t("securityReview.unnamedRule")} · {row.rule_count} · {row.digest.slice(0, 16)}…
                </p>
              ))}
            </div>
          </CardContent>
        </Card>
      )}
      {canWrite && (
        <Card>
          <CardHeader>
            <CardTitle className="text-base">{t("securityReview.honeypotTitle")}</CardTitle>
            <CardDescription>{t("securityReview.honeypotHint")}</CardDescription>
          </CardHeader>
          <CardContent className="flex flex-col gap-2">
            <textarea className="min-h-20 rounded-md border bg-background p-2 font-mono text-xs" data-testid="honeypot-input"
              value={honeypotText} onChange={(e) => setHoneypotText(e.target.value)} disabled={busy} />
            <Button type="button" variant="outline" data-testid="assess-honeypot"
              disabled={busy || !honeypotText.trim()} onClick={() => void assessHoneypot()}>
              {t("securityReview.assessHoneypot")}
            </Button>
            <Label htmlFor="honeypot-asset-id">{t("securityReview.honeypotAssetID")}</Label>
            <Input id="honeypot-asset-id" type="number" min={1} data-testid="honeypot-asset-id"
              value={honeypotAsset} onChange={(e) => { setHoneypotAsset(e.target.value); setHoneypotReviews([]); }}
              disabled={busy} />
            <div className="flex gap-2">
              <Button type="button" variant="outline" data-testid="save-honeypot"
                disabled={busy || !honeypotAsset || !honeypotText.trim()} onClick={() => void recordHoneypot()}>
                {t("securityReview.honeypotSave")}
              </Button>
              <Button type="button" variant="outline" data-testid="list-honeypot"
                disabled={busy || !honeypotAsset} onClick={() => void listHoneypot()}>
                {t("securityReview.honeypotList")}
              </Button>
            </div>
            {honeypotReviews.map((row) => (
              <div key={row.id} className="flex flex-col gap-1 border-t pt-2 text-xs"
                data-testid="honeypot-review-row" data-review-id={row.id} data-status={row.status}>
                <p>{t("securityReview.honeypotReviewRow", {
                  id: row.id, asset: row.asset_id, score: row.score, level: row.level, status: row.status,
                })}</p>
                {row.review_reason && <p>{row.review_reason}</p>}
                <Button type="button" variant="ghost" data-testid="read-honeypot"
                  disabled={busy} onClick={() => void readHoneypot(row.id)}>{t("securityReview.honeypotRead")}</Button>
                {row.status === "pending" && canApprove && (
                  <>
                    <Input data-testid="honeypot-review-reason" aria-label={t("securityReview.honeypotReviewReason")}
                      value={honeypotReasons[row.id] ?? ""} disabled={busy}
                      onChange={(e) => setHoneypotReasons((prev) => ({ ...prev, [row.id]: e.target.value }))} />
                    <div className="flex gap-2">
                      <Button type="button" data-testid="confirm-honeypot" disabled={busy || !honeypotReasons[row.id]?.trim()}
                        onClick={() => void reviewHoneypot(row.id, "confirmed")}>{t("securityReview.honeypotConfirm")}</Button>
                      <Button type="button" variant="outline" data-testid="dismiss-honeypot" disabled={busy || !honeypotReasons[row.id]?.trim()}
                        onClick={() => void reviewHoneypot(row.id, "dismissed")}>{t("securityReview.honeypotDismiss")}</Button>
                    </div>
                  </>
                )}
              </div>
            ))}
            {honeypotResult && (
              <div className="flex flex-col gap-1 text-xs" data-testid="honeypot-result" data-level={honeypotResult.level}>
                <p className="text-muted-foreground">
                  {t("securityReview.honeypotSummary", { score: honeypotResult.score, level: honeypotResult.level })}
                </p>
                {honeypotResult.signals.map((signal) => (
                  <p key={signal} className="text-muted-foreground">{signal}</p>
                ))}
              </div>
            )}
          </CardContent>
        </Card>
      )}
      {canWrite && (
        <Card>
          <CardHeader>
            <CardTitle className="text-base">{t("securityReview.safetyLab")}</CardTitle>
            <CardDescription>{t("securityReview.safetyLabHint")}</CardDescription>
          </CardHeader>
          <CardContent className="flex flex-col gap-2">
            <Button type="button" variant="outline" data-testid="run-safety-lab" disabled={busy} onClick={() => void runLab()}>
              {t("securityReview.runSafetyLab")}
            </Button>
            {labReport && (
              <div className="flex flex-col gap-1 text-xs" data-testid="safety-lab-result" data-failed={labReport.failed}>
                <p className="text-muted-foreground">
                  {t("securityReview.safetyLabSummary", { passed: labReport.passed, failed: labReport.failed })}
                </p>
                {labReport.outcomes.map((outcome) => (
                  <p key={`${outcome.id}-v${outcome.version}`} className={outcome.status === "passed" ? "text-emerald-500" : "text-destructive"}
                    data-testid="safety-lab-scenario" data-version={outcome.version} data-risk={outcome.risk_score}>
                    {t("securityReview.safetyLabCase", {
                      id: outcome.id, version: outcome.version, status: outcome.status,
                      actual: outcome.actual_action, expected: outcome.expected_action,
                      score: outcome.risk_score, minimum: outcome.min_risk,
                    })}{outcome.detail ? ` · ${outcome.detail}` : ""}
                  </p>
                ))}
              </div>
            )}
          </CardContent>
        </Card>
      )}
      {revisions.map((change) => (
        <Card key={change.id} data-testid="revision-row" data-revision-id={change.id} data-status={change.status} data-group-id={change.group_id}>
          <CardHeader>
            <CardTitle className="text-base">{change.body.title} · #{change.id} v{change.revision}</CardTitle>
            <CardDescription>{change.status} · {change.group_id}</CardDescription>
          </CardHeader>
          <CardContent className="flex gap-2">
            {canWrite && userID === change.author_id &&
              !revisions.some((other) => other.group_id === change.group_id && other.revision > change.revision) && (
              <Button type="button" variant="outline" disabled={busy} onClick={() => loadRevision(change)}>
                {t("securityReview.revise")}
              </Button>
            )}
            {canApprove && userID !== change.author_id &&
              (change.status === "draft" || change.status === "pending_approval") && (
                <>
                  <Button type="button" data-testid="approve-revision" disabled={busy} onClick={() => void decide(change.id, true)}>
                    {t("securityReview.approve")}
                  </Button>
                  <Button type="button" variant="outline" data-testid="reject-revision" disabled={busy} onClick={() => void decide(change.id, false)}>
                    {t("securityReview.reject")}
                  </Button>
                </>
              )}
            {change.status === "approved" &&
              !revisions.some((other) => other.group_id === change.group_id && other.revision > change.revision) &&
              canApprove && (
                <Button type="button" variant="outline" data-testid="evaluate-gate" disabled={busy} onClick={() => void evaluateGate(change)}>
                  {t("securityReview.gate")}
                </Button>
              )}
            {change.status === "approved" &&
              !revisions.some((other) => other.group_id === change.group_id && other.revision > change.revision) &&
              kind === "validation_plan" && canWrite &&
              !runs.some((run) => run.revision_id === change.id) && (
                <Button type="button" data-testid="execute-validation" disabled={busy} onClick={() => void execute(change)}>
                  {t("securityReview.execute")}
                </Button>
              )}
            {change.status === "approved" &&
              !revisions.some((other) => other.group_id === change.group_id && other.revision > change.revision) &&
              !handoffs.some((h) => h.revision_id === change.id) &&
              (kind === "proposal" ? canApprove : canWrite) && (
                <Button type="button" variant="outline" data-testid="request-gates" disabled={busy} onClick={() => void handoff(change)}>
                  {t(kind === "proposal" ? "securityReview.requestGates" : "securityReview.openEvidence")}
                </Button>
              )}
          </CardContent>
          {gates.filter((gate) => gate.revision_id === change.id).slice(0, 1).map((gate) => (
            <CardContent key={`gate-${gate.id}`} className="flex flex-col gap-1" data-testid="gate-result" data-status={gate.status}>
              <p className={gate.status === "ready" ? "text-emerald-500 text-sm" : "text-amber-500 text-sm"}>
                {gate.status === "ready" ? t("securityReview.gateReady") : t("securityReview.gateBlocked")}
              </p>
              {gate.checks.map((check) => (
                <p key={check.name} className="text-muted-foreground text-xs">
                  {t("securityReview.gateCheck", {
                    name: check.name,
                    status: check.passed ? t("securityReview.gatePass") : t("securityReview.gateFail"),
                  })}
                  {check.detail && ` · ${check.detail}`}
                </p>
              ))}
            </CardContent>
          ))}
        </Card>
      ))}
      {canExport && (
        <Button type="button" variant="outline" data-testid="export-audit" disabled={busy} onClick={() => void exportAudit()}>
          {t("securityReview.exportAudit")}
        </Button>
      )}
      {auditLogs.map((log) => (
        <Card key={`audit-${log.id}`} data-testid="audit-log" data-action={log.action}>
          <CardHeader>
            <CardTitle className="text-base">{t("securityReview.auditEntry")} #{log.id} · {log.action}</CardTitle>
            <CardDescription>{log.actor} · {log.result} · {log.created_at}</CardDescription>
          </CardHeader>
          <CardContent className="text-muted-foreground text-sm">{log.message}</CardContent>
        </Card>
      ))}
      {runs.map((run) => (
        <Card key={`run-${run.id}`} data-testid="validation-run" data-run-status={run.status}>
          <CardHeader>
            <CardTitle className="text-base">{t("securityReview.run")} #{run.id} · {t("securityReview.revision", { id: run.revision_id })}</CardTitle>
            <CardDescription>{t(`securityReview.states.${run.status}`, { defaultValue: run.status })} · {run.created_at}</CardDescription>
          </CardHeader>
          <CardContent className="flex flex-col gap-1 text-xs">
            <p className="text-muted-foreground">
              {t("securityReview.runCounts", { passed: run.passed, failed: run.failed, unsupported: run.unsupported })}
            </p>
            {(run.case_results ?? []).map((result) => (
              <p key={result.case} data-testid="validation-case" data-case={result.case} data-status={result.status}
                className={validationCaseTone(result.status)}>
                {result.case} · {result.status}{result.detail ? ` · ${result.detail}` : ""}
              </p>
            ))}
          </CardContent>
        </Card>
      ))}
      {handoffs.map((h) => (
        <Card key={h.id} data-testid="handoff-row" data-handoff-id={h.id} data-status={h.status}>
          <CardHeader>
            <CardTitle className="text-base">{t("securityReview.handoff")} #{h.id} · {t("securityReview.revision", { id: h.revision_id })}</CardTitle>
            <CardDescription>{t(`securityReview.states.${h.status}`)} · {h.created_at}</CardDescription>
          </CardHeader>
          {h.subject_kind === "validation_plan" && canWrite && (
            <CardContent className="flex flex-col gap-2">
              {h.status === "evidence_open" && (
                <Button type="button" variant="outline" data-testid="save-offline-evidence"
                  disabled={busy || !evidenceText.trim()} onClick={() => void importOfflineEvidence(h.id)}>
                  {t("securityReview.saveOfflineEvidence")}
                </Button>
              )}
              <Button type="button" variant="outline" data-testid="list-offline-evidence" disabled={busy}
                onClick={() => void listOfflineEvidence(h.id)}>{t("securityReview.listOfflineEvidence")}</Button>
              {(offlineEvidence[h.id] ?? []).map((row) => (
                <Button key={row.id} type="button" variant="ghost" data-testid="offline-evidence-row"
                  data-evidence-id={row.id} disabled={busy} onClick={() => void readOfflineEvidence(row.id)}>
                  {t("securityReview.offlineEvidenceRow", { id: row.id, format: row.format, count: row.record_count })}
                </Button>
              ))}
            </CardContent>
          )}
          {h.status === "evidence_open" && canWrite && (
            <CardContent className="flex flex-col gap-2">
              <Label htmlFor={`handoff-reason-${h.id}`}>{t("securityReview.closeReason")}</Label>
              <Input id={`handoff-reason-${h.id}`} data-testid="handoff-reason" value={closeReasons[h.id] ?? ""} disabled={busy}
                onChange={(event) => setCloseReasons((prev) => ({ ...prev, [h.id]: event.target.value }))} />
              <div className="flex gap-2">
                <Button type="button" data-testid="close-evidence" disabled={busy || !closeReasons[h.id]?.trim()} onClick={() => void closeEvidence(h.id, false)}>
                  {t("securityReview.closeEvidence")}
                </Button>
                <Button type="button" variant="outline" data-testid="cancel-evidence" disabled={busy || !closeReasons[h.id]?.trim()}
                  onClick={() => void closeEvidence(h.id, true)}>{t("securityReview.cancelEvidence")}</Button>
              </div>
            </CardContent>
          )}
          {h.close_reason && <CardContent className="text-muted-foreground text-sm">{h.close_reason}</CardContent>}
        </Card>
      ))}
    </div>
  );
}
