"use client";

import * as React from "react";
import { useTranslation } from "react-i18next";
import { Button } from "@/components/ui/button";
import { api } from "@/lib/api";
import type { Finding } from "@/lib/types";

export function FindingGroup({ finding, onChanged }: { finding: Finding; onChanged?: () => void }) {
  const { t } = useTranslation();
  const [choices, setChoices] = React.useState<Finding[]>();
  const [target, setTarget] = React.useState("");
  const [primary, setPrimary] = React.useState(finding.primary_node_id || "");
  const [busy, setBusy] = React.useState(false);
  const [error, setError] = React.useState("");
  const nodeId = finding.node_id;
  const taskId = finding.task_id;
  if (!nodeId || !taskId) return null;

  async function loadChoices() {
    setError("");
    setBusy(true);
    try {
      const findings = await api.findings(taskId);
      setChoices(findings.filter((item) => item.node_id && item.node_id !== nodeId));
    } catch (reason) {
      setError((reason as Error).message);
    } finally {
      setBusy(false);
    }
  }

  async function update(next: string) {
    if (!nodeId) return;
    setError("");
    setBusy(true);
    try {
      const result = await api.setFindingGroup(nodeId, next);
      setPrimary(result.primary_node_id);
      setTarget("");
      setChoices(undefined);
      onChanged?.();
    } catch (reason) {
      setError((reason as Error).message);
    } finally {
      setBusy(false);
    }
  }

  return (
    <section className="space-y-2 rounded-md border p-3 text-sm">
      <h3 className="font-semibold">{t("findings.group.title")}</h3>
      {primary && <p>{t("findings.group.member", { id: primary })}</p>}
      {error && <p role="status" className="text-destructive">{error}</p>}
      {choices ? (
        <div className="flex flex-wrap gap-2">
          <select aria-label={t("findings.group.choose")} value={target} onChange={(event) => setTarget(event.target.value)}
            className="max-w-full rounded-md border bg-background p-2">
            <option value="">{t("findings.group.choose")}</option>
            {choices.map((item) => <option key={item.node_id} value={item.node_id}>{item.summary || item.vulnclass} (#{item.node_id})</option>)}
          </select>
          <Button size="sm" disabled={busy || !target} onClick={() => void update(target)}>{t("findings.group.save")}</Button>
        </div>
      ) : (
        <Button variant="outline" size="sm" disabled={busy} onClick={() => void loadChoices()}>{t("findings.group.choose")}</Button>
      )}
      {primary && (
        <Button variant="ghost" size="sm" disabled={busy} onClick={() => void update("")}>{t("findings.group.remove")}</Button>
      )}
    </section>
  );
}
