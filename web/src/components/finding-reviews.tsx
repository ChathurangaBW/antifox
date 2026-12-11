"use client";

import * as React from "react";
import { useTranslation } from "react-i18next";
import { Button } from "@/components/ui/button";
import { api } from "@/lib/api";
import type { FindingReviewHistory, FindingReviewVerdict } from "@/lib/types";

const verdicts: FindingReviewVerdict[] = ["confirmed", "not_confirmed", "fix_confirmed", "fix_inconclusive"];

export function FindingReviews({ nodeId }: { nodeId: string }) {
  const { t, i18n } = useTranslation();
  const [history, setHistory] = React.useState<FindingReviewHistory>();
  const [verdict, setVerdict] = React.useState<FindingReviewVerdict>("confirmed");
  const [note, setNote] = React.useState("");
  const [saving, setSaving] = React.useState(false);
  const [reload, setReload] = React.useState(0);
  const [error, setError] = React.useState("");

  React.useEffect(() => {
    const request = new AbortController();
    api.findingReviews(nodeId, request.signal).then(
      (result) => { if (!request.signal.aborted) setHistory(result); },
      (reason: Error) => { if (!request.signal.aborted) setError(reason.message); },
    );
    return () => request.abort();
  }, [nodeId, reload]);

  function refresh() {
    setError("");
    setHistory(undefined);
    setReload((value) => value + 1);
  }

  async function submit(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!history || saving) return;
    setSaving(true);
    setError("");
    try {
      await api.recordFindingReview(nodeId, { verdict, note, evidence_version: history.evidence_version });
      setNote("");
      refresh();
    } catch (reason) {
      setError((reason as Error).message);
    } finally {
      setSaving(false);
    }
  }

  const isFix = verdict === "fix_confirmed" || verdict === "fix_inconclusive";
  const latest = history?.reviews[0];

  return (
    <section className="space-y-3 rounded-md border p-3 text-sm">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h3 className="font-semibold">{t("findings.review.title")}</h3>
        <Button variant="outline" size="sm" type="button" onClick={refresh} disabled={saving}>
          {t("findings.review.reload")}
        </Button>
      </div>
      {error && <p role="status" className="text-destructive">{error}</p>}
      {history && (
        <>
          <p className="text-muted-foreground">{t("findings.review.description")}</p>
          <p className="break-all">
            {t("findings.review.version")} <code title={history.evidence_version}>{history.evidence_version.slice(0, 12)}</code>
          </p>
          {latest && latest.evidence_version !== history.evidence_version && (
            <p role="status" className="font-medium">{t("findings.review.needsReview")}</p>
          )}
          <form onSubmit={submit} className="flex flex-col gap-2">
            <label className="flex flex-col gap-1">
              {t("findings.review.verdict")}
              <select value={verdict} onChange={(event) => setVerdict(event.target.value as FindingReviewVerdict)}
                className="rounded-md border bg-background p-2">
                {verdicts.map((value) => <option key={value} value={value}>{t(`findings.review.verdicts.${value}`)}</option>)}
              </select>
            </label>
            <label className="flex flex-col gap-1">
              {t("findings.review.note")}
              <textarea value={note} onChange={(event) => setNote(event.target.value)} required={isFix} maxLength={2000}
                rows={2} className="rounded-md border bg-background p-2" />
            </label>
            <Button className="self-start" size="sm" type="submit" disabled={saving}>
              {t("findings.review.record")}
            </Button>
          </form>
          {history.reviews.length > 0 && (
            <ol className="max-h-72 divide-y overflow-y-auto">
              {history.reviews.map((review) => (
                <li key={review.id} className="space-y-1 py-2">
                  <p className="font-medium">{t(`findings.review.verdicts.${review.verdict}`)}</p>
                  <p className="text-muted-foreground">
                    {review.reviewer} · {new Date(review.created_at).toLocaleString(i18n.resolvedLanguage)} ·{" "}
                    <code title={review.evidence_version}>{review.evidence_version.slice(0, 12)}</code>
                  </p>
                  {review.note && <p className="whitespace-pre-wrap break-words">{review.note}</p>}
                </li>
              ))}
            </ol>
          )}
        </>
      )}
    </section>
  );
}
