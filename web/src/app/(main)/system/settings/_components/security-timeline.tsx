"use client";

import * as React from "react";
import { useTranslation } from "react-i18next";
import { toast } from "sonner";

import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { usePermissions } from "@/hooks/use-permissions";
import { api } from "@/lib/api";
import type { SecurityTimelineSegment } from "@/lib/types";

// Sealing only appends a hash-chain record over security audit rows. It never
// changes a policy, so the UI exposes no apply or replay action.
function timelineStatus(segments: number, verified: boolean, t: (key: string) => string): string {
  if (segments === 0) return t("settings.timeline.empty");
  return verified ? t("settings.timeline.verified") : t("settings.timeline.broken");
}

export function SecurityTimeline() {
  const { t } = useTranslation();
  const { ready, has } = usePermissions();
  const canRead = ready && has("security:read");
  const canWrite = ready && has("security:write");
  const [segments, setSegments] = React.useState<SecurityTimelineSegment[]>([]);
  const [verified, setVerified] = React.useState(false);
  const [busy, setBusy] = React.useState(false);

  const reload = React.useCallback(async () => {
    const status = await api.securityTimeline();
    setSegments(status.segments);
    setVerified(status.verified);
  }, []);

  React.useEffect(() => {
    if (!canRead) return;
    void reload().catch((error: Error) => toast.error(error.message));
  }, [canRead, reload]);

  async function seal() {
    if (!canWrite || busy) return;
    setBusy(true);
    try {
      await api.securitySealTimeline();
      await reload();
      toast.success(t("settings.timeline.sealed"));
    } catch (error) {
      toast.error((error as Error).message);
    } finally {
      setBusy(false);
    }
  }

  if (!canRead) return null;
  return (
    <Card className="max-w-2xl lg:max-w-none" data-testid="security-timeline">
      <CardHeader>
        <CardTitle className="text-base">{t("settings.timeline.title")}</CardTitle>
        <CardDescription>{t("settings.timeline.hint")}</CardDescription>
      </CardHeader>
      <CardContent className="flex flex-col gap-3">
        <p className={verified ? "text-emerald-500 text-xs" : "text-amber-500 text-xs"} data-testid="timeline-status">
          {timelineStatus(segments.length, verified, t)}
        </p>
        {canWrite && (
          <Button type="button" variant="outline" data-testid="seal-timeline" disabled={busy} onClick={() => void seal()}>
            {t("settings.timeline.seal")}
          </Button>
        )}
        {segments.map((segment) => (
          <div key={segment.id} className="flex flex-col gap-1 border-t pt-3" data-testid="timeline-segment">
            <p className="font-mono text-xs">{segment.hash.slice(0, 24)}…</p>
            <p className="text-muted-foreground text-xs">
              {t("settings.timeline.segment", {
                count: segment.audit_count,
                by: segment.sealed_by,
                at: segment.created_at,
              })}
            </p>
          </div>
        ))}
      </CardContent>
    </Card>
  );
}
