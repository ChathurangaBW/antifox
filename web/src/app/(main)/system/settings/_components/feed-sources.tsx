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
import type { SecurityIntelDecision, SecurityIntelIndicator, SecuritySource, TaxiiCollection } from "@/lib/types";

function tokenStateLabel(source: SecuritySource, t: (key: string) => string): string {
  if (source.auth_token_unreadable) return t("settings.feedSources.tokenUnreadable");
  if (source.auth_token_set) return t("settings.feedSources.tokenSet");
  return t("settings.feedSources.tokenMissing");
}

export function FeedSources() {
  const { t } = useTranslation();
  const { ready, has } = usePermissions();
  const canRead = ready && has("security:read");
  const canWrite = ready && has("security:write");
  const [sources, setSources] = React.useState<SecuritySource[]>([]);
  const [decisions, setDecisions] = React.useState<SecurityIntelDecision[]>([]);
  const [indicators, setIndicators] = React.useState<Record<number, SecurityIntelIndicator[]>>({});
  const [tagDrafts, setTagDrafts] = React.useState<Record<number, string>>({});
  const [overrideTags, setOverrideTags] = React.useState(false);
  const [name, setName] = React.useState("");
  const [sourceType, setSourceType] = React.useState<SecuritySource["source_type"]>("http");
  const [uri, setUri] = React.useState("");
  const [collectionId, setCollectionId] = React.useState("");
  const [collections, setCollections] = React.useState<Record<number, TaxiiCollection[]>>({});
  const [token, setToken] = React.useState("");
  const [rotation, setRotation] = React.useState<Record<number, string>>({});
  const [intervalDrafts, setIntervalDrafts] = React.useState<Record<number, string>>({});
  const [busy, setBusy] = React.useState(false);

  React.useEffect(() => {
    if (!canRead) return;
    void api.securitySources().then(setSources).catch((error: Error) => toast.error(error.message));
    void api.securityIntelDecisions().then(setDecisions).catch((error: Error) => toast.error(error.message));
  }, [canRead]);

  async function createSource() {
    if (!canWrite || busy) return;
    setBusy(true);
    try {
      await api.securityCreateSource({
        name: name.trim(), source_type: sourceType, source_uri: uri.trim(),
        collection_id: sourceType === "taxii" ? collectionId.trim() : "", auth_token: token.trim(),
      });
      setName("");
      setUri("");
      setCollectionId("");
      setToken("");
      setSources(await api.securitySources());
      toast.success(t("settings.feedSources.saved"));
    } catch (error) {
      toast.error((error as Error).message);
    } finally {
      setBusy(false);
    }
  }

  async function pullSource(source: SecuritySource) {
    if (!canWrite || busy) return;
    setBusy(true);
    try {
      await api.securityPullSource(source.id);
      setDecisions(await api.securityIntelDecisions());
      toast.success(t("settings.feedSources.pulled"));
    } catch (error) {
      toast.error((error as Error).message);
    } finally {
      setBusy(false);
    }
  }

  async function verdict(id: number, value: "allow" | "deny" | "promote") {
    if (!canWrite || busy) return;
    setBusy(true);
    try {
      await api.securityIntelVerdict(id, value, overrideTags);
      setDecisions(await api.securityIntelDecisions());
      toast.success(t("settings.feedSources.decided"));
    } catch (error) {
      toast.error((error as Error).message);
    } finally {
      setBusy(false);
    }
  }

  async function rollback(id: number) {
    if (!canWrite || busy) return;
    setBusy(true);
    try {
      await api.securityIntelRollback(id);
      setDecisions(await api.securityIntelDecisions());
      toast.success(t("settings.feedSources.decided"));
    } catch (error) {
      toast.error((error as Error).message);
    } finally {
      setBusy(false);
    }
  }

  async function discover(source: SecuritySource) {
    if (!canWrite || busy) return;
    setBusy(true);
    try {
      const found = await api.securityDiscoverSource(source.id);
      setCollections((prev) => ({ ...prev, [source.id]: found }));
      toast.success(t("settings.feedSources.discovered"));
    } catch (error) {
      toast.error((error as Error).message);
    } finally {
      setBusy(false);
    }
  }

  async function chooseCollection(source: SecuritySource, id: string) {
    if (!canWrite || busy) return;
    setBusy(true);
    try {
      await api.securitySetSourceCollection(source.id, id);
      setSources(await api.securitySources());
      setCollections((prev) => ({ ...prev, [source.id]: [] }));
      toast.success(t("settings.feedSources.collectionSaved"));
    } catch (error) {
      toast.error((error as Error).message);
    } finally {
      setBusy(false);
    }
  }

  async function showIndicators(row: SecurityIntelDecision) {
    if (busy) return;
    setBusy(true);
    try {
      const page = await api.securityIntelIndicators(row.id);
      setIndicators((prev) => ({ ...prev, [row.id]: page.indicators }));
      setTagDrafts((prev) => {
        const next = { ...prev };
        for (const indicator of page.indicators) next[indicator.id] = indicator.tags.join(", ");
        return next;
      });
    } catch (error) {
      toast.error((error as Error).message);
    } finally {
      setBusy(false);
    }
  }

  async function saveTags(indicator: SecurityIntelIndicator) {
    if (busy) return;
    setBusy(true);
    try {
      const tags = (tagDrafts[indicator.id] ?? "").split(",").map((v) => v.trim()).filter(Boolean);
      const updated = await api.securitySetIndicatorTags(indicator.id, tags);
      setIndicators((prev) => {
        const next: Record<number, SecurityIntelIndicator[]> = {};
        for (const [importID, rows] of Object.entries(prev)) {
          next[Number(importID)] = rows.map((row) => row.id === updated.id ? updated : row);
        }
        return next;
      });
      setTagDrafts((prev) => ({ ...prev, [updated.id]: updated.tags.join(", ") }));
    } catch (error) {
      toast.error((error as Error).message);
    } finally {
      setBusy(false);
    }
  }

  async function toggleSource(source: SecuritySource) {
    if (!canWrite || busy) return;
    setBusy(true);
    try {
      await api.securitySetSourceEnabled(source.id, !source.enabled);
      setSources(await api.securitySources());
      toast.success(t("settings.feedSources.saved"));
    } catch (error) {
      toast.error((error as Error).message);
    } finally {
      setBusy(false);
    }
  }

  async function saveInterval(source: SecuritySource) {
    const minutes = Number(intervalDrafts[source.id]);
    if (!canWrite || busy || !Number.isInteger(minutes) || minutes < 5 || minutes > 1440) return;
    setBusy(true);
    try {
      await api.securitySetSourceInterval(source.id, minutes * 60);
      setSources(await api.securitySources());
      setIntervalDrafts((prev) => {
        const next = { ...prev };
        delete next[source.id];
        return next;
      });
      toast.success(t("settings.feedSources.intervalSaved"));
    } catch (error) {
      toast.error((error as Error).message);
    } finally {
      setBusy(false);
    }
  }

  async function runDue() {
    if (!canWrite || busy) return;
    setBusy(true);
    try {
      const counts = await api.securityRunFeedPass();
      setSources(await api.securitySources());
      setDecisions(await api.securityIntelDecisions());
      toast.success(t("settings.feedSources.ranDue", { pulled: counts.pulled, failed: counts.failed }));
    } catch (error) {
      toast.error((error as Error).message);
    } finally {
      setBusy(false);
    }
  }

  async function replaceToken(source: SecuritySource) {
    if (!canWrite || busy) return;
    setBusy(true);
    try {
      await api.securityReplaceSourceCredential(source.id, rotation[source.id] ?? "");
      setRotation((prev) => ({ ...prev, [source.id]: "" }));
      setSources(await api.securitySources());
      toast.success(t("settings.feedSources.saved"));
    } catch (error) {
      toast.error((error as Error).message);
    } finally {
      setBusy(false);
    }
  }

  if (!canRead) return null;
  return (
    <Card className="max-w-2xl lg:max-w-none" data-testid="feed-sources">
      <CardHeader>
        <CardTitle className="text-base">{t("settings.feedSources.title")}</CardTitle>
        <CardDescription>{t("settings.feedSources.disabledHint")}</CardDescription>
      </CardHeader>
      <CardContent className="flex flex-col gap-4">
        {canWrite && (
          <div className="flex flex-col gap-2">
            <Label htmlFor="feed-name">{t("settings.feedSources.name")}</Label>
            <Input id="feed-name" data-testid="feed-name" value={name} onChange={(e) => setName(e.target.value)} disabled={busy} />
            <Label htmlFor="feed-uri">{t("settings.feedSources.uri")}</Label>
            <Input id="feed-uri" data-testid="feed-uri" type="url" value={uri} onChange={(e) => setUri(e.target.value)} disabled={busy} />
            <Label htmlFor="feed-type">{t("settings.feedSources.type")}</Label>
            <Select value={sourceType} onValueChange={(v) => setSourceType(v as SecuritySource["source_type"])} disabled={busy}>
              <SelectTrigger id="feed-type" data-testid="feed-type"><SelectValue /></SelectTrigger>
              <SelectContent>
                <SelectItem value="http" data-testid="feed-type-http">HTTP</SelectItem>
                <SelectItem value="taxii" data-testid="feed-type-taxii">TAXII 2.1</SelectItem>
                <SelectItem value="misp" data-testid="feed-type-misp">MISP</SelectItem>
              </SelectContent>
            </Select>
            {sourceType === "taxii" && (
              <>
                <Label htmlFor="feed-collection">{t("settings.feedSources.collection")}</Label>
                <Input id="feed-collection" data-testid="feed-collection" value={collectionId} onChange={(e) => setCollectionId(e.target.value)} disabled={busy} placeholder={t("settings.feedSources.collectionHint")} />
              </>
            )}
            <Label htmlFor="feed-token">{t("settings.feedSources.token")}</Label>
            <Input id="feed-token" data-testid="feed-token" type="password" autoComplete="off" value={token} onChange={(e) => setToken(e.target.value)} disabled={busy} />
            <Button type="button" data-testid="feed-add" disabled={busy || !name.trim() || !uri.trim() || (sourceType === "misp" && !token.trim())} onClick={() => void createSource()}>
              {t("settings.feedSources.add")}
            </Button>
            <Button type="button" variant="outline" data-testid="feed-run-due" disabled={busy} onClick={() => void runDue()}>
              {t("settings.feedSources.runDue")}
            </Button>
          </div>
        )}
        {sources.map((source) => (
          <div key={source.id} className="flex flex-col gap-2 border-t pt-3"
            data-testid="feed-source-row" data-source-id={source.id} data-enabled={source.enabled} data-type={source.source_type}>
            <p className="font-medium text-sm">{source.name} · {source.source_type}</p>
            <p className="break-all text-muted-foreground text-xs">{source.source_uri}</p>
            <p className="text-muted-foreground text-xs">
              {tokenStateLabel(source, t)}
              {" · "}{source.enabled ? t("settings.feedSources.enabled") : t("settings.feedSources.disabled")}
            </p>
            <p className="text-muted-foreground text-xs">
              {t("settings.feedSources.intervalMinutes")}: {source.poll_interval_seconds / 60}
            </p>
            {canWrite && (
              <div className="flex gap-2">
                <Input type="number" min={5} max={1440} step={1} data-testid="feed-interval-input"
                  aria-label={t("settings.feedSources.intervalMinutes")}
                  value={intervalDrafts[source.id] ?? String(source.poll_interval_seconds / 60)}
                  onChange={(e) => setIntervalDrafts((prev) => ({ ...prev, [source.id]: e.target.value }))} disabled={busy} />
                <Button type="button" variant="outline" data-testid="feed-interval-save"
                  disabled={busy || !Number.isInteger(Number(intervalDrafts[source.id])) ||
                    Number(intervalDrafts[source.id]) < 5 || Number(intervalDrafts[source.id]) > 1440}
                  onClick={() => void saveInterval(source)}>
                  {t("common.save")}
                </Button>
              </div>
            )}
            {source.last_status && (
              <p className="text-muted-foreground text-xs">
                {t("settings.feedSources.lastStatus", { status: source.last_status })}
                {source.consecutive_failures > 0 && ` · ${source.consecutive_failures}`}
                {source.last_error && ` · ${source.last_error}`}
              </p>
            )}
            {source.auth_token_unreadable && (
              <p role="alert" className="text-amber-500 text-xs">{t("settings.feedSources.recoveryHint")}</p>
            )}
            {source.source_type === "taxii" && (
              <div className="flex flex-col gap-2">
                <p className="text-muted-foreground text-xs">
                  {t("settings.feedSources.collection")}: {source.collection_id || t("settings.feedSources.collectionMissing")}
                </p>
                {canWrite && (
                  <>
                    <Button type="button" variant="outline" data-testid="feed-discover" disabled={busy || source.auth_token_unreadable} onClick={() => void discover(source)}>
                      {t("settings.feedSources.discover")}
                    </Button>
                    {(collections[source.id] ?? []).map((collection) => (
                      <Button key={collection.id} type="button" variant="ghost" size="sm" data-testid="feed-collection-option" data-collection-id={collection.id} disabled={busy || !collection.can_read}
                        onClick={() => void chooseCollection(source, collection.id)}>
                        {collection.title || collection.id} · {collection.id}
                      </Button>
                    ))}
                  </>
                )}
              </div>
            )}
            {canWrite && (
              <div className="flex gap-2">
                <Input type="password" autoComplete="off" data-testid="feed-rotate-input" aria-label={t("settings.feedSources.replace")} placeholder={t("settings.feedSources.replace")}
                  value={rotation[source.id] ?? ""} onChange={(e) => setRotation((prev) => ({ ...prev, [source.id]: e.target.value }))} disabled={busy} />
                <Button type="button" data-testid="feed-rotate-save" disabled={busy || !rotation[source.id]?.trim()} onClick={() => void replaceToken(source)}>
                  {t("common.save")}
                </Button>
                <Button type="button" variant="outline" data-testid="feed-pull" disabled={busy || source.auth_token_unreadable} onClick={() => void pullSource(source)}>
                  {t("settings.feedSources.pull")}
                </Button>
                <Button type="button" variant="outline" data-testid="feed-toggle" disabled={busy} onClick={() => void toggleSource(source)}>
                  {source.enabled ? t("settings.feedSources.disable") : t("settings.feedSources.enable")}
                </Button>
              </div>
            )}
          </div>
        ))}
        {decisions.map((row) => (
          <div key={row.id} className="flex flex-col gap-2 border-t pt-3"
            data-testid="feed-decision-row" data-decision-id={row.id} data-kind={row.kind}
            data-verdict={row.verdict} data-subject={row.subject}>
            <p className="text-sm">{row.subject} · {row.kind} · {row.verdict}
              {row.kind === "import" && row.indicator_count > 0 && ` · ${t("settings.feedSources.indicators", { count: row.indicator_count })}`}
            </p>
            {row.kind === "import" && row.indicator_count > 0 && (
              <div className="flex flex-col gap-1">
                <Button type="button" size="sm" variant="ghost" className="self-start" data-testid="show-indicators" disabled={busy}
                  onClick={() => void showIndicators(row)}>
                  {t("settings.feedSources.showIndicators")}
                </Button>
                {(indicators[row.id] ?? []).length > 0 && (
                  <div className="flex flex-col gap-1" data-testid="feed-indicators">
                    {(indicators[row.id] ?? []).map((indicator) => (
                      <div key={indicator.id} className="flex flex-wrap items-center gap-2"
                        data-testid="indicator-row" data-indicator-id={indicator.id} data-tags={indicator.tags.join(",")}>
                        <p className="break-all font-mono text-muted-foreground text-xs">
                          {indicator.kind} · {indicator.value}
                        </p>
                        <Input className="h-7 w-48 text-xs" data-testid="indicator-tags-input" value={tagDrafts[indicator.id] ?? ""} disabled={busy}
                          onChange={(event) => setTagDrafts((prev) => ({ ...prev, [indicator.id]: event.target.value }))} />
                        <Button type="button" size="sm" variant="ghost" data-testid="indicator-tags-save" disabled={busy}
                          onClick={() => void saveTags(indicator)}>
                          {t("common.save")}
                        </Button>
                      </div>
                    ))}
                  </div>
                )}
              </div>
            )}
            {canWrite && (row.kind === "import" || row.kind === "verdict") &&
              !decisions.some((other) => other.subject === row.subject && other.id > row.id) && (
              <div className="flex gap-2">
                {row.verdict !== "rolled_back" && (
                  <>
                    <Button type="button" variant="outline" data-testid="verdict-allow" disabled={busy} onClick={() => void verdict(row.id, "allow")}>{t("settings.feedSources.allow")}</Button>
                    <Button type="button" variant="outline" data-testid="verdict-deny" disabled={busy} onClick={() => void verdict(row.id, "deny")}>{t("settings.feedSources.deny")}</Button>
                    <Button type="button" variant="outline" data-testid="verdict-promote" disabled={busy} onClick={() => void verdict(row.id, "promote")}>{t("settings.feedSources.promote")}</Button>
                  </>
                )}
                {row.kind === "verdict" && (
                  <Button type="button" variant="outline" data-testid="verdict-rollback" disabled={busy} onClick={() => void rollback(row.id)}>{t("settings.feedSources.rollback")}</Button>
                )}
                <label className="flex items-center gap-1 text-xs">
                  <input type="checkbox" data-testid="verdict-override" checked={overrideTags} onChange={(event) => setOverrideTags(event.target.checked)} />
                  {t("settings.feedSources.overrideTags")}
                </label>
              </div>
            )}
          </div>
        ))}
      </CardContent>
    </Card>
  );
}
