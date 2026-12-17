"use client";

import * as React from "react";
import { useTranslation } from "react-i18next";
import { toast } from "sonner";

import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Textarea } from "@/components/ui/textarea";
import { usePermissions } from "@/hooks/use-permissions";
import { api } from "@/lib/api";
import type { SecurityPolicyActivation, SecurityPolicyBundle, SecurityPolicyTrust, SecurityTrustManifest, TrustedPolicyKey } from "@/lib/types";

// Signature-verified bundles are review records only. Submitting one never
// installs a policy, so the UI deliberately exposes no "apply" action.
export function PolicyBundles() {
  const { t } = useTranslation();
  const { ready, has } = usePermissions();
  const canRead = ready && has("security:read");
  const canWrite = ready && has("security:write");
  const canAdmin = ready && has("security:admin");
  const [bundles, setBundles] = React.useState<SecurityPolicyBundle[]>([]);
  const [keys, setKeys] = React.useState<TrustedPolicyKey[]>([]);
  const [trust, setTrust] = React.useState<Record<number, SecurityPolicyTrust>>({});
  const [manifestText, setManifestText] = React.useState("");
  const [manifestSignature, setManifestSignature] = React.useState("");
  const [manifests, setManifests] = React.useState<SecurityTrustManifest[]>([]);
  const [activations, setActivations] = React.useState<SecurityPolicyActivation[]>([]);
  const [activationReason, setActivationReason] = React.useState("");
  const [bundle, setBundle] = React.useState("");
  const [signature, setSignature] = React.useState("");
  const [busy, setBusy] = React.useState(false);

  React.useEffect(() => {
    if (!canRead) return;
    void api.securityPolicyBundles().then(setBundles).catch((error: Error) => toast.error(error.message));
    void api.securityPolicyKeys().then(setKeys).catch(() => setKeys([]));
    void api.securityTrustManifests().then(setManifests).catch(() => setManifests([]));
    void api.securityPolicyActivations().then(setActivations).catch(() => setActivations([]));
  }, [canRead]);

  async function submit() {
    if (!canWrite || busy) return;
    setBusy(true);
    try {
      await api.securitySubmitPolicyBundle(bundle.trim(), signature.trim());
      setBundles(await api.securityPolicyBundles());
      setBundle("");
      setSignature("");
      toast.success(t("settings.policyBundles.saved"));
    } catch (error) {
      toast.error((error as Error).message);
    } finally {
      setBusy(false);
    }
  }

  async function checkTrust(row: SecurityPolicyBundle) {
    if (busy) return;
    setBusy(true);
    try {
      const report = await api.securityPolicyTrust(row.id);
      setTrust((prev) => ({ ...prev, [row.id]: report }));
    } catch (error) {
      toast.error((error as Error).message);
    } finally {
      setBusy(false);
    }
  }

  async function submitManifest() {
    if (busy || !manifestText.trim() || !manifestSignature.trim()) return;
    setBusy(true);
    try {
      await api.securitySubmitTrustManifest(manifestText.trim(), manifestSignature.trim());
      setManifests(await api.securityTrustManifests());
      setManifestText("");
      setManifestSignature("");
      toast.success(t("settings.policyBundles.manifestSaved"));
    } catch (error) {
      toast.error((error as Error).message);
    } finally {
      setBusy(false);
    }
  }

  async function activate(row: SecurityPolicyBundle) {
    if (busy || !canAdmin || !activationReason.trim()) return;
    setBusy(true);
    try {
      await api.securityActivatePolicyBundle(row.id, activationReason.trim());
      setActivations(await api.securityPolicyActivations());
      toast.success(t("settings.policyBundles.activated"));
    } catch (error) {
      toast.error((error as Error).message);
    } finally {
      setBusy(false);
    }
  }

  async function revoke(row: SecurityPolicyActivation) {
    if (busy || !canAdmin || !activationReason.trim()) return;
    setBusy(true);
    try {
      await api.securityRevokePolicyActivation(row.id, activationReason.trim());
      setActivations(await api.securityPolicyActivations());
      toast.success(t("settings.policyBundles.revoked"));
    } catch (error) {
      toast.error((error as Error).message);
    } finally {
      setBusy(false);
    }
  }

  if (!canRead) return null;
  return (
    <Card className="max-w-2xl lg:max-w-none" data-testid="policy-bundles">
      <CardHeader>
        <CardTitle className="text-base">{t("settings.policyBundles.title")}</CardTitle>
        <CardDescription>{t("settings.policyBundles.hint")}</CardDescription>
      </CardHeader>
      <CardContent className="flex flex-col gap-4">
        <div className="flex flex-col gap-1">
          <p className="text-sm font-medium">{t("settings.policyBundles.trustedKeys")}</p>
          {keys.length === 0
            ? <p className="text-muted-foreground text-xs">{t("settings.policyBundles.keysUnavailable")}</p>
            : keys.map((key) => (
              <p key={key.fingerprint} className="text-muted-foreground break-all font-mono text-xs">
                {t("settings.policyBundles.key", { algorithm: key.algorithm, fingerprint: key.fingerprint })}
              </p>
            ))}
        </div>
        {canWrite && (
          <div className="flex flex-col gap-2">
            <Label htmlFor="policy-bundle">{t("settings.policyBundles.bundle")}</Label>
            <Textarea id="policy-bundle" data-testid="policy-bundle-input" className="min-h-24 font-mono text-xs" value={bundle}
              onChange={(e) => setBundle(e.target.value)} disabled={busy} />
            <Label htmlFor="policy-signature">{t("settings.policyBundles.signature")}</Label>
            <Textarea id="policy-signature" data-testid="policy-signature-input" className="min-h-12 font-mono text-xs" value={signature}
              onChange={(e) => setSignature(e.target.value)} disabled={busy} />
            <Button type="button" data-testid="submit-policy-bundle" disabled={busy || !bundle.trim() || !signature.trim()} onClick={() => void submit()}>
              {t("settings.policyBundles.submit")}
            </Button>
          </div>
        )}
        <div className="flex flex-col gap-2 border-t pt-3">
          <p className="text-sm font-medium">{t("settings.policyBundles.trustManifests")}</p>
          {manifests.map((row) => (
            <p key={row.id} data-testid="trust-manifest-row" data-verified={row.verified}
              className={row.verified ? "text-xs text-emerald-500" : "text-xs text-amber-500"}>
              {row.digest.slice(0, 16)}… · {row.key_count}/{row.bundle_count} · {row.verified ? t("settings.policyBundles.trusted") : t("settings.policyBundles.untrusted")}
            </p>
          ))}
          {canWrite && (
            <>
              <Textarea data-testid="trust-manifest-input" className="min-h-20 font-mono text-xs"
                value={manifestText} onChange={(e) => setManifestText(e.target.value)} disabled={busy} />
              <Textarea data-testid="trust-manifest-signature" className="min-h-10 font-mono text-xs"
                value={manifestSignature} onChange={(e) => setManifestSignature(e.target.value)} disabled={busy} />
              <Button type="button" data-testid="submit-trust-manifest"
                disabled={busy || !manifestText.trim() || !manifestSignature.trim()}
                onClick={() => void submitManifest()}>
                {t("settings.policyBundles.submitManifest")}
              </Button>
            </>
          )}
        </div>
        {bundles.map((row) => (
          <div key={row.id} className="flex flex-col gap-1 border-t pt-3" data-testid="policy-bundle-row">
            <p className="text-sm font-medium">{row.policy_id} · v{row.version} · {row.status}</p>
            <p className="text-muted-foreground break-all text-xs">{row.digest}</p>
            <p className="text-muted-foreground text-xs">
              {t("settings.policyBundles.summary", {
                count: row.policy_count,
                signer: row.signer.slice(0, 16),
                expires: row.expires_at,
              })}
            </p>
            <div className="flex flex-wrap items-center gap-2">
              <Button type="button" size="sm" variant="outline" data-testid="policy-trust" disabled={busy}
                onClick={() => void checkTrust(row)}>
                {t("settings.policyBundles.trustCheck")}
              </Button>
              {trust[row.id] && (
                <span className={trust[row.id].trusted ? "text-xs text-emerald-500" : "text-xs text-amber-500"}
                  data-testid="policy-trust-result" data-trusted={trust[row.id].trusted}>
                  {trust[row.id].trusted ? t("settings.policyBundles.trusted") : t("settings.policyBundles.untrusted")}
                  {trust[row.id].reason ? ` · ${trust[row.id].reason}` : ""}
                </span>
              )}
              {canAdmin && (
                <Button type="button" size="sm" variant="outline" data-testid="policy-activate"
                  disabled={busy || !activationReason.trim()} onClick={() => void activate(row)}>
                  {t("settings.policyBundles.activate")}
                </Button>
              )}
            </div>
          </div>
        ))}
        <div className="flex flex-col gap-2 border-t pt-3">
          <p className="text-sm font-medium">{t("settings.policyBundles.activations")}</p>
          <Input data-testid="activation-reason" value={activationReason} disabled={busy}
            placeholder={t("settings.policyBundles.activationReason")}
            onChange={(event) => setActivationReason(event.target.value)} />
          {activations.map((row) => (
            <div key={row.id} data-testid="activation-row" data-status={row.status} className="flex flex-col gap-1 border-t pt-2">
              <p className={row.status === "active" ? "text-xs text-emerald-500" : "text-xs text-muted-foreground"}>
                {row.status} · {row.policy_count} · {row.reason}
              </p>
              {row.status === "active" && canAdmin && (
                <Button type="button" size="sm" variant="outline" data-testid="revoke-activation"
                  disabled={busy || !activationReason.trim()} onClick={() => void revoke(row)}>
                  {t("settings.policyBundles.revoke")}
                </Button>
              )}
            </div>
          ))}
        </div>
      </CardContent>
    </Card>
  );
}
