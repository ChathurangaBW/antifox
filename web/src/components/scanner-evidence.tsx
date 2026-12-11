"use client";

import { useEffect, useState, type FormEvent } from "react";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { api } from "@/lib/api";
import type { RBACUser, ScannerEvidencePage } from "@/lib/types";

const sources = {
  nuclei: { label: "Nuclei", kind: "Match awaiting review", format: "JSONL: matched-at and template-id" },
  "nuclei-templates": { label: "Nuclei Templates", kind: "Template provenance", format: "Reviewer-curated JSONL manifest: id per entry" },
  httpx: { label: "httpx", kind: "Endpoint observation", format: "JSONL: url" },
  subfinder: { label: "Subfinder", kind: "Candidate hostname", format: "JSONL: host" },
  katana: { label: "Katana", kind: "Observed route", format: "JSONL: request.endpoint" },
  naabu: { label: "Naabu", kind: "Port observation", format: "JSONL: host or ip, and port" },
  cvemap: { label: "CVEMap", kind: "CVE reference", format: "JSON array or JSONL: cve_id per record" },
};
type EvidenceSource = keyof typeof sources;

export function ScannerEvidence({ taskId }: { taskId: string }) {
  const [page, setPage] = useState<ScannerEvidencePage>();
  const [tool, setTool] = useState<EvidenceSource>("nuclei");
  const [message, setMessage] = useState("");
  const [busy, setBusy] = useState(false);
  const [raw, setRaw] = useState<{ id: string; text: string }>();
  const [user, setUser] = useState("");
  const [accounts, setAccounts] = useState<RBACUser[]>();
  const canManage = page?.can_manage === true;

  useEffect(() => {
    let active = true;
    api.scannerEvidence(taskId).then(
      (result) => { if (active) setPage(result); },
      (error: Error) => { if (active) setMessage(error.message); },
    );
    return () => { active = false; };
  }, [taskId]);

  useEffect(() => {
    if (!canManage) return;
    let active = true;
    api.rbacUsers().then(
      (result) => { if (active) setAccounts(result.filter((account) => account.enabled)); },
      (error: Error) => { if (active) setMessage(error.message); },
    );
    return () => { active = false; };
  }, [canManage]);

  async function perform(action: () => Promise<void>) {
    setBusy(true);
    setMessage("");
    try {
      await action();
    } catch (error) {
      setMessage(error instanceof Error ? error.message : "Scanner evidence request failed");
    } finally {
      setBusy(false);
    }
  }

  async function upload(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const form = event.currentTarget;
    const values = new FormData(form);
    const file = values.get("evidence");
    if (!(file instanceof File) || !file.size || file.size > 4 * 1024 * 1024) {
      setMessage("Choose a nonempty JSONL export up to 4 MiB.");
      return;
    }
    const metadata = new URLSearchParams({ tool });
    for (const key of ["run", "version", "revision"]) {
      const value = values.get(key);
      if (typeof value === "string") metadata.set(key, value);
    }
    await perform(async () => {
      const result = await api.importScannerEvidence(taskId, metadata, file);
      setMessage(`Imported ${result.inserted}; skipped ${result.already_present} already present.`);
      setRaw(undefined);
      setPage(await api.scannerEvidence(taskId));
    });
  }

  async function changeReviewer(granted: boolean) {
    await perform(async () => {
      await api.setScannerReviewer(taskId, user.trim(), granted);
      setMessage(granted ? "Task scanner evidence access granted." : "Task scanner evidence access revoked.");
    });
  }

  async function loadPage(before = "") {
    await perform(async () => {
      setRaw(undefined);
      setPage(await api.scannerEvidence(taskId, before));
    });
  }

  return (
    <Card>
      <CardHeader>
        <CardTitle>Scanner evidence</CardTitle>
        <CardDescription>Review saved ProjectDiscovery evidence. An observation or scanner match is not a confirmed finding.</CardDescription>
      </CardHeader>
      <CardContent className="space-y-4 text-sm">
        {message && <p role="status">{message}</p>}
        {page?.can_import && (
          <form className="grid gap-2 sm:grid-cols-2" onSubmit={upload}>
            <label>Scanner
              <select className="block rounded border bg-background p-2" value={tool} onChange={(event) => setTool(event.target.value as EvidenceSource)}>
                {Object.entries(sources).map(([id, source]) => <option key={id} value={id}>{source.label}</option>)}
              </select>
            </label>
            <label>Run ID<Input name="run" required maxLength={128} placeholder="Reuse for retries" /></label>
            <label>Scanner version (optional)<Input name="version" maxLength={128} /></label>
            {(tool === "nuclei" || tool === "nuclei-templates") && <label>Template revision (optional)<Input name="revision" maxLength={128} /></label>}
            <label>Redacted export<Input name="evidence" type="file" accept={tool === "cvemap" ? ".json,.jsonl,.ndjson" : ".jsonl,.ndjson"} required />
              <span className="text-xs text-muted-foreground">{sources[tool].format}</span>
            </label>
            <Button type="submit" className="self-end" disabled={busy}>Import evidence</Button>
          </form>
        )}
        {canManage && (
          <div className="flex flex-wrap items-end gap-2">
            <label>Reviewer account
              <select className="block rounded border bg-background p-2" value={user} onChange={(event) => setUser(event.target.value)}>
                <option value="">Choose an account</option>
                {accounts?.map((account) => <option key={account.id} value={account.id}>{account.username}</option>)}
              </select>
            </label>
            <Button variant="outline" disabled={busy || !user} onClick={() => changeReviewer(true)}>Grant access</Button>
            <Button variant="outline" disabled={busy || !user} onClick={() => changeReviewer(false)}>Revoke access</Button>
          </div>
        )}
        {page && page.items.length === 0 && <p>No scanner records on this page.</p>}
        <ul className="divide-y">
          {page?.items.map((item) => (
            <li key={item.id} className="space-y-1 py-2">
              <div className="font-medium">{sources[item.tool]?.kind ?? "Observation"}</div>
              <div dir="ltr" className="break-all">{item.target}</div>
              <div className="break-all text-muted-foreground">
                Run {item.run} · {item.tool} {item.version || "(version unknown)"}
                {item.template && ` · ${item.template} · Revision ${item.revision || "unknown"}`}
                {" · "}{new Date(item.imported_at).toLocaleString()}
                {" · "}<span title={item.group_id}>Group {item.group_id.slice(0, 12)}</span>
              </div>
              <Button size="sm" variant="outline" disabled={busy} onClick={() => perform(async () => {
                if (raw?.id === item.id) {
                  setRaw(undefined);
                } else {
                  setRaw({ id: item.id, text: (await api.scannerEvidenceRaw(taskId, item.id)).raw });
                }
              })}>{raw?.id === item.id ? "Hide original" : "View original as text"}</Button>
              {raw?.id === item.id && <pre dir="ltr" className="max-h-80 overflow-auto whitespace-pre-wrap break-all">{raw.text}</pre>}
            </li>
          ))}
        </ul>
        {page && <Button variant="outline" disabled={busy} onClick={() => loadPage()}>Refresh from latest</Button>}
        {page?.next && <Button variant="outline" className="ml-2" disabled={busy} onClick={() => loadPage(page.next)}>Older records</Button>}
      </CardContent>
    </Card>
  );
}
