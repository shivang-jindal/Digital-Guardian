/**
 * Encrypted vault (paid feature).
 *
 * Stores notes and files encrypted with the OS credential store. Entries are
 * created, listed, read and deleted through IPC; plaintext never touches disk.
 */

import { useCallback, useEffect, useRef, useState } from "react";
import { Button, Card, EmptyState, ErrorBanner, Modal, PageHeader, PaidFeatureGate, ScopeNotice, Spinner } from "../components/ui";
import { api } from "../lib/api";
import type { VaultEntry, VaultReadResult } from "../lib/api";

export function Vault() {
  const [status, setStatus] = useState<{ active: boolean; tier: string } | null>(null);
  const [entries, setEntries] = useState<VaultEntry[] | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [selected, setSelected] = useState<VaultReadResult | null>(null);
  const [showCreate, setShowCreate] = useState(false);

  const loadStatus = useCallback(async () => {
    try {
      const s = await api.getLicenseStatus();
      setStatus({ active: s.active, tier: s.tier });
    } catch {
      setStatus({ active: false, tier: "none" });
    }
  }, []);

  const loadEntries = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const r = await api.listVaultEntries();
      setEntries(r.entries);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not load vault entries.");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadStatus();
  }, [loadStatus]);

  // Read the vault only once the tier is known to allow it. Calling it on a
  // free install produced an error banner for something the gate above already
  // explains in plain words.
  useEffect(() => {
    if (status?.tier === "supporter") void loadEntries();
  }, [status, loadEntries]);

  const openEntry = async (id: string) => {
    setError(null);
    try {
      const r = await api.readVaultEntry({ id });
      setSelected(r);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not read that entry.");
    }
  };

  const removeEntry = async (id: string) => {
    setError(null);
    try {
      await api.deleteVaultEntry({ id });
      if (selected?.id === id) setSelected(null);
      await loadEntries();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not delete that entry.");
    }
  };

  return (
    <>
      <PageHeader
        title="Encrypted vault"
        description="Store notes and files encrypted with your operating system's credential store. Paid feature."
        action={
          status?.tier === "supporter" ? (
            <Button onClick={() => setShowCreate(true)}>New entry</Button>
          ) : undefined
        }
      />

      <div className="max-w-2xl space-y-5">
        {status && status.tier !== "supporter" && (
          <PaidFeatureGate feature="Encrypted vault" />
        )}
        {error && <ErrorBanner message={error} onRetry={loadEntries} />}

        {loading && <Spinner label="Loading vault" />}

        {!loading && entries && entries.length === 0 && !error && (
          <EmptyState
            title="Vault is empty"
            body="Create a note or add a file. Everything is encrypted with your OS credential store - never plaintext on disk."
            action={<Button onClick={() => setShowCreate(true)}>Create first entry</Button>}
          />
        )}

        {!loading && entries && entries.length > 0 && (
          <Card className="!p-0">
            <ul className="divide-y divide-line">
              {entries.map((entry) => (
                <li
                  key={entry.id}
                  className="flex flex-wrap items-center justify-between gap-3 px-5 py-3 transition-colors hover:bg-sunk/60"
                >
                  <div className="min-w-0 flex-1">
                    <div className="truncate text-[13.5px] font-medium text-ink">{entry.title}</div>
                    <div className="mt-1 flex flex-wrap items-center gap-2 text-[11.5px] text-ink-4">
                      <span className="dg-badge dg-badge-neutral">
                        {entry.type === "note" ? "Note" : "File"}
                      </span>
                      <span className="truncate">
                        {entry.type === "file" && entry.fileName ? `${entry.fileName} · ` : ""}
                        {new Date(entry.updatedAt).toLocaleDateString()}
                      </span>
                    </div>
                  </div>
                  <div className="flex shrink-0 gap-2">
                    <Button variant="secondary" onClick={() => openEntry(entry.id)}>
                      Open
                    </Button>
                    <Button
                      variant="danger"
                      onClick={() => {
                        if (window.confirm(`Delete "${entry.title}" from the vault? This cannot be undone.`)) {
                          void removeEntry(entry.id);
                        }
                      }}
                    >
                      Delete
                    </Button>
                  </div>
                </li>
              ))}
            </ul>
          </Card>
        )}

        {selected && (
          <Modal title={selected.title} onClose={() => setSelected(null)}>
            {selected.type === "note" ? (
              <pre className="whitespace-pre-wrap break-words border border-line bg-sunk p-4 text-[13px] leading-relaxed text-ink">
                {selected.content}
              </pre>
            ) : (
              <div className="space-y-3">
                <p className="text-[13px] text-ink-3">
                  {selected.fileName} · {selected.fileSize?.toLocaleString()} bytes
                </p>
                {selected.fileData && (
                  <Button
                    variant="secondary"
                    onClick={() => {
                      if (!selected.fileData || !selected.fileName) return;
                      const binary = atob(selected.fileData);
                      const bytes = new Uint8Array(binary.length);
                      for (let i = 0; i < binary.length; i += 1) bytes[i] = binary.charCodeAt(i);
                      const blob = new Blob([bytes]);
                      const url = URL.createObjectURL(blob);
                      const a = document.createElement("a");
                      a.href = url;
                      a.download = selected.fileName;
                      document.body.appendChild(a);
                      a.click();
                      document.body.removeChild(a);
                      URL.revokeObjectURL(url);
                    }}
                  >
                    Download file
                  </Button>
                )}
              </div>
            )}
          </Modal>
        )}

        {showCreate && (
          <CreateEntryModal
            onClose={() => setShowCreate(false)}
            onCreated={() => {
              setShowCreate(false);
              void loadEntries();
            }}
          />
        )}

        <ScopeNotice>
          <strong>What this means.</strong> Vault entries are encrypted with your operating system&apos;s
          credential store (DPAPI on Windows, Keychain on macOS, libsecret on Linux). They can only be decrypted
          by this application on this machine. There is no plaintext fallback - if OS encryption is unavailable,
          the vault cannot be used.
        </ScopeNotice>
      </div>
    </>
  );
}

function CreateEntryModal({
  onClose,
  onCreated,
}: {
  onClose: () => void;
  onCreated: () => void;
}) {
  const fileInputRef = useRef<HTMLInputElement>(null);
  const [type, setType] = useState<"note" | "file">("note");
  const [title, setTitle] = useState("");
  const [content, setContent] = useState("");
  const [file, setFile] = useState<File | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const submit = async () => {
    if (!title.trim()) {
      setError("Give the entry a title.");
      return;
    }
    if (type === "file" && !file) {
      setError("Choose a file to store.");
      return;
    }
    setBusy(true);
    setError(null);
    try {
      if (type === "note") {
        await api.createVaultEntry({ title, type: "note", content });
      } else if (file) {
        const buffer = await file.arrayBuffer();
        let binary = "";
        const bytes = new Uint8Array(buffer);
        for (let i = 0; i < bytes.length; i += 1) binary += String.fromCharCode(bytes[i]!);
        const base64 = btoa(binary);
        await api.createVaultEntry({
          title,
          type: "file",
          fileName: file.name,
          fileSize: file.size,
          fileData: base64,
        });
      }
      onCreated();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not save the entry.");
    } finally {
      setBusy(false);
    }
  };

  return (
    <Modal title="New vault entry" onClose={onClose}>
      <div className="space-y-4">
        {error && <ErrorBanner message={error} />}

        <div className="flex gap-3">
          <label className="flex items-center gap-2 text-[13.5px] text-ink-2">
            <input
              type="radio"
              name="vault-entry-type"
              checked={type === "note"}
              onChange={() => setType("note")}
              className="h-4 w-4 accent-brand"
            />
            Note
          </label>
          <label className="flex items-center gap-2 text-[13.5px] text-ink-2">
            <input
              type="radio"
              name="vault-entry-type"
              checked={type === "file"}
              onChange={() => setType("file")}
              className="h-4 w-4 accent-brand"
            />
            File
          </label>
        </div>

        <label className="block text-[13px] text-ink-3">
          Title
          <input
            type="text"
            value={title}
            onChange={(e) => setTitle(e.target.value)}
            maxLength={200}
            className="dg-input mt-1 w-full"
          />
        </label>

        {type === "note" ? (
          <label className="block text-[13px] text-ink-3">
            Content
            <textarea
              value={content}
              onChange={(e) => setContent(e.target.value)}
              rows={8}
              className="dg-input mt-1 w-full resize-y font-mono"
            />
          </label>
        ) : (
          <div>
            <input
              ref={fileInputRef}
              type="file"
              onChange={(e) => setFile(e.target.files?.[0] ?? null)}
              className="hidden"
            />
            <Button variant="secondary" onClick={() => fileInputRef.current?.click()}>
              {file ? file.name : "Choose file"}
            </Button>
            {file && (
              <span className="ml-3 text-[13px] text-ink-4">{(file.size / 1024).toFixed(1)} KB</span>
            )}
          </div>
        )}

        <div className="flex justify-end gap-2">
          <Button variant="secondary" onClick={onClose}>
            Cancel
          </Button>
          <Button onClick={submit} loading={busy} disabled={type === "file" && !file}>
            Save encrypted
          </Button>
        </div>
      </div>
    </Modal>
  );
}
