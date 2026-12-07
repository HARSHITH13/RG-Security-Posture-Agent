import { useRef, useState, type FormEvent } from 'react';
import { useMutation, useQueryClient } from '@tanstack/react-query';
import {
  IxButton,
  IxInput,
  IxModal,
  IxModalContent,
  IxModalFooter,
  IxModalHeader,
  IxSelect,
  IxSelectItem,
  IxTypography,
  showToast,
} from '@siemens/ix-react';
import { iconPlay, iconRefresh } from '@siemens/ix-icons/icons';
import { api } from '../api/client';
import type { ScanInfo, ScanRequest, SourceKind } from '../api/types';
import { formatDateTime } from '../lib/format';
import { pollUntil } from '../lib/poll';

const KINDS: { value: SourceKind; label: string }[] = [
  { value: 'local', label: 'Localhost folder' },
  { value: 'github', label: 'GitHub' },
  { value: 'azure', label: 'Azure DevOps' },
];
const KIND_VALUES = KINDS.map((k) => k.value) as string[];
const MAX_REF = 500;

const toast = (message: string, type: 'success' | 'danger' | 'information' = 'information') =>
  void showToast({ message, type });

/** Primary "Scan" (opens the source dialog) and secondary "Ingest now" actions for the posture band. */
export function ScanActions({ lastScan }: { lastScan: ScanInfo | null | undefined }) {
  const [kind, setKind] = useState<SourceKind>('local');
  const [ref, setRef] = useState('');
  const modalRef = useRef<HTMLIxModalElement>(null);
  const qc = useQueryClient();

  const scan = useMutation({
    mutationFn: async (body: ScanRequest) => {
      const { scan_id } = await api.scan(body);
      void modalRef.current?.closeModal('scanned');
      toast('Scan started.');
      return pollUntil(() => api.scanStatus(scan_id), (s) => s.status === 'succeeded' || s.status === 'failed');
    },
    onSuccess: async (status) => {
      await qc.invalidateQueries();
      if (!status) toast('Scan is still running. Results refresh automatically.');
      else if (status.status === 'failed') toast('Scan failed. Check the source and try again.', 'danger');
      else toast('Scan finished. Dashboard updated.', 'success');
    },
    onError: (e: Error) => toast(`Scan failed: ${e.message}`, 'danger'),
  });

  const ingest = useMutation({
    mutationFn: async () => {
      const { run_id } = await api.ingest();
      toast('Advisory ingest started.');
      const runs = await pollUntil(api.ingestRuns, (rs) => rs.some((r) => r.id === run_id && r.status !== 'running'));
      return runs?.find((r) => r.id === run_id) ?? null;
    },
    onSuccess: async (run) => {
      await qc.invalidateQueries();
      if (!run) toast('Ingest is still running. Results refresh automatically.');
      else if (run.status === 'failed') toast('Ingest failed. The feed health banner shows details.', 'danger');
      else toast('Advisory ingest finished. Matches updated.', 'success');
    },
    onError: (e: Error) => toast(`Ingest failed: ${e.message}`, 'danger'),
  });

  const onScan = (ev?: FormEvent) => {
    ev?.preventDefault();
    const value = ref.trim();
    // Basic client-side check only; the server validates and authorises every scan request.
    if (!value) return toast('Enter a folder, repository or URL first');
    if (value.length > MAX_REF) return toast('Source reference is too long', 'danger');
    scan.mutate({ kind, ref: value });
  };

  return (
    <div className="scan-actions">
      <div className="scan-buttons">
        <IxButton icon={iconPlay} loading={scan.isPending} onClick={() => void modalRef.current?.showModal()}>
          Scan
        </IxButton>
        <IxButton variant="secondary" icon={iconRefresh} loading={ingest.isPending} onClick={() => ingest.mutate()}>
          Ingest now
        </IxButton>
      </div>
      <span className="muted small" title={lastScan ? lastScan.target : undefined}>
        Last scan: {lastScan ? formatDateTime(lastScan.scanned_at) : 'never'}
      </span>

      <IxModal ref={modalRef} size="600" closeOnBackdropClick>
        <IxModalHeader>Scan a source</IxModalHeader>
        <form id="scan-form" className="scan-form" aria-label="Scan source" onSubmit={onScan}>
          <IxModalContent>
            <IxSelect
              label="Source"
              value={kind}
              onValueChange={(e) => {
                const v = e.detail;
                if (typeof v === 'string' && KIND_VALUES.includes(v)) setKind(v as SourceKind);
              }}
            >
              {KINDS.map((k) => (
                <IxSelectItem key={k.value} value={k.value} label={k.label} />
              ))}
            </IxSelect>
            <IxInput
              label="Repository or folder"
              placeholder="sample-repo (folder under the scan root) · owner/repo · https://dev.azure.com/org/project/_git/repo"
              value={ref}
              maxLength={MAX_REF}
              onValueChange={(e) => setRef(e.detail)}
            />
            <IxTypography format="body-sm" textColor="secondary">
              Last scan: {lastScan ? `${lastScan.target} · ${formatDateTime(lastScan.scanned_at)}` : 'never scanned'}
            </IxTypography>
          </IxModalContent>
          <IxModalFooter>
            <IxButton variant="subtle-primary" onClick={() => void modalRef.current?.dismissModal()}>
              Cancel
            </IxButton>
            <IxButton icon={iconPlay} loading={scan.isPending} onClick={() => onScan()}>
              Run scan
            </IxButton>
          </IxModalFooter>
        </form>
      </IxModal>
    </div>
  );
}
