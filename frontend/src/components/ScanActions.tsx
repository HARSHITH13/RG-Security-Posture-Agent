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
import type { ScanInfo, SourceKind } from '../api/types';
import { formatDateTime } from '../lib/format';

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
    mutationFn: api.scan,
    onSuccess: async () => {
      void modalRef.current?.closeModal('scanned');
      await qc.invalidateQueries();
      toast('Scan accepted. Results will refresh shortly.', 'success');
    },
    onError: (e: Error) => toast(`Scan failed: ${e.message}`, 'danger'),
  });

  const ingest = useMutation({
    mutationFn: api.ingest,
    onSuccess: async () => {
      await qc.invalidateQueries();
      toast('Advisory ingest started.', 'success');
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
              placeholder="C:\src\rgplus · owner/repo · https://dev.azure.com/org/project/_git/repo"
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
