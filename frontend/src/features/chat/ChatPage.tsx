import { useRef, useState } from 'react';
import { useMutation } from '@tanstack/react-query';
import {
  IxButton,
  IxChat,
  IxChatAiMessage,
  IxChatInput,
  IxChatUserMessage,
  IxModal,
  IxModalContent,
  IxModalFooter,
  IxModalHeader,
  IxPill,
  IxTypography,
  showToast,
} from '@siemens/ix-react';
import { api, safeExternalUrl } from '../../api/client';
import { useMe } from '../../api/hooks';
import { PageHeader } from '../../components/PageHeader';
import type { ChatContext, ChatResponse, ChatTurn, Draft, DraftPayload, Finding, Match } from '../../api/types';

const SLASH = ['/summarize-posture', '/top-risks', '/zero-days', '/todays-advisories', '/draft-ticket'];
const MAX_MESSAGE = 2000;
const MODE_LABEL: Record<ChatResponse['mode'], string> = {
  command: 'Command · stored data',
  llm: 'AI answer · cited',
  fallback: 'Rule-based answer',
};

type Msg = { id: number; role: 'user' | 'bot'; text: string; res?: ChatResponse };

const confirmedText = (f: Finding) =>
  `${f.rule_id} ${f.title} (${f.module}, ${f.severity}) · ${f.file}${f.line ? `:${f.line}` : ''}`;

function MatchItem({ m }: { m: Match }) {
  const href = safeExternalUrl(m.advisory.url);
  return (
    <li>
      {m.component} {m.version ?? '(version unknown)'} in {m.module} · confidence {m.confidence}
      {m.is_zero_day && ' · zero-day'} ·{' '}
      {href ? (
        <a href={href} target="_blank" rel="noopener noreferrer">
          {m.advisory.title}
        </a>
      ) : (
        m.advisory.title
      )}
    </li>
  );
}

/** Bot answer as plain text (never HTML), split into "Confirmed in code" and "Advisory match — verify". */
function Answer({ text, res, onDraft }: { text: string; res?: ChatResponse; onDraft: (p: DraftPayload) => void }) {
  const s = res?.sections;
  const draft = res?.actions.find((a) => a.kind === 'draft_ticket');
  return (
    <div className="answer">
      {res && (
        <IxPill variant={res.mode === 'llm' ? 'information' : 'neutral'} outline>
          {MODE_LABEL[res.mode]}
        </IxPill>
      )}
      <p className="plain">{text}</p>
      {!!s?.confirmed.length && (
        <section aria-label="Confirmed in code">
          <IxTypography format="body-sbold" textColor="danger">
            Confirmed in code
          </IxTypography>
          <ul>
            {s.confirmed.map((f) => (
              <li key={f.id}>{confirmedText(f)}</li>
            ))}
          </ul>
        </section>
      )}
      {!!s?.advisory_matches.length && (
        <section aria-label="Advisory match — verify">
          <IxTypography format="body-sbold" textColor="warning">
            Advisory match — verify
          </IxTypography>
          <ul>
            {s.advisory_matches.map((m) => (
              <MatchItem key={m.id} m={m} />
            ))}
          </ul>
        </section>
      )}
      {!!s?.plan.length && (
        <section aria-label="Plan">
          <IxTypography format="body-sbold">Plan</IxTypography>
          <ol>
            {s.plan.map((p, i) => (
              <li key={i}>
                {p.step}
                {p.owner ? ` — owner: ${p.owner}` : ''}
              </li>
            ))}
          </ol>
        </section>
      )}
      {!!res?.citations.length && (
        <section aria-label="Sources" className="citations">
          <IxTypography format="body-sm" textColor="secondary">
            Sources:{' '}
            {res.citations.map((c, i) => {
              const href = safeExternalUrl(c.url);
              return (
                <span key={c.id}>
                  {i > 0 && ' · '}
                  {href ? (
                    <a href={href} target="_blank" rel="noopener noreferrer">
                      {c.label}
                    </a>
                  ) : (
                    c.label
                  )}
                </span>
              );
            })}
          </IxTypography>
        </section>
      )}
      {draft && (
        <IxButton variant="secondary" onClick={() => onDraft(draft.payload)}>
          Create draft ticket
        </IxButton>
      )}
    </div>
  );
}

interface Props {
  contextLabel: string;
  context: ChatContext;
}

export function ChatPage({ contextLabel, context }: Props) {
  const [messages, setMessages] = useState<Msg[]>([
    { id: 0, role: 'bot', text: "Hi. Ask about a heatmap cell, a component or today's reports. Try a suggested command above." },
  ]);
  const [q, setQ] = useState('');
  const [draft, setDraft] = useState<Draft | null>(null);
  const nextId = useRef(1);
  const modalRef = useRef<HTMLIxModalElement>(null);
  const me = useMe();
  const canConfirm = !!me.data?.roles.some((r) => r === 'Scanner' || r === 'Admin');
  const chat = useMutation({ mutationFn: api.chat });

  const createDraft = useMutation({
    mutationFn: api.createDraft,
    onSuccess: (d) => {
      setDraft(d);
      void modalRef.current?.showModal();
    },
    onError: (e: Error) => void showToast({ message: `Could not create the draft: ${e.message}`, type: 'danger' }),
  });

  const confirmDraft = useMutation({
    mutationFn: api.confirmDraft,
    onSuccess: (r) => {
      void modalRef.current?.closeModal('confirmed');
      setDraft(null);
      void showToast({ message: `Ticket created: ${r.external_ref}`, type: 'success' });
    },
    onError: (e: Error) => void showToast({ message: `Ticket not created: ${e.message}`, type: 'danger' }),
  });

  const push = (m: Omit<Msg, 'id'>) => setMessages((list) => [...list, { ...m, id: nextId.current++ }]);

  const send = (raw: string) => {
    const message = raw.trim().slice(0, MAX_MESSAGE);
    if (!message || chat.isPending) return;
    const history: ChatTurn[] = messages
      .slice(1)
      .slice(-8)
      .map((m) => ({ role: m.role === 'user' ? 'user' : 'assistant', content: m.text.slice(0, 4000) }));
    setQ('');
    push({ role: 'user', text: message });
    chat.mutate(
      { message, history, context },
      {
        onSuccess: (res) => push({ role: 'bot', text: res.answer_markdown || 'No stored data supports an answer.', res }),
        onError: (e: Error) => push({ role: 'bot', text: `Could not reach the assistant: ${e.message}` }),
      },
    );
  };

  return (
    <>
      <PageHeader
        title="Copilot chat"
        subtitle="Read-only assistant. Write actions (tickets) always need explicit confirmation."
      />
      <div className="page chat-page">
        <div className="chat-context">
          <IxTypography format="body-sm" textColor="secondary">
            Context: <b>{contextLabel}</b>
          </IxTypography>
          <div className="cmd-chips" role="group" aria-label="Suggested commands">
            {SLASH.map((c) => (
              <button key={c} type="button" className="cmd-chip" aria-label={`Insert ${c}`} onClick={() => setQ(c)}>
                {c}
              </button>
            ))}
          </div>
        </div>
        <IxChat className="chat" aria-live="polite">
          {messages.map((m) =>
            m.role === 'user' ? (
              <IxChatUserMessage key={m.id} message={m.text} />
            ) : (
              <IxChatAiMessage key={m.id}>
                <Answer text={m.text} res={m.res} onDraft={(p) => createDraft.mutate(p)} />
              </IxChatAiMessage>
            ),
          )}
          {chat.isPending && (
            <IxChatAiMessage>
              <p className="plain">Thinking…</p>
            </IxChatAiMessage>
          )}
          <IxChatInput
            slot="prompt"
            value={q}
            maxLength={MAX_MESSAGE}
            state={chat.isPending ? 'processing' : 'input'}
            placeholder="Ask about findings, components, advisories or remediation…"
            disclaimer="Answers are grounded in stored scan and advisory data. Always verify before acting."
            onValueChange={(e) => setQ(e.detail)}
            onPromptSubmit={(e) => send(e.detail)}
          />
        </IxChat>
      </div>

      <IxModal ref={modalRef} size="720" closeOnBackdropClick>
        <IxModalHeader>Confirm draft ticket</IxModalHeader>
        <IxModalContent>
          {draft && (
            <div className="draft-review" aria-label="Draft ticket">
              <IxTypography format="body-sbold">{draft.payload.title}</IxTypography>
              <IxTypography format="body-sm" textColor="secondary">
                Severity: {draft.payload.severity ?? 'unknown'} · {draft.payload.refs?.length ?? 0} linked items
              </IxTypography>
              <pre className="plain draft-body">{draft.payload.description}</pre>
              <IxTypography format="body-sm" textColor="secondary">
                {canConfirm
                  ? 'Confirming creates a work item in Azure Boards. Nothing is sent before you confirm.'
                  : 'Only users with the Scanner role can create tickets. The draft is saved for them to review.'}
              </IxTypography>
            </div>
          )}
        </IxModalContent>
        <IxModalFooter>
          <IxButton variant="subtle-primary" onClick={() => void modalRef.current?.dismissModal()}>
            Keep as draft
          </IxButton>
          <IxButton
            disabled={!canConfirm || !draft}
            loading={confirmDraft.isPending}
            onClick={() => draft && confirmDraft.mutate(draft.id)}
          >
            Create ticket
          </IxButton>
        </IxModalFooter>
      </IxModal>
    </>
  );
}
