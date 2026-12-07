import { useRef, useState } from 'react';
import { useMutation } from '@tanstack/react-query';
import {
  IxChat,
  IxChatAiMessage,
  IxChatInput,
  IxChatUserMessage,
  IxTypography,
} from '@siemens/ix-react';
import { api, safeExternalUrl } from '../../api/client';
import { PageHeader } from '../../components/PageHeader';
import type { ChatResponse, ChatTurn } from '../../api/types';

const SLASH = ['/summarize-posture', '/top-risks', '/todays-advisories', '/draft-ticket'];
const MAX_MESSAGE = 2000;

type Msg = { id: number; role: 'user' | 'bot'; text: string; res?: ChatResponse };

const str = (v: unknown): string => (typeof v === 'string' || typeof v === 'number' ? String(v) : '');
const obj = (v: unknown): Record<string, unknown> => (v && typeof v === 'object' ? (v as Record<string, unknown>) : {});

/** Confirmed finding → "RULE title (module, severity) · file:line"; tolerant of unknown shapes. */
function confirmedText(item: unknown): string {
  if (typeof item === 'string') return item;
  const o = obj(item);
  const loc = str(o.file) ? `${str(o.file)}${str(o.line) ? `:${str(o.line)}` : ''}` : '';
  const meta = [str(o.module), str(o.severity)].filter(Boolean).join(', ');
  return [`${str(o.rule_id)} ${str(o.title)}`.trim(), meta && `(${meta})`, loc && `· ${loc}`].filter(Boolean).join(' ');
}

function MatchItem({ item }: { item: unknown }) {
  if (typeof item === 'string') return <li>{item}</li>;
  const o = obj(item);
  const adv = obj(o.advisory);
  const href = safeExternalUrl(str(adv.url));
  return (
    <li>
      {str(o.component)} {str(o.version) || '(version unknown)'} in {str(o.module)} · confidence {str(o.confidence)}
      {str(adv.title) && ' · '}
      {href ? (
        <a href={href} target="_blank" rel="noopener noreferrer">
          {str(adv.title)}
        </a>
      ) : (
        str(adv.title)
      )}
    </li>
  );
}

function planText(item: unknown): string {
  if (typeof item === 'string') return item;
  const o = obj(item);
  return `${str(o.step)}${str(o.owner) ? ` — owner: ${str(o.owner)}` : ''}`;
}

/** Bot answer as plain text, split into "Confirmed in code" and "Advisory match — verify". */
function Answer({ text, res }: { text: string; res?: ChatResponse }) {
  const s = res?.sections;
  return (
    <div className="answer">
      <p className="plain">{text}</p>
      {!!s?.confirmed.length && (
        <section aria-label="Confirmed in code">
          <IxTypography format="body-sbold" textColor="danger">
            Confirmed in code
          </IxTypography>
          <ul>
            {s.confirmed.map((c, i) => (
              <li key={i}>{confirmedText(c)}</li>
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
            {s.advisory_matches.map((m, i) => (
              <MatchItem key={i} item={m} />
            ))}
          </ul>
        </section>
      )}
      {!!s?.plan.length && (
        <section aria-label="Plan">
          <IxTypography format="body-sbold">Plan</IxTypography>
          <ol>
            {s.plan.map((p, i) => (
              <li key={i}>{planText(p)}</li>
            ))}
          </ol>
        </section>
      )}
    </div>
  );
}

interface Props {
  contextLabel: string;
  context: { area?: string; module?: string };
}

export function ChatPage({ contextLabel, context }: Props) {
  const [messages, setMessages] = useState<Msg[]>([
    { id: 0, role: 'bot', text: "Hi. Ask about a heatmap cell, a component or today's reports. Try a suggested command above." },
  ]);
  const [q, setQ] = useState('');
  const nextId = useRef(1);
  const chat = useMutation({ mutationFn: api.chat });

  const push = (m: Omit<Msg, 'id'>) => setMessages((list) => [...list, { ...m, id: nextId.current++ }]);

  const send = (raw: string) => {
    const message = raw.trim().slice(0, MAX_MESSAGE);
    if (!message || chat.isPending) return;
    const history: ChatTurn[] = messages
      .slice(1)
      .slice(-8)
      .map((m) => ({ role: m.role === 'user' ? 'user' : 'assistant', content: m.text }));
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
                <Answer text={m.text} res={m.res} />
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
    </>
  );
}
