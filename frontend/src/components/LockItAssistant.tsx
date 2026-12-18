import { useEffect, useRef, useState, type FormEvent } from 'react';
import { Loader2, Lock, MessageCircle, SendHorizontal, X } from 'lucide-react';
import { ApiError, sendChatMessage } from '../services/api';
import type { AnalyzeResponse, ChatMessage } from '../types/analysis';

interface StoredChatMessage extends ChatMessage {
  id: string;
}

interface LockItAssistantProps {
  latestScan: AnalyzeResponse | null;
}

function getSuggestedQuestionsForScan(scan: AnalyzeResponse | null): string[] {
  if (!scan) {
    return [
      'How can I tell if a website link is fake?',
      'What makes a job or giveaway ad a scam?',
      'What should I do if I already clicked a bad link?',
    ];
  }

  if (scan.risk_category === 'HIGH RISK') {
    if (scan.analysis_mode === 'advertisement') {
      return [
        'Why did LOCK-IT mark this advertisement as high risk?',
        'How do fake job or giveaway ads trick people?',
        'What should I do if I already replied or paid?',
      ];
    }
    return [
      'Why was this website marked high risk?',
      'What do the warning signs mean in simple words?',
      'What should I do if I already clicked or typed my password?',
    ];
  }

  if (scan.risk_category === 'SUSPICIOUS') {
    return [
      'Why does this look suspicious?',
      'How can I verify if the company is real without clicking?',
      'Is it safe to enter my card or password here?',
    ];
  }

  if (scan.risk_category === 'UNABLE TO VERIFY') {
    return [
      'Why could LOCK-IT not verify everything?',
      'Why are shortened links or unread pictures risky?',
      'What is the safest next step right now?',
    ];
  }

  return [
    'Does a padlock (HTTPS) mean this site is 100% safe?',
    'What could LOCK-IT not check on this scan?',
    'How should I stay careful before paying or logging in?',
  ];
}

function getScanLabel(scan: AnalyzeResponse): string {
  if (scan.domain_info) {
    return scan.domain_info.registrable_domain ?? scan.domain_info.host;
  }
  return 'Advertisement check';
}

export function LockItAssistant({ latestScan }: LockItAssistantProps) {
  const [isOpen, setIsOpen] = useState(false);
  const [messages, setMessages] = useState<StoredChatMessage[]>([]);
  const [input, setInput] = useState('');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [suggestedQuestions, setSuggestedQuestions] = useState<string[]>(() =>
    getSuggestedQuestionsForScan(null)
  );
  const [hasUnreadScanHint, setHasUnreadScanHint] = useState(false);

  const triggerButtonRef = useRef<HTMLButtonElement | null>(null);
  const dialogRef = useRef<HTMLElement | null>(null);
  const inputRef = useRef<HTMLInputElement | null>(null);
  const messagesEndRef = useRef<HTMLDivElement | null>(null);
  const lastSeenScanTimeRef = useRef<string | null>(null);
  const isOpenRef = useRef(isOpen);
  const messageIdCounterRef = useRef(0);
  const activeChatRequestRef = useRef<AbortController | null>(null);

  useEffect(() => {
    isOpenRef.current = isOpen;
  }, [isOpen]);

  useEffect(() => {
    return () => {
      activeChatRequestRef.current?.abort();
    };
  }, []);

  // Sync only when latestScan actually changes so toggling the drawer preserves API follow-ups.
  useEffect(() => {
    if (!latestScan) {
      lastSeenScanTimeRef.current = null;
      setHasUnreadScanHint(false);
      setSuggestedQuestions(getSuggestedQuestionsForScan(null));
      return;
    }

    setSuggestedQuestions(getSuggestedQuestionsForScan(latestScan));

    if (lastSeenScanTimeRef.current !== latestScan.analyzed_at) {
      lastSeenScanTimeRef.current = latestScan.analyzed_at;
      if (!isOpenRef.current) {
        setHasUnreadScanHint(true);
      }
    }
  }, [latestScan]);

  // Move focus into chat input, trap focus inside dialog, and allow Escape to close cleanly.
  useEffect(() => {
    if (!isOpen) return;

    setHasUnreadScanHint(false);
    setError(null);
    const focusTimer = window.setTimeout(() => {
      inputRef.current?.focus();
    }, 60);

    const handleKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        setIsOpen(false);
        triggerButtonRef.current?.focus();
        return;
      }
      if (e.key === 'Tab' && dialogRef.current) {
        const focusable = Array.from(
          dialogRef.current.querySelectorAll<HTMLElement>(
            'button:not([disabled]), input:not([disabled]), textarea:not([disabled]), a[href], [tabindex]:not([tabindex="-1"])'
          )
        );
        if (focusable.length === 0) return;
        const first = focusable[0];
        const last = focusable[focusable.length - 1];
        if (e.shiftKey && document.activeElement === first) {
          e.preventDefault();
          last.focus();
        } else if (!e.shiftKey && document.activeElement === last) {
          e.preventDefault();
          first.focus();
        }
      }
    };

    window.addEventListener('keydown', handleKeyDown);
    return () => {
      window.clearTimeout(focusTimer);
      window.removeEventListener('keydown', handleKeyDown);
    };
  }, [isOpen]);

  useEffect(() => {
    messagesEndRef.current?.scrollIntoView({ behavior: 'auto' });
  }, [messages, loading, isOpen]);

  const handleClose = () => {
    setIsOpen(false);
    window.setTimeout(() => {
      triggerButtonRef.current?.focus();
    }, 0);
  };

  const handleSend = async (overrideText?: string) => {
    const trimmed = (overrideText ?? input).trim();
    if (!trimmed || loading) return;

    activeChatRequestRef.current?.abort();
    const controller = new AbortController();
    activeChatRequestRef.current = controller;

    const userMsgId = `msg-${++messageIdCounterRef.current}`;
    const historyPayload: ChatMessage[] = messages
      .slice(-10)
      .map(({ role, content }) => ({ role, content }));

    setMessages((prev) => [...prev, { id: userMsgId, role: 'user', content: trimmed }]);
    if (!overrideText) setInput('');
    setLoading(true);
    setError(null);

    try {
      const response = await sendChatMessage(
        {
          message: trimmed,
          history: historyPayload,
          scanContext: latestScan,
        },
        controller.signal
      );
      if (controller.signal.aborted) return;

      const assistantMsgId = `msg-${++messageIdCounterRef.current}`;
      setMessages((prev) => [
        ...prev,
        { id: assistantMsgId, role: 'assistant', content: response.reply },
      ]);
      if (response.suggested_questions.length > 0) {
        setSuggestedQuestions(response.suggested_questions);
      }
    } catch (err) {
      if (err instanceof DOMException && err.name === 'AbortError') return;
      // Roll back the failed optimistic turn and restore it to the input for easy retry.
      setMessages((prev) => prev.filter((msg) => msg.id !== userMsgId));
      setInput(trimmed);
      if (err instanceof ApiError) {
        setError(err.message);
      } else {
        setError('Could not reach LOCK-IT Assistant right now. Please try again.');
      }
    } finally {
      if (activeChatRequestRef.current === controller) {
        activeChatRequestRef.current = null;
        setLoading(false);
      }
    }
  };

  const handleFormSubmit = (e: FormEvent) => {
    e.preventDefault();
    void handleSend();
  };

  return (
    <>
      {/* Fixed Bottom-Right Floating Bubble */}
      {!isOpen && (
        <button
          ref={triggerButtonRef}
          type="button"
          onClick={() => setIsOpen(true)}
          aria-label="Ask LOCK-IT safety assistant"
          className="fixed right-4 bottom-4 z-40 inline-flex min-h-[56px] items-center gap-2.5 rounded-full border-2 border-white bg-[#1D4ED8] px-5 py-3 text-base font-bold text-white shadow-lg shadow-[#0F172A]/20 transition-colors hover:bg-[#1E40AF] sm:right-6 sm:bottom-6"
        >
          <MessageCircle className="h-5 w-5 shrink-0" aria-hidden="true" />
          <span>Ask LOCK-IT</span>
          {hasUnreadScanHint && (
            <span
              className="ml-0.5 inline-flex h-3 w-3 rounded-full border border-white bg-[#22C55E]"
              title="New check ready to discuss"
            />
          )}
        </button>
      )}

      {/* Backdrop + Slide-Right Drawer (Desktop) / Bottom Sheet (Mobile) */}
      {isOpen && (
        <div className="fixed inset-0 z-50 flex items-end justify-end sm:items-stretch">
          <div
            aria-hidden="true"
            onClick={handleClose}
            className="fixed inset-0 bg-[#0F172A]/45"
          />

          <section
            ref={dialogRef}
            role="dialog"
            aria-modal="true"
            aria-labelledby="lockit-assistant-title"
            className="relative z-10 flex h-[85vh] w-full flex-col overflow-hidden rounded-t-2xl border-2 border-[#CBD5E1] bg-white shadow-2xl transition-transform duration-200 motion-reduce:transition-none sm:my-4 sm:mr-4 sm:h-auto sm:w-[420px] sm:rounded-2xl"
          >
            {/* Header */}
            <div className="flex items-start justify-between gap-3 border-b-2 border-[#CBD5E1] bg-[#F8FAFC] px-5 py-4">
              <div className="flex items-center gap-3">
                <div className="flex h-10 w-10 shrink-0 items-center justify-center rounded-xl border border-[#93C5FD] bg-[#EFF6FF] text-[#1D4ED8]">
                  <Lock className="h-5 w-5" aria-hidden="true" />
                </div>
                <div>
                  <h2
                    id="lockit-assistant-title"
                    className="font-display text-xl font-bold text-[#0F172A]"
                  >
                    LOCK-IT Assistant
                  </h2>
                  <p className="text-sm text-[#475569]">Your online safety guide</p>
                </div>
              </div>

              <button
                type="button"
                onClick={handleClose}
                aria-label="Close LOCK-IT Assistant"
                className="flex h-11 w-11 shrink-0 items-center justify-center rounded-xl border border-[#CBD5E1] bg-white text-[#0F172A] hover:bg-[#F1F5F9]"
              >
                <X className="h-5 w-5" aria-hidden="true" />
              </button>
            </div>

            {/* Active Scan Context Strip */}
            {latestScan && (
              <div className="border-b border-[#E2E8F0] bg-[#EFF6FF] px-5 py-2.5 text-sm text-[#1E3A8A]">
                <strong className="text-[#0F172A]">Using your latest check:</strong>{' '}
                {getScanLabel(latestScan)} ({latestScan.risk_score}/100, {latestScan.risk_category})
              </div>
            )}

            {/* Conversation Messages */}
            <div
              aria-live="polite"
              className="flex-1 space-y-4 overflow-y-auto bg-[#F7F9FC] px-5 py-5"
            >
              {/* Welcome Card matching reference */}
              <div className="rounded-2xl border border-[#CBD5E1] bg-white p-4 text-base leading-relaxed text-[#0F172A]">
                <p className="font-bold">Hello! I&apos;m here to help you stay safe online.</p>
                <p className="mt-2 text-[#334155]">You can ask me about:</p>
                <ul className="mt-2 list-disc space-y-1 pl-5 text-[#334155]">
                  <li>Suspicious websites</li>
                  <li>Fake advertisements</li>
                  <li>Online payment safety</li>
                  <li>What to do after a scam</li>
                </ul>
              </div>

              {messages.map((msg) => (
                <div
                  key={msg.id}
                  className={`flex ${msg.role === 'user' ? 'justify-end' : 'justify-start'}`}
                >
                  <div
                    className={`max-w-[88%] whitespace-pre-line rounded-2xl px-4 py-3 text-base leading-relaxed ${
                      msg.role === 'user'
                        ? 'bg-[#1D4ED8] font-medium text-white'
                        : 'border border-[#CBD5E1] bg-white text-[#0F172A]'
                    }`}
                  >
                    {msg.content}
                  </div>
                </div>
              ))}

              {loading && (
                <div className="flex justify-start">
                  <div className="inline-flex items-center gap-2 rounded-2xl border border-[#CBD5E1] bg-white px-4 py-3 text-base text-[#334155]">
                    <Loader2 className="h-4 w-4 animate-spin text-[#1D4ED8]" aria-hidden="true" />
                    Thinking...
                  </div>
                </div>
              )}

              {error && (
                <div
                  role="alert"
                  className="rounded-xl border border-[#FCA5A5] bg-[#FEF2F2] px-4 py-3 text-sm font-medium text-[#991B1B]"
                >
                  {error}
                </div>
              )}

              {/* Suggested Follow-Up Questions */}
              {!loading && suggestedQuestions.length > 0 && (
                <div className="pt-1">
                  <p className="mb-2 text-sm font-bold text-[#475569]">
                    {latestScan ? 'Suggested questions about your check:' : 'Suggested questions:'}
                  </p>
                  <div className="flex flex-col gap-2">
                    {suggestedQuestions.map((question) => (
                      <button
                        key={question}
                        type="button"
                        onClick={() => void handleSend(question)}
                        className="min-h-[44px] rounded-xl border border-[#CBD5E1] bg-white px-3.5 py-2.5 text-left text-sm font-bold text-[#1E3A8A] transition-colors hover:border-[#1D4ED8] hover:bg-[#EFF6FF]"
                      >
                        {question}
                      </button>
                    ))}
                  </div>
                </div>
              )}

              <div ref={messagesEndRef} />
            </div>

            {/* Composer Input */}
            <form
              onSubmit={handleFormSubmit}
              className="flex items-center gap-2.5 border-t-2 border-[#CBD5E1] bg-white px-4 py-3"
            >
              <label htmlFor="lockit-assistant-input" className="sr-only">
                Ask LOCK-IT Assistant a question
              </label>
              <input
                ref={inputRef}
                id="lockit-assistant-input"
                type="text"
                value={input}
                onChange={(e) => setInput(e.target.value)}
                disabled={loading}
                placeholder="Ask me anything..."
                className="min-h-[50px] flex-1 rounded-xl border-2 border-[#94A3B8] bg-[#F8FAFC] px-4 py-2.5 text-base text-[#0F172A] placeholder-[#64748B] focus:border-[#1D4ED8] focus:bg-white focus:outline-none disabled:opacity-60"
              />
              <button
                type="submit"
                disabled={loading || !input.trim()}
                aria-label="Send message"
                className="flex min-h-[50px] min-w-[50px] shrink-0 items-center justify-center rounded-xl bg-[#1D4ED8] text-white transition-colors hover:bg-[#1E40AF] disabled:cursor-not-allowed disabled:bg-[#94A3B8]"
              >
                <SendHorizontal className="h-5 w-5" aria-hidden="true" />
              </button>
            </form>
          </section>
        </div>
      )}
    </>
  );
}
