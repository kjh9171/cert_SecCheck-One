import { useState } from 'react';
import {
  AlertTriangle,
  Check,
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  Copy,
  HelpCircle,
  Info,
  XCircle,
} from 'lucide-react';
import type { CheckItem, CheckStatus } from '../types/scan.ts';

interface CheckRowProps {
  item: CheckItem;
  forceExpanded: boolean | null;
}

const STATUS_META: Record<
  CheckStatus,
  {
    label: string;
    textClass: string;
    icon: typeof CheckCircle2;
  }
> = {
  pass: { label: '통과', textClass: 'text-emerald-700 dark:text-emerald-400', icon: CheckCircle2 },
  warn: { label: '주의', textClass: 'text-amber-700 dark:text-amber-400', icon: AlertTriangle },
  fail: { label: '취약', textClass: 'text-red-700 dark:text-red-400', icon: XCircle },
  info: { label: '참고', textClass: 'text-slate-600 dark:text-slate-400', icon: Info },
  error: { label: '확인 불가', textClass: 'text-slate-600 dark:text-slate-400', icon: HelpCircle },
};

export function CheckRow({ item, forceExpanded }: CheckRowProps) {
  const [localExpanded, setLocalExpanded] = useState(
    item.status === 'fail' || item.status === 'warn'
  );
  const [activeSnippetIdx, setActiveSnippetIdx] = useState(0);
  const [copied, setCopied] = useState(false);

  const isExpanded = forceExpanded !== null ? forceExpanded : localExpanded;
  const meta = STATUS_META[item.status];
  const StatusIcon = meta.icon;

  const snippets = item.snippets ?? (item.codeSnippet ? [{ label: '예시', code: item.codeSnippet }] : []);
  const currentSnippet = snippets[activeSnippetIdx] ?? snippets[0];

  const handleCopy = async () => {
    if (!currentSnippet) return;
    try {
      await navigator.clipboard.writeText(currentSnippet.code);
      setCopied(true);
      setTimeout(() => setCopied(false), 1800);
    } catch {
      // Clipboard fallback ignored
    }
  };

  return (
    <div className="print-avoid-break">
      <button
        type="button"
        onClick={() => setLocalExpanded((prev) => !prev)}
        aria-expanded={isExpanded}
        className="w-full text-left px-5 py-4 hover:bg-slate-50/80 dark:hover:bg-slate-800/60 transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-blue-600 flex items-start gap-4"
      >
        <div className={`flex items-center gap-1.5 w-24 shrink-0 pt-0.5 text-xs font-semibold ${meta.textClass}`}>
          <StatusIcon className="w-4 h-4 shrink-0" aria-hidden="true" />
          <span className="whitespace-nowrap">{meta.label}</span>
        </div>

        <div className="min-w-0 flex-1 space-y-1">
          <div className="text-sm font-semibold text-slate-900 dark:text-slate-50">{item.name}</div>
          <p className="text-sm text-slate-600 dark:text-slate-300 leading-relaxed">{item.summary}</p>
          {item.currentValue && (
            <div className="pt-0.5">
              <code className="font-mono text-xs text-slate-700 dark:text-slate-300 bg-slate-100 dark:bg-slate-800 px-2 py-0.5 rounded break-all inline-block">
                {item.currentValue}
              </code>
            </div>
          )}
        </div>

        <div className="no-print shrink-0 pt-0.5 text-slate-400 dark:text-slate-500" data-export-ignore="true">
          {isExpanded ? <ChevronUp className="w-4 h-4" /> : <ChevronDown className="w-4 h-4" />}
        </div>
      </button>

      <div className={`${isExpanded ? 'block' : 'hidden'} print-expand px-5 pb-5 pt-1 ml-0 sm:ml-28`}>
        <div className="bg-slate-50 dark:bg-slate-800/50 border border-slate-200 dark:border-slate-700 rounded-lg p-4 space-y-3">
          <div>
            <div className="text-xs font-semibold text-slate-500 dark:text-slate-400 mb-1">진단 및 조치 방법</div>
            <p className="text-sm text-slate-800 dark:text-slate-200 leading-relaxed">{item.remediation}</p>
          </div>

          {snippets.length > 0 && currentSnippet && (
            <div className="space-y-2">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-1 p-0.5 bg-slate-200/70 dark:bg-slate-700 rounded-md no-print" data-export-ignore="true">
                  {snippets.map((snip, idx) => (
                    <button
                      key={snip.label}
                      type="button"
                      onClick={() => setActiveSnippetIdx(idx)}
                      className={`px-2.5 py-1 text-xs font-medium rounded transition-colors whitespace-nowrap shrink-0 ${
                        idx === activeSnippetIdx
                          ? 'bg-white text-slate-900 dark:bg-slate-600 dark:text-slate-50 shadow-xs'
                          : 'text-slate-600 dark:text-slate-300 hover:text-slate-900 dark:hover:text-slate-100'
                      }`}
                    >
                      {snip.label}
                    </button>
                  ))}
                </div>

                <button
                  type="button"
                  onClick={handleCopy}
                  data-export-ignore="true"
                  className="no-print inline-flex items-center gap-1.5 px-2.5 py-1 text-xs font-medium text-slate-700 dark:text-slate-200 bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-700 rounded-md hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors whitespace-nowrap shrink-0"
                >
                  {copied ? (
                    <>
                      <Check className="w-3.5 h-3.5 text-emerald-600 dark:text-emerald-400" />
                      <span>복사됨</span>
                    </>
                  ) : (
                    <>
                      <Copy className="w-3.5 h-3.5" />
                      <span>코드 복사</span>
                    </>
                  )}
                </button>
              </div>

              <pre className="font-mono text-xs text-slate-100 bg-slate-900 rounded-lg p-3.5 overflow-x-auto leading-relaxed whitespace-pre-wrap break-all">
                <code>{currentSnippet.code}</code>
              </pre>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
