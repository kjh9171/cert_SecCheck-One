import { toPng } from 'html-to-image';
import type { CheckStatus, ScanResponse } from '../types/scan.ts';

const STATUS_KOREAN: Record<CheckStatus, string> = {
  pass: '통과',
  warn: '주의',
  fail: '취약',
  info: '참고',
  error: '확인 불가',
};

function safeFilenamePart(hostname: string): string {
  return hostname.replace(/[^a-zA-Z0-9.-]/g, '_').slice(0, 60) || 'report';
}

function dateStamp(): string {
  const now = new Date();
  const y = now.getFullYear();
  const m = String(now.getMonth() + 1).padStart(2, '0');
  const d = String(now.getDate()).padStart(2, '0');
  return `${y}${m}${d}`;
}

export function buildMarkdownReport(report: ScanResponse): string {
  const lines: string[] = [];

  lines.push(`# 웹사이트 보안 점검 리포트 — ${report.meta.hostname}`);
  lines.push('');
  lines.push(`- **요청 URL**: ${report.meta.targetUrl}`);
  lines.push(`- **최종 URL**: ${report.meta.finalUrl}`);
  lines.push(`- **점검 시각**: ${new Date(report.meta.checkedAt).toLocaleString('ko-KR')}`);
  lines.push(`- **소요 시간**: ${report.meta.durationMs}ms`);
  lines.push('');
  lines.push('## 종합 요약');
  lines.push('');
  lines.push(`- **종합 점수**: ${report.summary.score} / 100`);
  lines.push(`- **통과**: ${report.summary.passCount}건`);
  lines.push(`- **주의**: ${report.summary.warnCount}건`);
  lines.push(`- **취약**: ${report.summary.failCount}건`);
  lines.push(`- **참고**: ${report.summary.infoCount}건`);
  lines.push(`- **확인 불가**: ${report.summary.errorCount}건`);
  lines.push('');

  for (const cat of report.categories) {
    lines.push(`## ${cat.name}`);
    lines.push('');
    lines.push(cat.description);
    lines.push('');

    for (const item of cat.items) {
      const label = STATUS_KOREAN[item.status];
      lines.push(`### [${label}] ${item.name}`);
      lines.push('');
      if (item.currentValue) {
        lines.push(`- **현재 값**: \`${item.currentValue.replace(/`/g, "'")}\``);
      }
      lines.push(`- **진단 결과**: ${item.summary}`);
      lines.push(`- **조치 가이드**: ${item.remediation}`);

      if (item.snippets && item.snippets.length > 0) {
        const primary = item.snippets[0];
        lines.push('');
        lines.push(`\`\`\`text`);
        lines.push(`# ${primary.label}`);
        lines.push(primary.code);
        lines.push(`\`\`\``);
      } else if (item.codeSnippet) {
        lines.push('');
        lines.push('```text');
        lines.push(item.codeSnippet);
        lines.push('```');
      }
      lines.push('');
    }
  }

  lines.push('---');
  lines.push('_본 리포트는 SecCheck One 무저장(Stateless) 공개 보안 점검 도구를 통해 생성되었습니다._');
  return lines.join('\n');
}

export function downloadMarkdown(report: ScanResponse): void {
  const md = buildMarkdownReport(report);
  const blob = new Blob(['\uFEFF' + md], { type: 'text/markdown;charset=utf-8' });
  const url = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = url;
  link.download = `seccheck-${safeFilenamePart(report.meta.hostname)}-${dateStamp()}.md`;
  document.body.appendChild(link);
  link.click();
  document.body.removeChild(link);
  URL.revokeObjectURL(url);
}

export async function downloadPng(element: HTMLElement, hostname: string): Promise<void> {
  const dataUrl = await toPng(element, {
    backgroundColor: '#F8FAFC',
    pixelRatio: 2,
    cacheBust: true,
    filter: (node) => {
      if (node instanceof HTMLElement && node.dataset.exportIgnore === 'true') {
        return false;
      }
      return true;
    },
  });

  const link = document.createElement('a');
  link.href = dataUrl;
  link.download = `seccheck-${safeFilenamePart(hostname)}-${dateStamp()}.png`;
  document.body.appendChild(link);
  link.click();
  document.body.removeChild(link);
}
