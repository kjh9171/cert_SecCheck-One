import type { CategoryResult, CheckStatus } from '../types/scan.ts';
import { CheckRow } from './CheckRow.tsx';

export type FilterMode = 'all' | 'issues' | 'pass' | 'other';

interface CategorySectionProps {
  category: CategoryResult;
  filter: FilterMode;
  forceExpanded: boolean | null;
}

function matchesFilter(status: CheckStatus, filter: FilterMode): boolean {
  if (filter === 'all') return true;
  if (filter === 'issues') return status === 'fail' || status === 'warn';
  if (filter === 'pass') return status === 'pass';
  return status === 'info' || status === 'error';
}

export function CategorySection({ category, filter, forceExpanded }: CategorySectionProps) {
  const visibleItems = category.items.filter((item) => matchesFilter(item.status, filter));

  if (visibleItems.length === 0) {
    return null;
  }

  const passCount = category.items.filter((i) => i.status === 'pass').length;
  const warnCount = category.items.filter((i) => i.status === 'warn').length;
  const failCount = category.items.filter((i) => i.status === 'fail').length;

  const metaParts: string[] = [];
  if (passCount > 0) metaParts.push(`통과 ${passCount}`);
  if (warnCount > 0) metaParts.push(`주의 ${warnCount}`);
  if (failCount > 0) metaParts.push(`취약 ${failCount}`);

  return (
    <section className="print-surface bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-700 rounded-xl overflow-hidden">
      <div className="px-5 py-4 border-b border-slate-200 dark:border-slate-700 bg-slate-50/60 dark:bg-slate-800/40 flex flex-col sm:flex-row sm:items-center sm:justify-between gap-2">
        <div>
          <h3 className="text-base font-semibold text-slate-900 dark:text-slate-50">{category.name}</h3>
          <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">{category.description}</p>
        </div>

        {metaParts.length > 0 && (
          <div className="text-xs font-medium text-slate-600 dark:text-slate-300 tabular-nums whitespace-nowrap shrink-0">
            {metaParts.join(' · ')}
          </div>
        )}
      </div>

      <div className="divide-y divide-slate-100 dark:divide-slate-800">
        {visibleItems.map((item) => (
          <CheckRow key={item.id} item={item} forceExpanded={forceExpanded} />
        ))}
      </div>
    </section>
  );
}
