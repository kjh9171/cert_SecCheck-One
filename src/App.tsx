import { useCallback, useEffect, useState } from 'react';
import { Moon, ShieldCheck, Sun } from 'lucide-react';
import { WebCheckTab } from './components/tabs/WebCheckTab.tsx';
import { EmailHeaderTab } from './components/tabs/EmailHeaderTab.tsx';
import { ThreatCheckTab } from './components/tabs/ThreatCheckTab.tsx';

export type AppTabId = 'web' | 'email' | 'threat';

const TABS: Array<{ id: AppTabId; label: string; shortLabel: string }> = [
  { id: 'web', label: '웹 점검', shortLabel: '웹' },
  { id: 'email', label: '메일 헤더 분석', shortLabel: '메일' },
  { id: 'threat', label: '악성 여부 검사', shortLabel: '악성' },
];

const THEME_STORAGE_KEY = 'seccheck-theme';

function parseTabParam(value: string | null): AppTabId {
  return value === 'email' || value === 'threat' ? value : 'web';
}

function readStoredTheme(): 'light' | 'dark' {
  try {
    const stored = window.localStorage.getItem(THEME_STORAGE_KEY);
    if (stored === 'dark' || stored === 'light') return stored;
  } catch {
    // localStorage 접근 불가(시크릿 모드 등) 기본값 사용
  }
  return window.matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light';
}

export default function App() {
  const [tab, setTab] = useState<AppTabId>(() =>
    parseTabParam(new URLSearchParams(window.location.search).get('tab'))
  );
  const [theme, setTheme] = useState<'light' | 'dark'>(() => readStoredTheme());

  // 탭 ↔ URL(?tab=web|email|threat) 동기화
  const handleChangeTab = useCallback((next: AppTabId) => {
    setTab(next);
    const url = new URL(window.location.href);
    if (next === 'web') {
      url.searchParams.delete('tab');
    } else {
      url.searchParams.set('tab', next);
    }
    const search = url.searchParams.toString();
    const hash = url.hash;
    const target = `${url.pathname}${search ? `?${search}` : ''}${hash}`;
    window.history.pushState(null, '', target);
    window.scrollTo({ top: 0, behavior: 'smooth' });
  }, []);

  // 브라우저 뒤로/앞으로 이동 시 탭 복원
  useEffect(() => {
    const handlePopState = () => {
      setTab(parseTabParam(new URLSearchParams(window.location.search).get('tab')));
    };
    window.addEventListener('popstate', handlePopState);
    return () => window.removeEventListener('popstate', handlePopState);
  }, []);

  // 테마: localStorage 저장 + <html class="dark"> 적용 (FOUC 방지를 위해 초기 동기 렌더)
  useEffect(() => {
    document.documentElement.classList.toggle('dark', theme === 'dark');
    try {
      window.localStorage.setItem(THEME_STORAGE_KEY, theme);
    } catch {
      // 저장 실패 시에도 현재 세션 테마는 유지됨
    }
  }, [theme]);

  return (
    <div className="min-h-screen flex flex-col bg-slate-50 text-slate-900 dark:bg-slate-950 dark:text-slate-100">
      {/* Top Bar: 브랜드 + 탭 내비게이션 + 테마 토글 */}
      <header className="no-print bg-white dark:bg-slate-900 border-b border-slate-200 dark:border-slate-700 sticky top-0 z-30">
        <div className="max-w-[1040px] mx-auto px-4 sm:px-6 h-16 flex items-center justify-between gap-3 sm:gap-6">
          <a
            href="#main-content"
            className="font-display text-lg font-bold tracking-tight text-slate-900 dark:text-slate-50 whitespace-nowrap shrink-0 flex items-center gap-2"
          >
            <ShieldCheck className="w-5 h-5 text-blue-600 dark:text-blue-400" aria-hidden="true" />
            SecCheck One
          </a>

          <nav
            aria-label="진단 콘솔 탭"
            className="flex items-center gap-1 p-1 bg-slate-200/70 dark:bg-slate-800 rounded-lg"
          >
            {TABS.map((item) => (
              <button
                key={item.id}
                type="button"
                aria-current={tab === item.id ? 'page' : undefined}
                onClick={() => handleChangeTab(item.id)}
                className={`px-2.5 sm:px-3.5 py-1.5 text-xs sm:text-sm font-medium rounded-md transition-colors whitespace-nowrap shrink-0 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-600 ${
                  tab === item.id
                    ? 'bg-white text-slate-900 dark:bg-slate-700 dark:text-slate-50 shadow-xs'
                    : 'text-slate-600 dark:text-slate-300 hover:text-slate-900 dark:hover:text-slate-100'
                }`}
              >
                <span className="hidden sm:inline">{item.label}</span>
                <span className="sm:hidden">{item.shortLabel}</span>
              </button>
            ))}
          </nav>

          <button
            type="button"
            onClick={() => setTheme((prev) => (prev === 'dark' ? 'light' : 'dark'))}
            aria-label={theme === 'dark' ? '라이트 모드로 전환' : '다크 모드로 전환'}
            title={theme === 'dark' ? '라이트 모드' : '다크 모드'}
            className="w-9 h-9 inline-flex items-center justify-center rounded-lg text-slate-600 dark:text-slate-300 bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-700 hover:bg-slate-50 dark:hover:bg-slate-800 transition-colors shrink-0 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-600"
          >
            {theme === 'dark' ? (
              <Sun className="w-4 h-4" aria-hidden="true" />
            ) : (
              <Moon className="w-4 h-4" aria-hidden="true" />
            )}
          </button>
        </div>
      </header>

      <main
        id="main-content"
        className="flex-1 max-w-[1040px] w-full mx-auto px-4 sm:px-6 py-10 sm:py-12"
      >
        {tab === 'web' && <WebCheckTab />}
        {tab === 'email' && <EmailHeaderTab />}
        {tab === 'threat' && <ThreatCheckTab />}
      </main>

      <footer className="no-print border-t border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 mt-12">
        <div className="max-w-[1040px] mx-auto px-4 sm:px-6 py-6 flex flex-col sm:flex-row items-start sm:items-center justify-between gap-3 text-xs text-slate-500 dark:text-slate-400">
          <span>SecCheck One · 무저장 통합 보안 진단 콘솔 (웹 점검 · 메일 헤더 · 악성 여부)</span>
          <span className="leading-relaxed">
            점검·분석 결과는 서버에 저장되지 않으며, VirusTotal API 키는 서버에만 존재합니다.
          </span>
        </div>
      </footer>
    </div>
  );
}