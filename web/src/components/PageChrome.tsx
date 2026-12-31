import {
  createContext,
  useCallback,
  useContext,
  useId,
  useLayoutEffect,
  useMemo,
  useState,
  type ReactNode,
} from 'react';

export interface PageChromeContextValue {
  setSubtitle: (id: string, subtitle: string) => void;
  clearSubtitle: (id: string) => void;
}

const PageChromeContext = createContext<PageChromeContextValue | null>(null);

export function usePageChromeState(): {
  subtitle: string;
  contextValue: PageChromeContextValue;
} {
  const [active, setActive] = useState<{ id: string; subtitle: string } | null>(null);
  const setSubtitle = useCallback((id: string, subtitle: string) => {
    setActive((current) => {
      if (!subtitle) return current?.id === id ? null : current;
      if (current?.id === id && current.subtitle === subtitle) return current;
      return { id, subtitle };
    });
  }, []);
  const clearSubtitle = useCallback((id: string) => {
    setActive((current) => (current?.id === id ? null : current));
  }, []);
  const contextValue = useMemo(
    () => ({ setSubtitle, clearSubtitle }),
    [setSubtitle, clearSubtitle],
  );
  return { subtitle: active?.subtitle ?? '', contextValue };
}

export function PageChromeProvider({
  value,
  children,
}: {
  value: PageChromeContextValue;
  children: ReactNode;
}) {
  return (
    <PageChromeContext.Provider value={value}>
      {children}
    </PageChromeContext.Provider>
  );
}

/** Publish the current page's short description next to the topbar breadcrumb. */
export function usePageSubtitle(subtitle: string | undefined | null) {
  const context = useContext(PageChromeContext);
  const id = useId();
  const normalized = subtitle?.trim() ?? '';
  useLayoutEffect(() => {
    if (!context) return undefined;
    context.setSubtitle(id, normalized);
    return () => context.clearSubtitle(id);
  }, [context, id, normalized]);
}
