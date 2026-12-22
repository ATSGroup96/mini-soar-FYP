"use client";
import { useEffect, useState, useCallback } from "react";
import { getSupabase, supabaseConfigured } from "./supabaseClient";

type Opts = {
  orderBy?: string;
  ascending?: boolean;
  limit?: number;      // most rows to show (read page by page)
  realtime?: boolean;
};

// Supabase returns at most 1000 rows per request, so bigger tables are read
// page by page (one Metasploitable scan alone has 1000+ findings)
const PAGE = 1000;

export function useTable<T = any>(table: string, opts: Opts = {}) {
  const { orderBy, ascending = false, limit = 500, realtime = true } = opts;
  const [rows, setRows] = useState<T[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(async () => {
    const sb = getSupabase();
    if (!sb) {
      setLoading(false);
      return;
    }
    let all: T[] = [];
    for (let from = 0; from < limit; from += PAGE) {
      const to = Math.min(from + PAGE, limit) - 1;
      let q = sb.from(table).select("*");
      // empty values last: a machine without a score must not come before the riskiest one
      if (orderBy) q = q.order(orderBy, { ascending, nullsFirst: false });
      // a second, unique sort key keeps the pages from overlapping on ties
      q = q.order("id", { ascending: true }).range(from, to);
      const { data, error } = await q;
      if (error) {
        setError(error.message);
        setLoading(false);
        return;
      }
      all = all.concat((data as T[]) || []);
      if (!data || data.length < to - from + 1) break;     // last page
    }
    setError(null);
    setRows(all);
    setLoading(false);
  }, [table, orderBy, ascending, limit]);

  useEffect(() => {
    load();
    if (!realtime) return;
    const sb = getSupabase();
    if (!sb) return;
    // a scan writes hundreds of rows; batch them into one reload per second
    let timer: ReturnType<typeof setTimeout> | null = null;
    const channel = sb
      .channel(`rt-${table}-${Math.random().toString(36).slice(2)}`)
      .on("postgres_changes", { event: "*", schema: "public", table }, () => {
        if (timer) clearTimeout(timer);
        timer = setTimeout(() => load(), 1000);
      })
      .subscribe();
    return () => {
      if (timer) clearTimeout(timer);
      sb.removeChannel(channel);
    };
  }, [load, table, realtime]);

  return { rows, loading, error, reload: load, configured: supabaseConfigured };
}
