"use client";
// The signed-in user's role (viewer / analyst / admin), from their own profile row.
import { useEffect, useState } from "react";
import { getSupabase } from "@/lib/supabaseClient";
import { useSession } from "@/components/AuthGate";

export function useRole(): string | null {
  const session = useSession();
  const [role, setRole] = useState<string | null>(null);
  useEffect(() => {
    const sb = getSupabase();
    const id = session?.user?.id;
    if (!sb || !id) return;
    sb.from("profiles").select("role").eq("id", id).maybeSingle()
      .then(({ data }) => setRole((data as any)?.role ?? null));
  }, [session?.user?.id]);
  return role;
}
