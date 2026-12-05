"use client";
import { supabaseConfigured } from "@/lib/supabaseClient";
import { Note } from "@/lib/ui";

export default function ConfigNotice() {
  if (supabaseConfigured) return null;
  return (
    <Note tone="medium" title="The dashboard is not connected to the database yet">
      Set <code className="ident">NEXT_PUBLIC_SUPABASE_URL</code> and{" "}
      <code className="ident">NEXT_PUBLIC_SUPABASE_ANON_KEY</code> in <code className="ident">.env</code>, load{" "}
      <code className="ident">supabase/schema.sql</code>, then run a scan. Until then the pages stay empty.
    </Note>
  );
}
