import type { ReactNode } from "react";

import { Brand } from "@/components/brand";

export default function AuthLayout({ children }: { readonly children: ReactNode }) {
  return (
    <main className="auth-canvas grid min-h-dvh place-items-center px-5 py-10">
      <div className="w-full max-w-[26rem] space-y-7">
        <Brand className="justify-center" />
        <section className="space-y-6 rounded-2xl border bg-card p-6 text-card-foreground shadow-[0_14px_60px_-32px_rgba(9,65,62,.28)] sm:p-8">
          {children}
        </section>
      </div>
    </main>
  );
}
