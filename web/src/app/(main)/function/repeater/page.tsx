"use client";

import * as React from "react";

import { useRouter } from "next/navigation";

export default function RepeaterRedirectPage() {
  const router = useRouter();
  React.useEffect(() => {
    router.replace("/function/traffic/?tab=repeater");
  }, [router]);
  return null;
}
