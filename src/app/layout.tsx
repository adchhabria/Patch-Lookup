import type { Metadata } from "next";
import "./globals.css";

export const metadata: Metadata = {
  title: "Patch Lookup — Instant Plain-English CVE & KB Fixes",
  description:
    "Type any CVE or Microsoft KB number to get deterministic, plain-English remediation steps, Microsoft Update Catalog links, and sysadmin scripts.",
};

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en">
      <body className="min-h-screen antialiased">{children}</body>
    </html>
  );
}
