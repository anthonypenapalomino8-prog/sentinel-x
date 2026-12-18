import type { Metadata } from "next";
import "./globals.css";
import { SessionProvider } from "@/lib/session";
import Shell from "@/components/Shell";

export const metadata: Metadata = { title: "SENTINEL X", description: "Cybersecurity intelligence and vulnerability management" };

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return <html lang="en"><body className="font-sans antialiased"><SessionProvider><Shell>{children}</Shell></SessionProvider></body></html>;
}
