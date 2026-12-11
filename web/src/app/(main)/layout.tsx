"use client";

import type { ReactNode } from "react";
import * as React from "react";

import { AppSidebar } from "@/app/(main)/_components/sidebar/app-sidebar";
import { SidebarInset, SidebarProvider } from "@/components/ui/sidebar";
import { auth } from "@/lib/auth";
import { getClientCookie } from "@/lib/cookie.client";
import { cn } from "@/lib/utils";
import { usePreferencesStore } from "@/stores/preferences/preferences-provider";

import { MainContent } from "./_components/main-content";

export default function Layout({ children }: Readonly<{ children: ReactNode }>) {
  // Client-side auth gate — replaces the Next proxy/middleware that static export
  // disables. No token → bounce to /login; render nothing until confirmed so no
  // protected UI (or its API calls) flashes for a logged-out visitor.
  const [authed, setAuthed] = React.useState(false);
  React.useEffect(() => {
    if (auth.getToken()) {
      setAuthed(true);
    } else {
      window.location.href = "/login";
    }
  }, []);

  // Safety net for a Radix quirk: a modal overlay (DropdownMenu/Dialog/AlertDialog)
  // can leave document.body with `pointer-events: none` after an interrupted close
  // (e.g. a menu item that opens a dialog), freezing the whole page — a dark scrim
  // stuck, nothing clickable. If the body is locked but no Radix overlay is actually
  // open, restore interaction.
  React.useEffect(() => {
    const iv = setInterval(() => {
      if (document.body.style.pointerEvents === "none") {
        // only ACTUALLY-open overlay content counts (a closed popper wrapper lingers
        // in the DOM, so match on data-state=open of the real content roles).
        const open = document.querySelector(
          '[data-state="open"][role="dialog"], [data-state="open"][role="alertdialog"], [data-state="open"][role="menu"], [data-state="open"][role="listbox"]',
        );
        if (!open) document.body.style.pointerEvents = "";
      }
    }, 400);
    return () => clearInterval(iv);
  }, []);

  const defaultOpen = typeof document === "undefined" ? true : getClientCookie("sidebar_state") !== "false";
  const variant = usePreferencesStore((state) => state.sidebarVariant);
  const collapsible = usePreferencesStore((state) => state.sidebarCollapsible);

  if (!authed) return null;

  return (
    <SidebarProvider
      defaultOpen={defaultOpen}
      style={
        {
          "--sidebar-width": "calc(var(--spacing) * 68)",
        } as React.CSSProperties
      }
    >
      <AppSidebar variant={variant} collapsible={collapsible} />
      <SidebarInset
        className={cn(
          "[html[data-content-layout=centered]_&>*]:mx-auto",
          "[html[data-content-layout=centered]_&>*]:w-full",
          "[html[data-content-layout=centered]_&>*]:max-w-screen-2xl",
          "peer-data-[variant=inset]:border",
          "[--dashboard-header-height:--spacing(12)]",
          "min-w-0 overflow-x-hidden",
        )}
      >
        <MainContent>{children}</MainContent>
      </SidebarInset>
    </SidebarProvider>
  );
}
