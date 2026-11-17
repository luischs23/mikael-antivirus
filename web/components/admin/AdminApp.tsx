"use client";

import type { User } from "firebase/auth";
import Link from "next/link";
import { usePathname } from "next/navigation";
import { createContext, useContext, useEffect, useState, type ReactNode } from "react";

import { LoginForm } from "@/components/admin/LoginForm";
import { CopyButton } from "@/components/CopyButton";
import { getAuthClient, isAdmin } from "@/lib/admin/firebase-admin";
import { isFirebaseConfigured } from "@/lib/firebase";

type State =
  | { status: "loading" }
  | { status: "unconfigured" }
  | { status: "signed-out" }
  | { status: "denied"; user: User }
  | { status: "admin"; user: User }
  | { status: "error"; message: string };

const AdminUserContext = createContext<User | null>(null);

/** Usuario administrador actual (solo dentro del panel). */
export function useAdminUser(): User {
  const user = useContext(AdminUserContext);
  if (!user) throw new Error("useAdminUser solo funciona dentro del panel");
  return user;
}

const SECTIONS = [
  { href: "/admin", label: "Estadísticas" },
  { href: "/admin/firmas", label: "Firmas" },
  { href: "/admin/versiones", label: "Versiones" },
  { href: "/admin/mensajes", label: "Mensajes" },
] as const;

export function AdminApp({ children }: { children: ReactNode }) {
  // Que Firebase esté configurado se sabe desde el principio (variables de compilación):
  // no hace falta un efecto para eso.
  const [state, setState] = useState<State>(() =>
    isFirebaseConfigured() ? { status: "loading" } : { status: "unconfigured" },
  );
  const pathname = usePathname();

  useEffect(() => {
    if (!isFirebaseConfigured()) return;
    const auth = getAuthClient();
    // Suscripción a un sistema externo (la sesión de Firebase): el setState ocurre en el
    // callback, cuando cambia la sesión.
    return auth.onAuthStateChanged(async (user) => {
      if (!user) {
        setState({ status: "signed-out" });
        return;
      }
      try {
        setState({ status: (await isAdmin(user)) ? "admin" : "denied", user });
      } catch {
        setState({
          status: "error",
          message:
            "No se pudo comprobar tu permiso. Revisa tu conexión y que las reglas de Firestore estén publicadas.",
        });
      }
    });
  }, []);

  const signOut = () => getAuthClient().signOut();

  return (
    <div className="mx-auto max-w-6xl px-5 pt-10">
      {state.status === "loading" && <p className="text-ink-soft">Comprobando tu sesión…</p>}

      {state.status === "unconfigured" && (
        <Notice title="El panel no está configurado">
          Faltan las variables <code className="font-mono">NEXT_PUBLIC_FIREBASE_*</code> (en{" "}
          <code className="font-mono">web/.env.local</code> o en Vercel).
        </Notice>
      )}

      {state.status === "error" && <Notice title="Algo salió mal">{state.message}</Notice>}

      {state.status === "signed-out" && <LoginForm />}

      {state.status === "denied" && (
        <Notice title="Tu cuenta no tiene permisos de administración">
          <p>
            Para darle acceso, crea en Firestore el documento{" "}
            <code className="font-mono">admins/{"{UID}"}</code> con este UID:
          </p>
          <div className="mt-3 flex items-center gap-3">
            <code className="min-w-0 flex-1 rounded-md border border-line bg-paper px-3 py-2 font-mono text-sm break-all">
              {state.user.uid}
            </code>
            <CopyButton text={state.user.uid} label="Copiar UID" />
          </div>
          <button type="button" onClick={signOut} className="prose-link mt-4">
            Cerrar sesión
          </button>
        </Notice>
      )}

      {state.status === "admin" && (
        <AdminUserContext.Provider value={state.user}>
          <div className="flex flex-col gap-4 border-b border-line pb-4 sm:flex-row sm:items-end sm:justify-between">
            <div>
              <h1 className="text-3xl font-semibold tracking-tight">Administración</h1>
              <p className="mt-1 text-sm text-ink-soft">{state.user.email}</p>
            </div>
            <button
              type="button"
              onClick={signOut}
              className="self-start rounded-md border border-line px-3 py-1.5 text-sm font-semibold hover:border-ink-soft sm:self-auto"
            >
              Cerrar sesión
            </button>
          </div>
          <nav aria-label="Secciones del panel" className="mt-4 flex flex-wrap gap-1">
            {SECTIONS.map((s) => {
              const active = pathname === s.href;
              return (
                <Link
                  key={s.href}
                  href={s.href}
                  aria-current={active ? "page" : undefined}
                  className={`rounded-md px-3 py-1.5 font-semibold ${
                    active ? "bg-brand-soft text-ink" : "text-ink-soft hover:text-ink"
                  }`}
                >
                  {s.label}
                </Link>
              );
            })}
          </nav>
          <div className="mt-8">{children}</div>
        </AdminUserContext.Provider>
      )}
    </div>
  );
}

function Notice({ title, children }: { title: string; children: ReactNode }) {
  return (
    <div className="max-w-2xl rounded-[14px] border border-line bg-surface p-6">
      <h1 className="text-2xl font-semibold tracking-tight">{title}</h1>
      <div className="mt-2 text-ink-soft">{children}</div>
    </div>
  );
}
