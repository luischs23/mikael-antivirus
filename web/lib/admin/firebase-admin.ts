/**
 * Acceso a Firebase para el panel de administración (solo en el navegador).
 *
 * Seguridad: este código no "decide" quién es administrador. Lo deciden las reglas de
 * firebase/firestore.rules y storage.rules en los servidores de Google. Aunque alguien
 * modificara este JavaScript, cualquier escritura sin permiso sería rechazada.
 */
import { getAuth, type Auth, type User } from "firebase/auth";
import {
  collection,
  deleteDoc,
  doc,
  getDoc,
  getDocs,
  limit,
  orderBy,
  query,
  serverTimestamp,
  setDoc,
  Timestamp,
  where,
  writeBatch,
} from "firebase/firestore";
import { getDownloadURL, getStorage, ref, uploadBytesResumable } from "firebase/storage";

import type { PackageManifest } from "@/lib/admin/publishing";
import type { TelemetryReport } from "@/lib/admin/stats";
import { getDb, getFirebaseApp } from "@/lib/firebase";

export function getAuthClient(): Auth {
  return getAuth(getFirebaseApp());
}

/** ¿Es administrador? (custom claim `admin` o documento admins/{uid}). */
export async function isAdmin(user: User): Promise<boolean> {
  const token = await user.getIdTokenResult();
  if (token.claims.admin === true) return true;
  const snapshot = await getDoc(doc(getDb(), "admins", user.uid));
  return snapshot.exists();
}

/** Sube un archivo a Storage informando del progreso (0 a 1) y devuelve su URL pública. */
export function uploadFile(
  path: string,
  file: Blob,
  contentType: string,
  onProgress: (fraction: number) => void,
): Promise<string> {
  const task = uploadBytesResumable(ref(getStorage(getFirebaseApp()), path), file, {
    contentType,
    cacheControl: "public, max-age=3600",
  });
  return new Promise((resolve, reject) => {
    task.on(
      "state_changed",
      (s) => onProgress(s.totalBytes ? s.bytesTransferred / s.totalBytes : 0),
      reject,
      () => {
        getDownloadURL(task.snapshot.ref).then(resolve, reject);
      },
    );
  });
}

// ---------------------------------------------------------------- firmas

export interface PublishedPackage {
  version: number;
  sha256: string;
  size: number;
  signed: boolean;
  signatureCount: number | null;
  ruleCount: number | null;
  publishedAt: Date | null;
}

export async function getPublishedPackage(): Promise<PublishedPackage | null> {
  const snapshot = await getDoc(doc(getDb(), "signatures", "latest"));
  if (!snapshot.exists()) return null;
  const d = snapshot.data();
  return {
    version: Number(d.version),
    sha256: String(d.sha256),
    size: Number(d.size),
    signed: typeof d.signature === "string" && d.signature !== "",
    signatureCount: typeof d.signature_count === "number" ? d.signature_count : null,
    ruleCount: typeof d.rule_count === "number" ? d.rule_count : null,
    publishedAt: d.published_at instanceof Timestamp ? d.published_at.toDate() : null,
  };
}

export async function publishPackage(manifest: PackageManifest, url: string, notes: string) {
  const data: Record<string, unknown> = {
    version: manifest.version,
    url,
    sha256: manifest.sha256,
    size: manifest.size,
    published_at: serverTimestamp(),
  };
  if (manifest.signature) data.signature = manifest.signature;
  if (manifest.signatureCount !== null) data.signature_count = manifest.signatureCount;
  if (manifest.ruleCount !== null) data.rule_count = manifest.ruleCount;
  if (notes.trim()) data.notes = notes.trim();
  await setDoc(doc(getDb(), "signatures", "latest"), data);
}

// ---------------------------------------------------------------- versiones de la app

export interface PublishedRelease {
  version: string;
  sha256: string;
  size: number;
  url: string;
  notes: string;
  publishedAt: Date | null;
}

function toRelease(d: Record<string, unknown>): PublishedRelease {
  return {
    version: String(d.version),
    sha256: String(d.sha256),
    size: Number(d.size),
    url: String(d.url),
    notes: typeof d.notes === "string" ? d.notes : "",
    publishedAt: d.published_at instanceof Timestamp ? d.published_at.toDate() : null,
  };
}

export async function getReleases(): Promise<{
  latest: PublishedRelease | null;
  history: PublishedRelease[];
}> {
  const snapshot = await getDocs(collection(getDb(), "releases"));
  let latest: PublishedRelease | null = null;
  const history: PublishedRelease[] = [];
  for (const d of snapshot.docs) {
    if (d.id === "latest") latest = toRelease(d.data());
    else history.push(toRelease(d.data()));
  }
  history.sort((a, b) => (b.publishedAt?.getTime() ?? 0) - (a.publishedAt?.getTime() ?? 0));
  return { latest, history };
}

/** Publica la versión: releases/latest y su entrada de historial, en una sola escritura. */
export async function publishRelease(release: {
  version: string;
  url: string;
  sha256: string;
  size: number;
  notes: string;
  signature: string;
}) {
  const data: Record<string, unknown> = {
    version: release.version,
    url: release.url,
    sha256: release.sha256,
    size: release.size,
    signature: release.signature,
    published_at: serverTimestamp(),
  };
  if (release.notes.trim()) data.notes = release.notes.trim();
  const db = getDb();
  const batch = writeBatch(db); // o se escriben las dos, o ninguna
  batch.set(doc(db, "releases", "latest"), data);
  batch.set(doc(db, "releases", release.version), data);
  await batch.commit();
}

// ---------------------------------------------------------------- telemetría

export async function getTelemetry(days = 30): Promise<TelemetryReport[]> {
  const since = Timestamp.fromMillis(Date.now() - days * 24 * 60 * 60 * 1000);
  const snapshot = await getDocs(
    query(
      collection(getDb(), "telemetry"),
      where("sent_at", ">=", since),
      orderBy("sent_at", "desc"),
      limit(5000),
    ),
  );
  return snapshot.docs.map((d) => {
    const r = d.data();
    return {
      installId: String(r.install_id),
      appVersion: String(r.app_version),
      signaturesVersion: Number(r.signatures_version),
      scans7d: Number(r.scans_7d),
      threats7d: Number(r.threats_7d),
      sentAt: (r.sent_at as Timestamp).toDate(),
    };
  });
}

// ---------------------------------------------------------------- mensajes de contacto

export interface ContactMessageRecord {
  id: string;
  name: string;
  email: string;
  topic: string;
  message: string;
  createdAt: Date | null;
}

export async function getContactMessages(max = 100): Promise<ContactMessageRecord[]> {
  const snapshot = await getDocs(
    query(collection(getDb(), "contact_messages"), orderBy("created_at", "desc"), limit(max)),
  );
  return snapshot.docs.map((d) => {
    const m = d.data();
    return {
      id: d.id,
      name: String(m.name),
      email: String(m.email),
      topic: String(m.topic),
      message: String(m.message),
      createdAt: m.created_at instanceof Timestamp ? m.created_at.toDate() : null,
    };
  });
}

export async function deleteContactMessage(id: string) {
  await deleteDoc(doc(getDb(), "contact_messages", id));
}
