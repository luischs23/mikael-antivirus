/**
 * Inicialización del SDK de Firebase para el navegador.
 *
 * La configuración sale de variables NEXT_PUBLIC_* (web/.env.local en local; Variables
 * de entorno en Vercel). NO son secretos: viajan al navegador. Lo que protege los datos
 * son las reglas de seguridad de Firestore/Storage y Firebase Auth.
 *
 * Next.js sustituye `process.env.NEXT_PUBLIC_…` por su valor al compilar, por eso cada
 * variable se escribe completa (no se puede leer con una clave dinámica).
 */
import { getApp, getApps, initializeApp, type FirebaseApp } from "firebase/app";
import { getFirestore, type Firestore } from "firebase/firestore";

const config = {
  apiKey: process.env.NEXT_PUBLIC_FIREBASE_API_KEY,
  authDomain: process.env.NEXT_PUBLIC_FIREBASE_AUTH_DOMAIN,
  projectId: process.env.NEXT_PUBLIC_FIREBASE_PROJECT_ID,
  storageBucket: process.env.NEXT_PUBLIC_FIREBASE_STORAGE_BUCKET,
  messagingSenderId: process.env.NEXT_PUBLIC_FIREBASE_MESSAGING_SENDER_ID,
  appId: process.env.NEXT_PUBLIC_FIREBASE_APP_ID,
};

export function isFirebaseConfigured(): boolean {
  return Boolean(config.apiKey && config.projectId && config.appId);
}

export function getFirebaseApp(): FirebaseApp {
  if (!isFirebaseConfigured()) {
    throw new Error("Firebase no está configurado: revisa las variables NEXT_PUBLIC_FIREBASE_*");
  }
  return getApps().length > 0 ? getApp() : initializeApp(config);
}

export function getDb(): Firestore {
  return getFirestore(getFirebaseApp());
}
