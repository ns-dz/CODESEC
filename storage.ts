import { DEFAULT_GEMINI_MODEL } from '../engine/aiEnricher';
import type { LanguageSelection, ScanReport } from '../engine/types';

const DB_NAME = 'codsec_history_db';
const DB_VERSION = 1;
const STORE_NAME = 'reports';

export interface AppSettings {
  theme: 'light' | 'dark';
  defaultLanguage: LanguageSelection;
  aiEnabled: boolean;
  aiApiKey: string;
  aiRememberKey: boolean;
  aiModel: string;
  aiConsentAccepted: boolean;
}

const SETTINGS_KEY = 'codsec_settings_v1';
const SESSION_AI_KEY = 'codsec_ai_key_session';
const LOCAL_AI_KEY = 'codsec_ai_key_local';

export const DEFAULT_SETTINGS: AppSettings = {
  theme: 'light',
  defaultLanguage: 'auto',
  aiEnabled: false,
  aiApiKey: '',
  aiRememberKey: false,
  aiModel: DEFAULT_GEMINI_MODEL,
  aiConsentAccepted: false,
};

export function loadSettings(): AppSettings {
  try {
    const raw = localStorage.getItem(SETTINGS_KEY);
    const parsed = raw ? (JSON.parse(raw) as Partial<AppSettings>) : {};
    // Prefer sessionStorage; fall back to localStorage only when user opted in to remember key
    const sessionKey = sessionStorage.getItem(SESSION_AI_KEY) ?? '';
    const localKey = parsed.aiRememberKey
      ? localStorage.getItem(LOCAL_AI_KEY) ?? ''
      : '';
    return {
      ...DEFAULT_SETTINGS,
      ...parsed,
      aiModel:
        typeof parsed.aiModel === 'string' && parsed.aiModel.trim()
          ? parsed.aiModel.trim()
          : DEFAULT_GEMINI_MODEL,
      aiApiKey: sessionKey || localKey || '',
    };
  } catch {
    return DEFAULT_SETTINGS;
  }
}

export function saveSettings(settings: AppSettings): void {
  try {
    // NEVER store aiApiKey inside the general settings JSON object
    const persisted: Omit<AppSettings, 'aiApiKey'> = {
      theme: settings.theme,
      defaultLanguage: settings.defaultLanguage,
      aiEnabled: settings.aiEnabled,
      aiRememberKey: settings.aiRememberKey,
      aiModel: settings.aiModel.trim() || DEFAULT_GEMINI_MODEL,
      aiConsentAccepted: settings.aiConsentAccepted,
    };
    localStorage.setItem(SETTINGS_KEY, JSON.stringify(persisted));

    if (settings.aiApiKey.trim()) {
      if (settings.aiRememberKey) {
        localStorage.setItem(LOCAL_AI_KEY, settings.aiApiKey.trim());
        sessionStorage.removeItem(SESSION_AI_KEY);
      } else {
        sessionStorage.setItem(SESSION_AI_KEY, settings.aiApiKey.trim());
        localStorage.removeItem(LOCAL_AI_KEY);
      }
    } else {
      sessionStorage.removeItem(SESSION_AI_KEY);
      localStorage.removeItem(LOCAL_AI_KEY);
    }
  } catch {
    // ignore storage quota errors
  }
}

function openDB(): Promise<IDBDatabase> {
  return new Promise((resolve, reject) => {
    const req = indexedDB.open(DB_NAME, DB_VERSION);
    req.onupgradeneeded = () => {
      const db = req.result;
      if (!db.objectStoreNames.contains(STORE_NAME)) {
        const store = db.createObjectStore(STORE_NAME, { keyPath: 'id' });
        store.createIndex('createdAt', 'createdAt', { unique: false });
      }
    };
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error);
  });
}

export async function saveReport(report: ScanReport): Promise<void> {
  try {
    const db = await openDB();
    await new Promise<void>((resolve, reject) => {
      const tx = db.transaction(STORE_NAME, 'readwrite');
      tx.objectStore(STORE_NAME).put(report);
      tx.oncomplete = () => resolve();
      tx.onerror = () => reject(tx.error);
    });
    db.close();
  } catch {
    // gracefully ignore if IndexedDB is unavailable
  }
}

export async function listReports(): Promise<ScanReport[]> {
  try {
    const db = await openDB();
    const items = await new Promise<ScanReport[]>((resolve, reject) => {
      const tx = db.transaction(STORE_NAME, 'readonly');
      const req = tx.objectStore(STORE_NAME).getAll();
      req.onsuccess = () => resolve((req.result as ScanReport[]) ?? []);
      req.onerror = () => reject(req.error);
    });
    db.close();
    return items.sort(
      (a, b) => new Date(b.createdAt).getTime() - new Date(a.createdAt).getTime()
    );
  } catch {
    return [];
  }
}

export async function deleteReport(id: string): Promise<void> {
  try {
    const db = await openDB();
    await new Promise<void>((resolve, reject) => {
      const tx = db.transaction(STORE_NAME, 'readwrite');
      tx.objectStore(STORE_NAME).delete(id);
      tx.oncomplete = () => resolve();
      tx.onerror = () => reject(tx.error);
    });
    db.close();
  } catch {
    // ignore
  }
}

export async function clearAllLocalData(): Promise<void> {
  try {
    localStorage.removeItem(SETTINGS_KEY);
    localStorage.removeItem(LOCAL_AI_KEY);
    sessionStorage.removeItem(SESSION_AI_KEY);
  } catch {
    // ignore
  }
  try {
    const db = await openDB();
    await new Promise<void>((resolve, reject) => {
      const tx = db.transaction(STORE_NAME, 'readwrite');
      tx.objectStore(STORE_NAME).clear();
      tx.oncomplete = () => resolve();
      tx.onerror = () => reject(tx.error);
    });
    db.close();
  } catch {
    // ignore
  }
}
