import { create } from "zustand";

const ANIMATIONS_KEY = "ttcm.ui.animations";

function initialAnimations(): boolean {
  try {
    return localStorage.getItem(ANIMATIONS_KEY) !== "off";
  } catch {
    return true;
  }
}

export type ConnStatus = "disconnected" | "connecting" | "connected" | "error";

export type Page =
  | "profiles"
  | "routing"
  | "wireguard"
  | "diagnostics"
  | "logs"
  | "settings"
  | "statistics";

interface AppState {
  animations: boolean;
  setAnimations: (enabled: boolean) => void;
  diagnosticsRequested: boolean;
  requestDiagnostics: () => void;
  consumeDiagnostics: () => void;
  page: Page;
  setPage: (p: Page) => void;

  status: ConnStatus;
  setStatus: (s: ConnStatus) => void;

  activeProfileId: string | null;
  setActiveProfile: (id: string | null) => void;

  // live traffic (bytes/s)
  lastTrafficAt: number;
  up: number;
  down: number;
  setTraffic: (up: number, down: number) => void;

  // human-readable reason of the last connection failure (shown under the status)
  lastError: string | null;
  setLastError: (e: string | null) => void;

  // tunnel warm-up after connecting: "" | "warming" | "fail"
  warm: string;
  setWarm: (w: string) => void;
}

export const useAppStore = create<AppState>((set) => ({
  animations: initialAnimations(),
  setAnimations: (animations) => {
    set({ animations });
    try {
      localStorage.setItem(ANIMATIONS_KEY, animations ? "on" : "off");
    } catch {
      // The preference still applies for this session if storage is unavailable.
    }
  },
  diagnosticsRequested: false,
  requestDiagnostics: () => set({ diagnosticsRequested: true }),
  consumeDiagnostics: () => set({ diagnosticsRequested: false }),
  page: "profiles",
  setPage: (page) => set({ page }),

  status: "disconnected",
  setStatus: (status) => set({ status }),

  activeProfileId: null,
  setActiveProfile: (activeProfileId) => set({ activeProfileId }),

  lastTrafficAt: 0,
  up: 0,
  down: 0,
  setTraffic: (up, down) => set({ up, down, lastTrafficAt: Date.now() }),

  lastError: null,
  setLastError: (lastError) => set({ lastError }),

  warm: "",
  setWarm: (warm) => set({ warm }),
}));
