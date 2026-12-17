import { create } from "zustand";
import {
  profilesList, profilesPingAll, settingsGet, subscriptionUpdate, subscriptionsList,
  type PingResult, type Profile,
} from "../api/backend";
import { useLogStore } from "./logStore";

interface Scan {
  scope: string | null;
  measured: Record<string, string>;
  results: Record<string, PingResult>;
}

interface ProfileJobs {
  scan: Scan | null;
  pings: Record<string, PingResult>;
  timestamps: Map<string | null, number>;
  starting: boolean;
  updating: string | null;
}

export const useProfileJobs = create<ProfileJobs>(() => ({
  scan: null, pings: {}, timestamps: new Map(), starting: false, updating: null,
}));

// Keep only measurements of the same outbound, even if a refresh reused its id.
let fingerprints: Record<string, string> = {};
export function prunePings(list: Profile[]) {
  const { pings } = useProfileJobs.getState();
  const valid = list.filter(p => pings[p.id] && fingerprints[p.id] === JSON.stringify(p.outbound));
  if (valid.length === Object.keys(pings).length) return;
  fingerprints = Object.fromEntries(valid.map(p => [p.id, fingerprints[p.id]]));
  useProfileJobs.setState({ pings: Object.fromEntries(valid.map(p => [p.id, pings[p.id]])) });
}

export async function scanProfiles(scope: string | null, profiles: Profile[]) {
  if (!profiles.length || useProfileJobs.getState().scan) return;
  const measured = Object.fromEntries(profiles.map(p => [p.id, JSON.stringify(p.outbound)]));
  useProfileJobs.setState({ scan: { scope, measured, results: {} } });
  try {
    const results = await profilesPingAll(scope, (id, result) => {
      const { scan } = useProfileJobs.getState();
      if (scan?.measured === measured) {
        useProfileJobs.setState({ scan: { ...scan, results: { ...scan.results, [id]: result } } });
      }
    });
    const current = await profilesList();
    const previous = useProfileJobs.getState();
    const pings: Record<string, PingResult> = {};
    const next: Record<string, string> = {};
    for (const p of current) {
      const fingerprint = JSON.stringify(p.outbound);
      const here = (p.subscription ?? null) === scope;
      const result = here ? results[p.id] : previous.pings[p.id];
      if (result && (here ? measured : fingerprints)[p.id] === fingerprint) {
        pings[p.id] = result;
        next[p.id] = fingerprint;
      }
    }
    fingerprints = next;
    useProfileJobs.setState({ pings, timestamps: new Map(previous.timestamps).set(scope, Date.now()) });
  } finally {
    useProfileJobs.setState({ scan: null });
  }
}

// One run per app window, independent of page switches, focus and React StrictMode.
let startup: Promise<void> | undefined;
export function startProfileJobs() {
  return startup ??= runStartup();
}

async function runStartup() {
  const log = useLogStore.getState().add;
  useProfileJobs.setState({ starting: true });
  try {
    const { startup_update, startup_ping } = await settingsGet();
    if (!startup_update && !startup_ping) return;
    const groups = await subscriptionsList();
    if (startup_update) {
      for (const group of groups) {
        useProfileJobs.setState({ updating: group.id });
        try {
          const result = await subscriptionUpdate(group.id);
          if (!result.added.length) {
            log("warning", "Не удалось обновить подписку при запуске. Сохранён прежний список.");
          } else {
            log("app", "Подписка обновлена при запуске. Серверов: " + result.added.length);
            if (result.active_changed) log("app", "Выбранный сервер изменился. Проверьте профиль перед подключением.");
          }
        } catch {
          log("warning", "Не удалось обновить подписку при запуске.");
        } finally {
          useProfileJobs.setState({ updating: null });
        }
      }
    }
    if (startup_ping) {
      // The ping core accepts one group at a time. A failed refresh keeps the old list.
      const current = await profilesList();
      for (const group of groups) {
        try {
          await scanProfiles(group.id, current.filter(p => p.subscription === group.id));
        } catch {
          log("warning", "Не удалось проверить пинг подписки при запуске.");
        }
      }
    }
  } catch {
    log("warning", "Не удалось выполнить автоматические действия при запуске.");
  } finally {
    useProfileJobs.setState({ starting: false, updating: null });
  }
}
