// Only these two display options may leave memory. Never serialize the log store or search text.
export const LEVELS = ["all", "info", "warning", "error", "debug"] as const;
type Level = (typeof LEVELS)[number];
export type LogView = { level: Level; autoscroll: boolean };
export type ViewState = { current: LogView; saved: LogView; warning: string };

const DEFAULT: LogView = { level: "all", autoscroll: true };
const SAVED = "ttcm.ui.logView.v1.saved";
const DRAFT = "ttcm.ui.logView.v1.draft";

function valid(value: unknown): value is LogView {
  if (!value || typeof value !== "object") return false;
  const { level, autoscroll } = value as LogView;
  return LEVELS.includes(level) && typeof autoscroll === "boolean";
}

function read(key: string): LogView | null {
  const raw = localStorage.getItem(key);
  if (raw === null) return null;
  const value: unknown = JSON.parse(raw);
  if (!valid(value)) throw new Error("Invalid log view");
  return { level: value.level, autoscroll: value.autoscroll };
}

export function loadLogView(): ViewState {
  let saved = DEFAULT;
  let warning = "";
  try {
    saved = read(SAVED) ?? DEFAULT;
  } catch {
    warning = "Не удалось прочитать сохранённый вид.";
  }
  try {
    return { current: read(DRAFT) ?? saved, saved, warning };
  } catch {
    return { current: saved, saved, warning: "Не удалось прочитать черновик вида." };
  }
}

export function updateLogView(state: ViewState, current: LogView, save = false): ViewState {
  if (!valid(current)) return state;
  const { level, autoscroll } = current;
  const json = JSON.stringify({ level, autoscroll });
  try {
    // Write the preview first. If saving the checkpoint fails, it can still be retried.
    localStorage.setItem(DRAFT, json);
  } catch {
    return { ...state, current, warning: "Не удалось записать вид. Изменения действуют в этом сеансе." };
  }
  if (save) {
    try {
      localStorage.setItem(SAVED, json);
    } catch {
      return { ...state, current, warning: "Сохранён только черновик. Повторите сохранение вида." };
    }
  }
  return { current, saved: save ? current : state.saved, warning: "" };
}
