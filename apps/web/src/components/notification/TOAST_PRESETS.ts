import type { WsMessage } from "@/hooks/useWebSocket";

export interface ToastPreset {
  shouldToast: (msg: WsMessage) => boolean;
  icon: string | ((msg: WsMessage) => string);
  navTo: string;
}

export const TOAST_PRESETS: Record<string, ToastPreset> = {
  finding: {
    shouldToast: (m) => m.severity === "critical" || m.severity === "high",
    icon: (m) => (m.severity === "critical" ? "🔴" : "🟡"),
    navTo: "/",
  },
  flow: {
    shouldToast: () => true,
    icon: "🔄",
    navTo: "/",
  },
  bruteforce: {
    shouldToast: () => false,
    icon: "🔓",
    navTo: "/bruteforce",
  },
};

export function getPreset(type: string): ToastPreset | undefined {
  return TOAST_PRESETS[type];
}

export function resolveIcon(preset: ToastPreset, msg: WsMessage): string {
  return typeof preset.icon === "function" ? preset.icon(msg) : preset.icon;
}
