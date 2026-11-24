import type { TimeRangeKey } from "../types/soc";

export function formatNumberCompact(n: number): string {
  if (n >= 1_000_000) return `${(n / 1_000_000).toFixed(1)}M`;
  if (n >= 1_000) return `${(n / 1_000).toFixed(1)}K`;
  return String(n);
}

export function formatDateTime(iso?: string | null): string {
  if (!iso) return "--";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return d.toLocaleString("vi-VN", {
    day: "2-digit",
    month: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
    hour12: false,
  });
}

export function formatShortClock(iso?: string | null): string {
  if (!iso) return "--";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return "--";
  return d.toLocaleTimeString("vi-VN", {
    hour: "2-digit",
    minute: "2-digit",
    hour12: false,
  });
}

export function formatRelativeTime(iso?: string | null): string {
  if (!iso) return "Chưa kết nối";
  const ts = new Date(iso).getTime();
  if (Number.isNaN(ts)) return "--";
  const diff = Math.max(0, Math.floor((Date.now() - ts) / 1000));
  if (diff < 60) return `${diff}s trước`;
  if (diff < 3600) return `${Math.floor(diff / 60)}p trước`;
  if (diff < 86400) return `${Math.floor(diff / 3600)}g trước`;
  return formatDateTime(iso);
}

export function timeRangeToSinceIso(range: TimeRangeKey): string | undefined {
  if (range === "all") return undefined;
  const now = Date.now();
  const hours = range === "1h" ? 1 : range === "6h" ? 6 : 24;
  return new Date(now - hours * 3600 * 1000).toISOString();
}

export function timeRangeToBucketMinutes(range: TimeRangeKey): number {
  if (range === "1h") return 5;
  if (range === "6h") return 30;
  return 60;
}
