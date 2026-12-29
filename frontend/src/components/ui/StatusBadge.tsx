import type { ReactNode } from "react";

type BadgeTone = "neutral" | "success" | "warning" | "danger" | "info";

const toneClasses: Record<BadgeTone, string> = {
  neutral: "bg-slate-100 text-slate-700 ring-slate-300",
  success: "bg-emerald-50 text-emerald-800 ring-emerald-300",
  warning: "bg-amber-50 text-amber-800 ring-amber-300",
  danger: "bg-red-50 text-red-800 ring-red-300",
  info: "bg-sky-50 text-sky-800 ring-sky-300",
};

const statusTones: Record<string, BadgeTone> = {
  ACTIVE: "success",
  DRAFT: "neutral",
  PAUSED: "warning",
  COMPLETED: "info",
  ARCHIVED: "neutral",
  ALLOW: "success",
  EXCLUDE: "danger",
  OK: "success",
  QUEUED: "neutral",
  CLAIMED: "info",
  RUNNING: "info",
  WAITING_FOR_INPUT: "warning",
  WAITING_FOR_APPROVAL: "warning",
  INTERRUPTED: "warning",
  FAILED: "danger",
  CANCELLED: "neutral",
  LOW: "neutral",
  MEDIUM: "info",
  HIGH: "warning",
  CRITICAL: "danger",
  READY: "success",
  PENDING_APPROVAL: "warning",
  EXPANDED: "info",
  REJECTED: "danger",
};

interface StatusBadgeProps {
  value: string;
  tone?: BadgeTone;
}

export function StatusBadge({ value, tone }: StatusBadgeProps) {
  const resolvedTone = tone ?? statusTones[value.toUpperCase()] ?? "neutral";
  return (
    <span
      className={`inline-flex items-center rounded-full px-2 py-0.5 text-xs font-medium ring-1 ring-inset ${toneClasses[resolvedTone]}`}
    >
      {value}
    </span>
  );
}

interface PageHeaderProps {
  title: string;
  description?: ReactNode;
  actions?: ReactNode;
}

export function PageHeader({ title, description, actions }: PageHeaderProps) {
  return (
    <div className="mb-6 flex flex-wrap items-start justify-between gap-4">
      <div>
        <h1 className="text-2xl font-bold tracking-tight text-slate-900">
          {title}
        </h1>
        {description && (
          <p className="mt-1 max-w-2xl text-sm text-slate-600">{description}</p>
        )}
      </div>
      {actions && <div className="flex items-center gap-2">{actions}</div>}
    </div>
  );
}
