import { useAgentRuns, useTasks } from "../hooks/useMetisQueries";
import type { AgentRun, Task } from "../types/api";
import { Card } from "./ui/Card";
import { LoadingState } from "./ui/StatePanels";
import { StatusBadge } from "./ui/StatusBadge";

interface AgentStatusPanelProps {
  slug: string;
}

interface AgentType {
  id: string;
  role: string;
  label: string;
}

const agentTypes: AgentType[] = [
  { id: "recon-agent", role: "recon", label: "Recon" },
  { id: "web-testing-agent", role: "web-testing", label: "Web testing" },
  { id: "api-testing-agent", role: "api-testing", label: "API testing" },
  { id: "validation-agent", role: "validation", label: "Validation" },
  { id: "reviewer-agent", role: "reviewer", label: "Reviewer" },
  { id: "report-writer-agent", role: "report-writer", label: "Report writer" },
];

type StatusTone = "neutral" | "success" | "warning" | "danger" | "info";

interface AgentStatus {
  label: string;
  tone: StatusTone;
  failureReason: string | null;
}

const runStatusMap: Record<
  AgentRun["status"],
  { label: string; tone: StatusTone }
> = {
  CLAIMED: { label: "Active", tone: "info" },
  RUNNING: { label: "Active", tone: "info" },
  WAITING_FOR_INPUT: { label: "Waiting for input", tone: "warning" },
  WAITING_FOR_APPROVAL: { label: "Waiting for approval", tone: "warning" },
  COMPLETED: { label: "Completed", tone: "success" },
  FAILED: { label: "Failed", tone: "danger" },
  TIMED_OUT: { label: "Timed out", tone: "danger" },
  INTERRUPTED: { label: "Interrupted", tone: "warning" },
  CANCELLED: { label: "Cancelled", tone: "neutral" },
};

const taskStatusMap: Record<Task["status"], { label: string; tone: StatusTone }> = {
  QUEUED: { label: "Queued", tone: "neutral" },
  CLAIMED: { label: "Active", tone: "info" },
  RUNNING: { label: "Active", tone: "info" },
  WAITING_FOR_INPUT: { label: "Waiting for input", tone: "warning" },
  WAITING_FOR_APPROVAL: { label: "Waiting for approval", tone: "warning" },
  PAUSED: { label: "Paused", tone: "warning" },
  COMPLETED: { label: "Completed", tone: "success" },
  FAILED: { label: "Failed", tone: "danger" },
  CANCELLED: { label: "Cancelled", tone: "neutral" },
};

const taskStatusPriority: Record<Task["status"], number> = {
  RUNNING: 0,
  CLAIMED: 0,
  WAITING_FOR_APPROVAL: 1,
  WAITING_FOR_INPUT: 1,
  PAUSED: 2,
  FAILED: 2,
  QUEUED: 3,
  COMPLETED: 4,
  CANCELLED: 5,
};

function matchesAgent(run: AgentRun, agent: AgentType): boolean {
  return (
    run.agent_role === agent.role ||
    run.agent_id === agent.id ||
    run.agent_id === agent.role
  );
}

function resolveAgentStatus(
  agent: AgentType,
  runs: AgentRun[],
  tasks: Task[],
): AgentStatus {
  const latestRun = runs
    .filter((run) => matchesAgent(run, agent))
    .sort((left, right) => {
      const leftStamp = left.started_at ?? left.created_at;
      const rightStamp = right.started_at ?? right.created_at;
      return rightStamp.localeCompare(leftStamp);
    })[0];
  if (latestRun) {
    const mapped = runStatusMap[latestRun.status];
    const failed = ["FAILED", "TIMED_OUT", "INTERRUPTED"].includes(
      latestRun.status,
    );
    return {
      ...mapped,
      failureReason:
        failed && latestRun.error_message ? latestRun.error_message : null,
    };
  }

  const agentTasks = tasks
    .filter(
      (task) =>
        task.assigned_agent === agent.id ||
        task.assigned_agent === agent.role,
    )
    .sort(
      (left, right) =>
        taskStatusPriority[left.status] - taskStatusPriority[right.status],
    );
  const task = agentTasks[0];
  if (!task) {
    return { label: "Idle", tone: "neutral", failureReason: null };
  }
  return {
    ...taskStatusMap[task.status],
    failureReason:
      task.status === "FAILED" && task.failure_reason
        ? task.failure_reason
        : null,
  };
}

export function AgentStatusPanel({ slug }: AgentStatusPanelProps) {
  const runsQuery = useAgentRuns(slug, {}, { refetchInterval: 5000 });
  const tasksQuery = useTasks(slug);
  const runs = runsQuery.data?.results ?? [];
  const tasks = tasksQuery.data?.results ?? [];

  return (
    <Card
      title="Agent status"
      description="All specialist agent types and their current activity."
    >
      {(runsQuery.isLoading || tasksQuery.isLoading) && (
        <LoadingState label="Loading agent status…" />
      )}
      {!runsQuery.isLoading && !tasksQuery.isLoading && (
        <ul className="space-y-3" aria-label="Agent statuses">
          {agentTypes.map((agent) => {
            const status = resolveAgentStatus(agent, runs, tasks);
            return (
              <li
                key={agent.id}
                className="rounded-md border border-slate-200 p-2"
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="text-sm font-medium text-slate-900">
                    {agent.label}
                  </span>
                  <StatusBadge value={status.label} tone={status.tone} />
                </div>
                {status.failureReason && (
                  <p className="mt-1 break-words text-xs text-red-700">
                    {status.failureReason}
                  </p>
                )}
              </li>
            );
          })}
        </ul>
      )}
      {runsQuery.isError && (
        <p className="mt-2 text-xs text-slate-500">
          Agent run status could not be refreshed; showing task status instead.
        </p>
      )}
    </Card>
  );
}
