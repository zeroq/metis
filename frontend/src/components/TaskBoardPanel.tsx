import { useState } from "react";
import { Link } from "react-router-dom";

import {
  useCreateTask,
  useRerunTask,
  useTasks,
} from "../hooks/useMetisQueries";
import { getErrorMessage } from "../lib/errors";
import { openRouterModels, providerOptions } from "../lib/providers";
import type { TaskPriority, TaskStatus } from "../types/api";
import { Button } from "./ui/Button";
import { Card } from "./ui/Card";
import {
  EmptyState,
  ErrorState,
  InlineAlert,
  LoadingState,
} from "./ui/StatePanels";
import { StatusBadge } from "./ui/StatusBadge";

interface TaskBoardPanelProps {
  slug: string;
  compact?: boolean;
}

const statusColumns: Array<{ status: TaskStatus; label: string }> = [
  { status: "QUEUED", label: "Queued" },
  { status: "CLAIMED", label: "Claimed" },
  { status: "RUNNING", label: "Running" },
  { status: "WAITING_FOR_INPUT", label: "Waiting for input" },
  { status: "WAITING_FOR_APPROVAL", label: "Waiting for approval" },
  { status: "PAUSED", label: "Paused" },
  { status: "COMPLETED", label: "Completed" },
  { status: "FAILED", label: "Failed" },
  { status: "CANCELLED", label: "Cancelled" },
];

const priorities: TaskPriority[] = ["LOW", "MEDIUM", "HIGH", "CRITICAL"];

export function TaskBoardPanel({ slug, compact = false }: TaskBoardPanelProps) {
  const query = useTasks(slug);
  const createTask = useCreateTask(slug);
  const rerunTask = useRerunTask(slug);

  const [showCreateForm, setShowCreateForm] = useState(false);
  const [title, setTitle] = useState("");
  const [description, setDescription] = useState("");
  const [priority, setPriority] = useState<TaskPriority>("MEDIUM");
  const [owner, setOwner] = useState("");
  const [assignedAgent, setAssignedAgent] = useState("");
  const [provider, setProvider] = useState("");
  const [modelName, setModelName] = useState("");
  const [scope, setScope] = useState("");
  const [mutationError, setMutationError] = useState<string | null>(null);

  function resetForm() {
    setTitle("");
    setDescription("");
    setPriority("MEDIUM");
    setOwner("");
    setAssignedAgent("");
    setProvider("");
    setModelName("");
    setScope("");
  }

  async function handleCreate(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setMutationError(null);
    try {
      await createTask.mutateAsync({
        title,
        description,
        priority,
        owner: owner.trim() ? owner.trim() : null,
        assigned_agent: assignedAgent,
        provider,
        model: modelName,
        scope,
      });
      resetForm();
      setShowCreateForm(false);
    } catch (error) {
      setMutationError(getErrorMessage(error));
    }
  }

  async function handleRerun(taskId: string) {
    setMutationError(null);
    try {
      await rerunTask.mutateAsync({
        taskId,
        rationale: "Re-run requested from task board.",
      });
    } catch (error) {
      setMutationError(getErrorMessage(error));
    }
  }

  const tasks = query.data?.results ?? [];

  return (
    <Card
      title="Task board"
      description="Persisted engagement tasks by lifecycle status. Backend services enforce valid transitions."
      actions={
        <Button
          variant="secondary"
          onClick={() => {
            setMutationError(null);
            setShowCreateForm((visible) => !visible);
          }}
        >
          {showCreateForm ? "Close form" : "New task"}
        </Button>
      }
    >
      {mutationError && (
        <div className="mb-4">
          <InlineAlert message={mutationError} />
        </div>
      )}

      {showCreateForm && (
        <form
          className="mb-5 space-y-3 rounded-md border border-slate-200 p-4"
          onSubmit={(event) => void handleCreate(event)}
          aria-label="Create task"
        >
          <div>
            <label
              htmlFor="task-title"
              className="mb-1 block text-sm font-medium text-slate-700"
            >
              Task title
            </label>
            <input
              id="task-title"
              value={title}
              onChange={(event) => setTitle(event.target.value)}
              required
              className="w-full rounded-md border border-slate-300 px-3 py-2 text-sm"
            />
          </div>
          <div>
            <label
              htmlFor="task-description"
              className="mb-1 block text-sm font-medium text-slate-700"
            >
              Task description
            </label>
            <textarea
              id="task-description"
              value={description}
              onChange={(event) => setDescription(event.target.value)}
              rows={2}
              className="w-full rounded-md border border-slate-300 px-3 py-2 text-sm"
            />
          </div>
          <div className="grid gap-3 sm:grid-cols-2">
            <div>
              <label
                htmlFor="task-priority"
                className="mb-1 block text-sm font-medium text-slate-700"
              >
                Task priority
              </label>
              <select
                id="task-priority"
                value={priority}
                onChange={(event) =>
                  setPriority(event.target.value as TaskPriority)
                }
                className="w-full rounded-md border border-slate-300 px-3 py-2 text-sm"
              >
                {priorities.map((value) => (
                  <option key={value} value={value}>
                    {value}
                  </option>
                ))}
              </select>
            </div>
            <div>
              <label
                htmlFor="task-provider"
                className="mb-1 block text-sm font-medium text-slate-700"
              >
                Provider
              </label>
              <select
                id="task-provider"
                value={provider}
                onChange={(event) => setProvider(event.target.value)}
                className="w-full rounded-md border border-slate-300 px-3 py-2 text-sm"
              >
                {providerOptions.map((option) => (
                  <option key={option.value} value={option.value}>
                    {option.label}
                  </option>
                ))}
              </select>
            </div>
            <div>
              <label
                htmlFor="task-model"
                className="mb-1 block text-sm font-medium text-slate-700"
              >
                Model
              </label>
              <input
                id="task-model"
                value={modelName}
                list={provider === "openrouter" ? "openrouter-models" : undefined}
                onChange={(event) => setModelName(event.target.value)}
                placeholder={
                  provider === "openrouter"
                    ? "Select or type an OpenRouter model"
                    : "Worker/default model"
                }
                className="w-full rounded-md border border-slate-300 px-3 py-2 text-sm"
              />
              <datalist id="openrouter-models">
                {openRouterModels.map((modelId) => (
                  <option key={modelId} value={modelId} />
                ))}
              </datalist>
            </div>
            <div>
              <label
                htmlFor="task-owner"
                className="mb-1 block text-sm font-medium text-slate-700"
              >
                Task owner
              </label>
              <input
                id="task-owner"
                value={owner}
                onChange={(event) => setOwner(event.target.value)}
                className="w-full rounded-md border border-slate-300 px-3 py-2 text-sm"
              />
            </div>
            <div>
              <label
                htmlFor="task-agent"
                className="mb-1 block text-sm font-medium text-slate-700"
              >
                Task assigned agent
              </label>
              <input
                id="task-agent"
                value={assignedAgent}
                onChange={(event) => setAssignedAgent(event.target.value)}
                className="w-full rounded-md border border-slate-300 px-3 py-2 text-sm"
              />
            </div>
            <div>
              <label
                htmlFor="task-scope"
                className="mb-1 block text-sm font-medium text-slate-700"
              >
                Task scope
              </label>
              <input
                id="task-scope"
                value={scope}
                onChange={(event) => setScope(event.target.value)}
                className="w-full rounded-md border border-slate-300 px-3 py-2 text-sm"
              />
            </div>
          </div>
          <div className="flex gap-2">
            <Button type="submit" disabled={createTask.isPending}>
              {createTask.isPending ? "Creating…" : "Create task"}
            </Button>
            <Button
              variant="secondary"
              onClick={() => setShowCreateForm(false)}
              disabled={createTask.isPending}
            >
              Cancel
            </Button>
          </div>
        </form>
      )}

      {query.isLoading && <LoadingState label="Loading tasks…" />}
      {query.isError && (
        <ErrorState
          title="Could not load tasks"
          message={getErrorMessage(query.error)}
          onRetry={() => void query.refetch()}
        />
      )}
      {query.data && tasks.length === 0 && (
        <EmptyState
          title="No tasks yet"
          description="Create a task to coordinate work for this engagement."
        />
      )}
      {query.data && tasks.length > 0 && (
        <div
          className={
            compact
              ? "grid grid-cols-1 gap-2 sm:grid-cols-2 lg:grid-cols-4"
              : "grid gap-3 md:grid-cols-2 lg:grid-cols-4"
          }
        >
          {statusColumns.map(({ status, label }) => {
            const columnTasks = tasks.filter((task) => task.status === status);
            return (
              <section
                key={status}
                aria-label={label}
                className={
                  compact
                    ? "rounded-md border border-slate-200 bg-slate-50 p-2"
                    : "rounded-md border border-slate-200 bg-slate-50 p-3"
                }
              >
                <h3
                  className={
                    compact
                      ? "mb-1.5 text-[11px] font-semibold uppercase tracking-wide text-slate-600"
                      : "mb-2 text-xs font-semibold uppercase tracking-wide text-slate-600"
                  }
                >
                  {label} ({columnTasks.length})
                </h3>
                {columnTasks.length === 0 ? (
                  <p
                    className={
                      compact
                        ? "text-[11px] text-slate-400"
                        : "text-xs text-slate-400"
                    }
                  >
                    No tasks
                  </p>
                ) : (
                  <ul className={compact ? "space-y-1.5" : "space-y-2"}>
                    {columnTasks.map((task) => (
                      <li
                        key={task.id}
                        className={
                          compact
                            ? "rounded border border-slate-200 bg-white p-1.5 text-xs"
                            : "rounded-md border border-slate-200 bg-white p-2 text-sm"
                        }
                      >
                        <Link
                          to={`/engagements/${encodeURIComponent(slug)}/tasks/${encodeURIComponent(task.id)}`}
                          className={
                            compact
                              ? "block truncate font-medium text-sky-800 hover:underline"
                              : "font-medium text-sky-800 hover:underline"
                          }
                        >
                          {task.title}
                        </Link>
                        <div
                          className={
                            compact
                              ? "mt-1 flex flex-wrap items-center gap-1 text-[11px] text-slate-500"
                              : "mt-1 flex flex-wrap items-center gap-1.5 text-xs text-slate-500"
                          }
                        >
                          <StatusBadge value={task.priority} />
                          <span>{task.assigned_agent || task.owner || "—"}</span>
                          {task.depends_on.length > 0 && (
                            <span>{task.depends_on.length} deps</span>
                          )}
                        </div>
                        {task.failure_reason && (
                          <p className="mt-1 line-clamp-3 break-words text-[11px] text-red-700">
                            {task.failure_reason}
                          </p>
                        )}
                        {["FAILED", "CANCELLED", "COMPLETED"].includes(
                          task.status,
                        ) && (
                          <Button
                            variant="secondary"
                            className="mt-1.5 px-2 py-1 text-[11px]"
                            onClick={() => void handleRerun(task.id)}
                            disabled={rerunTask.isPending}
                            aria-label={`Re-run task ${task.title}`}
                          >
                            Re-run
                          </Button>
                        )}
                      </li>
                    ))}
                  </ul>
                )}
              </section>
            );
          })}
        </div>
      )}
    </Card>
  );
}
