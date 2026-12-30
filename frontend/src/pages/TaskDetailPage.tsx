import { useState } from "react";
import { Link, useParams } from "react-router-dom";

import { Button } from "../components/ui/Button";
import { Card } from "../components/ui/Card";
import {
  ErrorState,
  InlineAlert,
  LoadingState,
} from "../components/ui/StatePanels";
import { PageHeader, StatusBadge } from "../components/ui/StatusBadge";
import {
  useRerunTask,
  useTask,
  useTasks,
  useUpdateTask,
} from "../hooks/useMetisQueries";
import { getErrorMessage } from "../lib/errors";
import { openRouterModels, providerOptions } from "../lib/providers";
import { formatDateTime } from "../lib/format";
import type { Task, TaskPriority, TaskStatus } from "../types/api";

const statuses: TaskStatus[] = [
  "QUEUED",
  "CLAIMED",
  "RUNNING",
  "WAITING_FOR_INPUT",
  "WAITING_FOR_APPROVAL",
  "PAUSED",
  "COMPLETED",
  "FAILED",
  "CANCELLED",
];

const priorities: TaskPriority[] = ["LOW", "MEDIUM", "HIGH", "CRITICAL"];

const rerunnableStatuses: TaskStatus[] = ["FAILED", "CANCELLED", "COMPLETED"];

function TaskDetailForm({ slug, task }: { slug: string; task: Task }) {
  const allTasks = useTasks(slug);
  const updateTask = useUpdateTask(slug, task.id);
  const rerunTask = useRerunTask(slug);

  const [title, setTitle] = useState(task.title);
  const [description, setDescription] = useState(task.description);
  const [status, setStatus] = useState<TaskStatus>(task.status);
  const [priority, setPriority] = useState<TaskPriority>(task.priority);
  const [owner, setOwner] = useState(task.owner ?? "");
  const [assignedAgent, setAssignedAgent] = useState(task.assigned_agent);
  const [provider, setProvider] = useState(task.provider ?? "");
  const [modelName, setModelName] = useState(task.model ?? "");
  const [scope, setScope] = useState(task.scope);
  const [dependsOn, setDependsOn] = useState<string[]>(task.depends_on);
  const [rationale, setRationale] = useState("");
  const [error, setError] = useState<string | null>(null);

  const dependencyOptions =
    allTasks.data?.results.filter((candidate) => candidate.id !== task.id) ??
    [];

  async function handleRerun() {
    setError(null);
    try {
      await rerunTask.mutateAsync({ taskId: task.id, rationale });
      setRationale("");
    } catch (rerunError) {
      setError(getErrorMessage(rerunError));
    }
  }

  async function handleSubmit(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setError(null);
    try {
      await updateTask.mutateAsync({
        title,
        description,
        status,
        priority,
        owner: owner.trim() ? owner.trim() : null,
        assigned_agent: assignedAgent,
        provider,
        model: modelName,
        scope,
        depends_on: dependsOn,
        rationale,
      });
      setRationale("");
    } catch (submitError) {
      setError(getErrorMessage(submitError));
    }
  }

  return (
    <>
      <PageHeader
        title={task.title}
        description={
          <>
            Task <span className="font-mono text-xs">{task.id}</span> ·
            updated{" "}
            <time dateTime={task.updated_at}>
              {formatDateTime(task.updated_at)}
            </time>
          </>
        }
        actions={
          <>
            <StatusBadge value={task.status} />
            {rerunnableStatuses.includes(task.status) && (
              <Button
                variant="secondary"
                onClick={() => void handleRerun()}
                disabled={rerunTask.isPending}
              >
                {rerunTask.isPending ? "Queueing…" : "Re-run task"}
              </Button>
            )}
          </>
        }
      />

      {task.failure_reason && (
        <div className="mb-4">
          <InlineAlert
            message={`Agent failure reason: ${task.failure_reason}`}
          />
        </div>
      )}

      <p className="mb-4 text-sm">
        <Link
          to={`/engagements/${encodeURIComponent(slug)}`}
          className="text-sky-700 hover:underline"
        >
          ← Back to engagement
        </Link>
      </p>

      <Card
        title="Task details"
        description="Status transitions are validated by the backend; invalid transitions return an error."
      >
        {error && (
          <div className="mb-4">
            <InlineAlert message={error} />
          </div>
        )}
        <form
          className="space-y-4"
          onSubmit={(event) => void handleSubmit(event)}
        >
          <div>
            <label
              htmlFor="task-detail-title"
              className="mb-1 block text-sm font-medium text-slate-700"
            >
              Title
            </label>
            <input
              id="task-detail-title"
              value={title}
              onChange={(event) => setTitle(event.target.value)}
              required
              className="w-full rounded-md border border-slate-300 px-3 py-2 text-sm"
            />
          </div>
          <div>
            <label
              htmlFor="task-detail-description"
              className="mb-1 block text-sm font-medium text-slate-700"
            >
              Description
            </label>
            <textarea
              id="task-detail-description"
              value={description}
              onChange={(event) => setDescription(event.target.value)}
              rows={3}
              className="w-full rounded-md border border-slate-300 px-3 py-2 text-sm"
            />
          </div>
          <div className="grid gap-3 sm:grid-cols-2">
            <div>
              <label
                htmlFor="task-detail-status"
                className="mb-1 block text-sm font-medium text-slate-700"
              >
                Status
              </label>
              <select
                id="task-detail-status"
                value={status}
                onChange={(event) =>
                  setStatus(event.target.value as TaskStatus)
                }
                className="w-full rounded-md border border-slate-300 px-3 py-2 text-sm"
              >
                {statuses.map((value) => (
                  <option key={value} value={value}>
                    {value}
                  </option>
                ))}
              </select>
            </div>
            <div>
              <label
                htmlFor="task-detail-priority"
                className="mb-1 block text-sm font-medium text-slate-700"
              >
                Priority
              </label>
              <select
                id="task-detail-priority"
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
                htmlFor="task-detail-provider"
                className="mb-1 block text-sm font-medium text-slate-700"
              >
                Provider
              </label>
              <select
                id="task-detail-provider"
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
                htmlFor="task-detail-model"
                className="mb-1 block text-sm font-medium text-slate-700"
              >
                Model
              </label>
              <input
                id="task-detail-model"
                value={modelName}
                list={
                  provider === "openrouter"
                    ? "task-detail-openrouter-models"
                    : undefined
                }
                onChange={(event) => setModelName(event.target.value)}
                placeholder={
                  provider === "openrouter"
                    ? "Select or type an OpenRouter model"
                    : "Worker/default model"
                }
                className="w-full rounded-md border border-slate-300 px-3 py-2 text-sm"
              />
              <datalist id="task-detail-openrouter-models">
                {openRouterModels.map((modelId) => (
                  <option key={modelId} value={modelId} />
                ))}
              </datalist>
            </div>
            <div>
              <label
                htmlFor="task-detail-owner"
                className="mb-1 block text-sm font-medium text-slate-700"
              >
                Owner
              </label>
              <input
                id="task-detail-owner"
                value={owner}
                onChange={(event) => setOwner(event.target.value)}
                className="w-full rounded-md border border-slate-300 px-3 py-2 text-sm"
              />
            </div>
            <div>
              <label
                htmlFor="task-detail-agent"
                className="mb-1 block text-sm font-medium text-slate-700"
              >
                Assigned agent
              </label>
              <input
                id="task-detail-agent"
                value={assignedAgent}
                onChange={(event) => setAssignedAgent(event.target.value)}
                className="w-full rounded-md border border-slate-300 px-3 py-2 text-sm"
              />
            </div>
          </div>
          <div>
            <label
              htmlFor="task-detail-scope"
              className="mb-1 block text-sm font-medium text-slate-700"
            >
              Scope
            </label>
            <input
              id="task-detail-scope"
              value={scope}
              onChange={(event) => setScope(event.target.value)}
              className="w-full rounded-md border border-slate-300 px-3 py-2 text-sm"
            />
          </div>
          <div>
            <label
              htmlFor="task-detail-dependencies"
              className="mb-1 block text-sm font-medium text-slate-700"
            >
              Dependencies
            </label>
            <select
              id="task-detail-dependencies"
              multiple
              value={dependsOn}
              onChange={(event) =>
                setDependsOn(
                  Array.from(event.target.selectedOptions, (option) => option.value),
                )
              }
              className="min-h-24 w-full rounded-md border border-slate-300 px-3 py-2 text-sm"
            >
              {dependencyOptions.map((candidate) => (
                <option key={candidate.id} value={candidate.id}>
                  {candidate.title} ({candidate.status})
                </option>
              ))}
            </select>
          </div>
          <div>
            <label
              htmlFor="task-detail-rationale"
              className="mb-1 block text-sm font-medium text-slate-700"
            >
              Rationale (audit trail)
            </label>
            <textarea
              id="task-detail-rationale"
              value={rationale}
              onChange={(event) => setRationale(event.target.value)}
              rows={2}
              className="w-full rounded-md border border-slate-300 px-3 py-2 text-sm"
            />
          </div>
          <Button type="submit" disabled={updateTask.isPending}>
            {updateTask.isPending ? "Saving…" : "Save task"}
          </Button>
        </form>
      </Card>
    </>
  );
}

export function TaskDetailPage() {
  const { slug = "", taskId = "" } = useParams<{
    slug: string;
    taskId: string;
  }>();
  const query = useTask(slug, taskId);

  if (!slug || !taskId) {
    return (
      <ErrorState
        title="Task not found"
        message="The engagement or task identifier is missing."
      />
    );
  }

  if (query.isLoading) {
    return <LoadingState label="Loading task…" />;
  }
  if (query.isError) {
    return (
      <ErrorState
        title="Could not load task"
        message={getErrorMessage(query.error)}
        onRetry={() => void query.refetch()}
      />
    );
  }
  if (!query.data) {
    return (
      <ErrorState
        title="Task not found"
        message="The requested task is not available."
      />
    );
  }

  return (
    <TaskDetailForm
      key={`${query.data.id}:${query.data.updated_at}`}
      slug={slug}
      task={query.data}
    />
  );
}
