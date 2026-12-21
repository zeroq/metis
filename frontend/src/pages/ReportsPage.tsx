import { useState } from "react";
import { Link, useParams } from "react-router-dom";

import { Button } from "../components/ui/Button";
import { Card } from "../components/ui/Card";
import {
  EmptyState,
  ErrorState,
  InlineAlert,
  LoadingState,
} from "../components/ui/StatePanels";
import { PageHeader, StatusBadge } from "../components/ui/StatusBadge";
import {
  useCreateReport,
  useReports,
} from "../hooks/useMetisQueries";
import { getErrorMessage } from "../lib/errors";
import { formatDateTime } from "../lib/format";
import { metisApi } from "../services/metisApi";
import type {
  ReportCreateInput,
  ReportListItem,
  ReportTemplate,
} from "../types/api";

export function ReportsPage() {
  const { slug } = useParams();
  const engagementSlug = slug ?? "";

  const reportsQuery = useReports(engagementSlug);
  const createReport = useCreateReport(engagementSlug);

  const [title, setTitle] = useState("");
  const [template, setTemplate] = useState<ReportTemplate>("TECHNICAL");
  const [createError, setCreateError] = useState<string | null>(null);
  const [downloadError, setDownloadError] = useState<string | null>(null);

  const reports = reportsQuery.data ?? [];

  if (reportsQuery.isLoading) {
    return <LoadingState label="Loading reports…" />;
  }

  if (reportsQuery.isError) {
    return (
      <ErrorState
        title="Could not load reports"
        message={getErrorMessage(reportsQuery.error)}
        onRetry={() => void reportsQuery.refetch()}
      />
    );
  }

  async function handleGenerate() {
    setCreateError(null);
    try {
      const input: ReportCreateInput = {
        title: title || undefined,
        template,
      };
      await createReport.mutateAsync(input);
      setTitle("");
      setTemplate("TECHNICAL");
    } catch (error) {
      setCreateError(getErrorMessage(error));
    }
  }

  async function handleExport(report: ReportListItem, format: "markdown" | "json") {
    setDownloadError(null);
    try {
      const blob = await metisApi.exportReport(
        engagementSlug,
        report.id,
        format,
      );
      const url = URL.createObjectURL(blob);
      const anchor = document.createElement("a");
      anchor.href = url;
      anchor.download =
        format === "json" ? `manifest-${report.id}.json` : `report-${report.id}.md`;
      document.body.appendChild(anchor);
      anchor.click();
      document.body.removeChild(anchor);
      URL.revokeObjectURL(url);
    } catch (error) {
      setDownloadError(getErrorMessage(error));
    }
  }

  return (
    <>
      <p className="mb-3 text-sm">
        <Link
          to="/engagements"
          className="text-sky-700 hover:text-sky-900 hover:underline"
        >
          ← Back to engagements
        </Link>
      </p>

      <PageHeader
        title="Reports"
        description={
          engagementSlug
            ? `Generated reports for engagement "${engagementSlug}"`
            : undefined
        }
      />

      <Card title="Generate Report" className="mb-4">
        <form
          onSubmit={(event) => {
            event.preventDefault();
            void handleGenerate();
          }}
        >
          <div className="grid items-end gap-3 sm:grid-cols-4">
            <div className="sm:col-span-2">
              <label
                className="mb-1 block text-xs font-medium text-slate-700"
                htmlFor="report-title"
              >
                Title
              </label>
              <input
                id="report-title"
                value={title}
                onChange={(event) => setTitle(event.target.value)}
                className="w-full rounded-md border border-slate-300 px-3 py-2 text-sm"
                placeholder="Optional report title"
              />
            </div>
            <div>
              <label
                className="mb-1 block text-xs font-medium text-slate-700"
                htmlFor="report-template"
              >
                Template
              </label>
              <select
                id="report-template"
                value={template}
                onChange={(event) =>
                  setTemplate(event.target.value as ReportTemplate)
                }
                className="w-full rounded-md border border-slate-300 px-3 py-2 text-sm"
              >
                <option value="TECHNICAL">Technical</option>
                <option value="EXECUTIVE">Executive</option>
              </select>
            </div>
            <div>
              <Button type="submit" disabled={createReport.isPending}>
                {createReport.isPending ? "Generating…" : "Generate Report"}
              </Button>
            </div>
          </div>
          {createError && (
            <div className="mt-3">
              <InlineAlert message={createError} />
            </div>
          )}
        </form>
      </Card>

      {downloadError && (
        <div className="mb-4">
          <InlineAlert message={downloadError} />
        </div>
      )}

      {reports.length === 0 ? (
        <EmptyState
          title="No reports"
          description={
            <>
              No reports have been generated for this engagement yet. Reports are
              snapshots of confirmed findings and their linked evidence.
            </>
          }
        />
      ) : (
        <Card title="Generated Reports">
          <ul className="divide-y divide-slate-200" aria-label="Reports">
            {reports.map((report) => (
              <li key={report.id} className="py-4">
                <div className="flex flex-wrap items-start gap-4">
                  <div className="min-w-0 flex-1">
                    <div className="flex items-baseline gap-2">
                      <h3 className="font-medium text-slate-900">
                        {report.title || "Untitled report"}
                      </h3>
                      <StatusBadge value={report.status} />
                    </div>
                    <p className="mt-1 text-xs text-slate-600">
                      {report.template_name} • Generated by{" "}
                      {report.generated_by || "system"} at{" "}
                      {formatDateTime(report.created_at)}
                    </p>
                    <p className="mt-1 text-xs text-slate-600">
                      Confirmed findings: {report.finding_count} · Evidence
                      artifacts: {report.evidence_count}
                    </p>
                    <p className="mt-1 text-xs text-slate-500 break-all">
                      Commit: {report.git_commit_hash || "—"} · Path:{" "}
                      {report.git_path || "—"}
                    </p>
                  </div>
                  <div className="flex items-center gap-2">
                    <Button
                      variant="secondary"
                      onClick={() => void handleExport(report, "markdown")}
                    >
                      Export Markdown
                    </Button>
                    <Button
                      variant="secondary"
                      onClick={() => void handleExport(report, "json")}
                    >
                      Export Manifest
                    </Button>
                  </div>
                </div>
              </li>
            ))}
          </ul>
        </Card>
      )}
    </>
  );
}
