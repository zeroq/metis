import { describe, expect, it, vi } from "vitest";

import { ApiError } from "../src/lib/apiClient";
import { metisApi } from "../src/services/metisApi";
import { jsonResponse } from "./testUtils";

describe("apiClient / metisApi", () => {
  it("sends JSON, credentials, and the CSRF header for mutations", async () => {
    document.cookie = "csrftoken=test-csrf-token; path=/";
    const fetchMock = vi
      .spyOn(globalThis, "fetch")
      .mockResolvedValueOnce(
        jsonResponse({ id: "eng-1", slug: "acme-web", name: "Acme Web" }, 201),
      );

    const result = await metisApi.createEngagement({
      slug: "acme-web",
      name: "Acme Web",
    });

    expect(result.slug).toBe("acme-web");
    expect(fetchMock).toHaveBeenCalledTimes(1);
    const [url, init] = fetchMock.mock.calls[0];
    expect(url).toBe("/api/engagements/");
    expect(init?.method).toBe("POST");
    expect(init?.credentials).toBe("include");
    const headers = init?.headers as Headers;
    expect(headers.get("Content-Type")).toBe("application/json");
    expect(headers.get("X-CSRFToken")).toBe("test-csrf-token");
    expect(init?.body).toBe(
      JSON.stringify({ slug: "acme-web", name: "Acme Web" }),
    );
    fetchMock.mockRestore();
  });

  it("builds paginated query paths", async () => {
    const fetchMock = vi
      .spyOn(globalThis, "fetch")
      .mockResolvedValueOnce(
        jsonResponse({ count: 0, next: null, previous: null, results: [] }),
      );

    await metisApi.listEngagements(2);

    expect(fetchMock.mock.calls[0][0]).toBe("/api/engagements/?page=2");
    fetchMock.mockRestore();
  });

  it("surfaces API error details as ApiError", async () => {
    const fetchMock = vi
      .spyOn(globalThis, "fetch")
      .mockResolvedValueOnce(
        jsonResponse(
          { detail: "Authentication credentials were not provided." },
          403,
        ),
      );

    await expect(metisApi.listEngagements()).rejects.toMatchObject({
      name: "ApiError",
      status: 403,
      message: "Authentication credentials were not provided.",
    });
    fetchMock.mockRestore();
  });

  it("formats field validation errors and network failures", async () => {
    const fetchMock = vi
      .spyOn(globalThis, "fetch")
      .mockResolvedValueOnce(
        jsonResponse({ slug: ["An engagement with this slug exists."] }, 400),
      );

    await expect(
      metisApi.createEngagement({ slug: "dup", name: "Dup" }),
    ).rejects.toMatchObject({
      status: 400,
      message: "slug: An engagement with this slug exists.",
    });
    fetchMock.mockRestore();

    const networkMock = vi
      .spyOn(globalThis, "fetch")
      .mockRejectedValueOnce(new TypeError("network down"));
    const error = await metisApi.listEngagements().catch((err: unknown) => err);
    expect(error).toBeInstanceOf(ApiError);
    expect(error).toMatchObject({
      status: 0,
      message: "Unable to reach the METIS API.",
    });
    networkMock.mockRestore();
  });
});
