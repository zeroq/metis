import { ApiError } from "./apiClient";

export function getErrorMessage(error: unknown): string {
  if (error instanceof ApiError) {
    if (error.status === 401) {
      return error.message;
    }
    if (error.status === 403) {
      return `${error.message} Sign in with an account that has access to this resource.`;
    }
    if (error.status === 404) {
      return "The requested record was not found or is not available to your account.";
    }
    return error.message;
  }
  if (error instanceof Error) {
    return error.message;
  }
  return "An unexpected error occurred.";
}
