export interface ProviderOption {
  value: string;
  label: string;
}

export const providerOptions: ProviderOption[] = [
  { value: "", label: "Worker default" },
  { value: "openai_compatible", label: "OpenAI-compatible" },
  { value: "openrouter", label: "OpenRouter" },
];

export const openRouterModels: string[] = [
  "openrouter/auto",
  "anthropic/claude-sonnet-4",
  "anthropic/claude-3.5-haiku",
  "openai/gpt-4o-mini",
  "openai/gpt-4o",
  "google/gemini-2.5-flash",
  "deepseek/deepseek-chat-v3-0324",
  "meta-llama/llama-3.3-70b-instruct",
];
