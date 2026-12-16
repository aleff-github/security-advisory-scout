import { afterEach, beforeEach, vi } from "vitest";
import { clearAllCaches } from "../src/cache";
import { configureUpstreams } from "../src/config";

beforeEach(() => {
  clearAllCaches();
  configureUpstreams(undefined);
});

afterEach(() => {
  vi.unstubAllGlobals();
  vi.useRealTimers();
});
