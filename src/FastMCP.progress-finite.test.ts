import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { expect, it, vi } from "vitest";

import { FastMCP } from "./FastMCP.js";

it("does not emit progress notifications whose progress is not a finite number", async () => {
  const server = new FastMCP({ name: "Test", version: "1.0.0" });

  server.addTool({
    execute: async (_args, { reportProgress }) => {
      await reportProgress({ progress: Number.NaN, total: 10 });
      await reportProgress({ progress: Number.POSITIVE_INFINITY });
      await reportProgress({} as { progress: number });
      await reportProgress({ progress: 1, total: Number.NaN });
      await reportProgress({ progress: 2, total: 2 });
      return "done";
    },
    name: "work",
  });

  const [clientTransport, serverTransport] =
    InMemoryTransport.createLinkedPair();
  const client = new Client({ name: "test-client", version: "0.0.0" });
  const onError = vi.fn();
  const progressCalls: Array<{ progress: number; total?: number }> = [];

  client.onerror = onError;

  const [session] = await Promise.all([
    server.connect(serverTransport),
    client.connect(clientTransport),
  ]);

  try {
    await client.callTool({ name: "work" }, undefined, {
      onprogress: (progress) => {
        progressCalls.push(progress);
      },
    });

    expect(onError).not.toHaveBeenCalled();
    expect(progressCalls).toEqual([{ progress: 1 }, { progress: 2, total: 2 }]);
  } finally {
    await client.close();
    await session.close();
  }
});
