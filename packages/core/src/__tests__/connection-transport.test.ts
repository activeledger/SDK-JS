import { createServer, RequestListener, Server } from "http";
import { AddressInfo } from "net";
import { Connection } from "../connection";
import { IBaseTransaction } from "../interfaces";

/**
 * Connection over a real socket: axios is not mocked here, so the limits are
 * checked as they take effect and not only as options handed to axios.
 */
describe("Connection limits over HTTP", () => {
  const tx: IBaseTransaction = {
    $sigs: { a: "sig" },
    $tx: { $namespace: "default", $contract: "c", $i: { a: {} } },
  };
  const maxReplyBytes = 32 * 1024 * 1024;
  let server: Server;

  const serve = async (listener: RequestListener): Promise<number> => {
    server = createServer(listener);
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
    return (server.address() as AddressInfo).port;
  };

  afterEach(async () => {
    server.closeAllConnections();
    await new Promise((resolve) => server.close(resolve));
  });

  it("rejects when the node has not replied within the timeout", async () => {
    const portNumber = await serve(() => undefined);
    const connection = new Connection({ protocol: "http", address: "127.0.0.1", portNumber, timeout: 100 });

    await expect(connection.sendTransaction(tx)).rejects.toThrow("timeout of 100ms exceeded");
  });

  it("waits for a slow reply when the timeout is 0", async () => {
    const portNumber = await serve((_, response) => {
      setTimeout(() => response.end('{"$summary":{}}'), 300);
    });
    const connection = new Connection({ protocol: "http", address: "127.0.0.1", portNumber, timeout: 0 });

    await expect(connection.sendTransaction(tx)).resolves.toEqual({ $summary: {} });
  });

  it("accepts a reply of exactly 32 MB", async () => {
    const portNumber = await serve((_, response) => response.end('{"$summary":{}}'.padEnd(maxReplyBytes)));

    await expect(new Connection("http", "127.0.0.1", portNumber).sendTransaction(tx)).resolves.toEqual({
      $summary: {},
    });
  });

  it("rejects a reply one byte over 32 MB", async () => {
    const portNumber = await serve((_, response) => response.end('{"$summary":{}}'.padEnd(maxReplyBytes + 1)));

    await expect(new Connection("http", "127.0.0.1", portNumber).sendTransaction(tx)).rejects.toThrow(
      `maxContentLength size of ${maxReplyBytes} exceeded`,
    );
  });
});
