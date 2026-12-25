// Reading and writing pipes without losing messages on Windows.
//
// When libuv finds a pipe empty, it starts a read and cancels it. If another process writes 64 to
// 128 KB at that moment, Windows can report success with 0 bytes written. Node ignores that count
// when it writes to process.stdout, so the whole message is lost without an error.
import { writeSync } from "node:fs";
import { type Readable, Writable } from "node:stream";
import { finished } from "node:stream/promises";
import { setImmediate as nextTurn } from "node:timers/promises";
import { isatty } from "node:tty";

/**
 * Yields a stream's chunks without ever making libuv read from an empty pipe, so that a server's
 * writes cannot be lost.
 *
 * `for await` on the stream itself is not safe: it asks for more data from inside libuv's read
 * callback, which wakes libuv a second time for data it has already read. Listening for `data` is
 * not safe either when a message ends on a multiple of 64 KB.
 */
export async function* readChunks(source: Readable): AsyncGenerator<Buffer, void> {
  let wake = () => {};
  // Must stay attached: without it, Node discards unread output when a child process exits.
  source.on("readable", () => wake());
  const ended = finished(source, { writable: false });
  ended.then(
    () => wake(),
    () => wake(),
  );
  try {
    for (;;) {
      await nextTurn(); // Leaves the read callback.
      const chunk = source.read() as Buffer | null;
      if (chunk) yield chunk;
      else if (source.readableEnded || source.destroyed) return await ended;
      else await new Promise<void>((resolve) => (wake = resolve));
    }
  } finally {
    source.destroy();
  }
}

/** process.stdout, except that on Windows it writes again until the pipe has taken every byte. */
export function openStdout(): Writable {
  if (process.platform !== "win32" || isatty(1)) return process.stdout;
  return new Writable({
    write(chunk: Buffer, _encoding, done) {
      try {
        for (let sent = 0; sent < chunk.length; ) sent += writeSync(1, chunk, sent);
        done();
      } catch (error) {
        done(error as Error);
      }
    },
  });
}
