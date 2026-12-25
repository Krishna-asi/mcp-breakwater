export class MessageTooLargeError extends Error {
  constructor(readonly limit: number) {
    super(`message is larger than ${limit} bytes`);
  }
}

const NEWLINE = 0x0a;

/**
 * Splits a byte stream into newline-delimited lines.
 *
 * Works on bytes, not strings: 0x0a never occurs inside a multi-byte UTF-8
 * character, so a chunk may end anywhere without corrupting text.
 */
export class LineFramer {
  #pending: Buffer[] = [];
  #pendingBytes = 0;

  constructor(readonly maxBytes: number) {}

  /** Yields each line completed by this chunk, without its newline. */
  *push(chunk: Buffer): Generator<Buffer> {
    let start = 0;
    for (;;) {
      const newline = chunk.indexOf(NEWLINE, start);
      const end = newline === -1 ? chunk.length : newline;
      this.#append(chunk.subarray(start, end));
      if (newline === -1) return;
      yield this.#take();
      start = newline + 1;
    }
  }

  /** Returns a final line that had no trailing newline, if there is one. */
  end(): Buffer | undefined {
    return this.#pendingBytes > 0 ? this.#take() : undefined;
  }

  #append(part: Buffer): void {
    if (part.length === 0) return;
    this.#pendingBytes += part.length;
    if (this.#pendingBytes > this.maxBytes) throw new MessageTooLargeError(this.maxBytes);
    this.#pending.push(part);
  }

  #take(): Buffer {
    const line = this.#pending.length === 1 ? this.#pending[0]! : Buffer.concat(this.#pending);
    this.#pending = [];
    this.#pendingBytes = 0;
    return line;
  }
}
