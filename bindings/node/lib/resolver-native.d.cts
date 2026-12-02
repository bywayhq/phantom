export interface NativeDnsResolver {
  subscribe(onReady: () => void): void;
  take(): {ticket: bigint; host: string} | null;
  isActive(ticket: bigint): boolean;
  cancelled(ticket: bigint): Promise<void>;
  complete(ticket: bigint, answer: object): void;
  fail(ticket: bigint, original: unknown): boolean;
  wasReported(ticket: bigint): boolean;
  acknowledge(ticket: bigint): void;
  discard(ticket: bigint): void;
  stop(): void;
  close(timeoutMs: number): Promise<void>;
}
