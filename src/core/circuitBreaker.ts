import type { CircuitBreakerState } from './types';

export interface CircuitBreakerOptions {
  failureThreshold?: number;
  maxCegarRounds?: number;
  baseDelayMs?: number;
}

export class CircuitBreaker {
  private state: CircuitBreakerState = 'CLOSED';
  private consecutiveFailures = 0;
  private seenStateDigests = new Set<string>();
  private readonly failureThreshold: number;
  private readonly maxCegarRounds: number;
  private readonly baseDelayMs: number;

  constructor(options: CircuitBreakerOptions = {}) {
    this.failureThreshold = options.failureThreshold ?? 3;
    this.maxCegarRounds = options.maxCegarRounds ?? 5;
    this.baseDelayMs = options.baseDelayMs ?? 40;
  }

  getState(): CircuitBreakerState {
    return this.state;
  }

  setState(state: CircuitBreakerState): void {
    this.state = state;
  }

  recordSuccess(): void {
    this.consecutiveFailures = 0;
    this.state = 'CLOSED';
  }

  recordFailure(): CircuitBreakerState {
    this.consecutiveFailures += 1;
    if (this.consecutiveFailures >= this.failureThreshold) {
      this.state = 'OPEN';
    }
    return this.state;
  }

  forceOpen(): void {
    this.state = 'OPEN';
  }

  recordStateDigest(digest: string): { oscillationDetected: boolean } {
    if (this.seenStateDigests.has(digest)) {
      this.state = 'OPEN';
      return { oscillationDetected: true };
    }
    this.seenStateDigests.add(digest);
    return { oscillationDetected: false };
  }

  hasExhaustedRounds(round: number): boolean {
    if (round >= this.maxCegarRounds) {
      this.state = 'OPEN';
      return true;
    }
    return false;
  }

  hydrateSeenDigests(digests: string[]): void {
    for (const d of digests) {
      this.seenStateDigests.add(d);
    }
  }

  async waitBackoff(attempt: number): Promise<number> {
    const delayMs = this.baseDelayMs * Math.pow(2, Math.max(0, attempt - 1));
    await new Promise((resolve) => setTimeout(resolve, delayMs));
    return delayMs;
  }
}
