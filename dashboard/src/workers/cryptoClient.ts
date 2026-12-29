/**
 * Promise-based RPC wrapper over the dedicated crypto Web Worker.
 * Terminating/locking zeroes buffers inside the worker and drops references.
 */

import type { AckDraft, AlertDraft, KeyStatus } from "../types.ts";
import type { WorkerDecryptOutcome, WorkerRequest } from "./cryptoWorker.ts";

interface WorkerResponse {
  id: number;
  ok: boolean;
  result?: unknown;
  error?: string;
}

type DistributiveOmit<T, K extends keyof T> = T extends unknown ? Omit<T, K> : never;

export class CryptoWorkerClient {
  private worker: Worker | null = null;
  private nextId = 1;
  private pending = new Map<
    number,
    { resolve: (val: unknown) => void; reject: (err: Error) => void }
  >();

  private ensureWorker(): Worker {
    if (!this.worker) {
      this.worker = new Worker(new URL("./cryptoWorker.ts", import.meta.url), {
        type: "module",
      });
      this.worker.onmessage = (event: MessageEvent<WorkerResponse>) => {
        const msg = event.data;
        const entry = this.pending.get(msg.id);
        if (!entry) return;
        this.pending.delete(msg.id);
        if (msg.ok) {
          entry.resolve(msg.result);
        } else {
          entry.reject(new Error(msg.error ?? "Crypto worker failed"));
        }
      };
      this.worker.onerror = () => {
        for (const [, entry] of this.pending) {
          entry.reject(new Error("Crypto worker crashed"));
        }
        this.pending.clear();
      };
    }
    return this.worker;
  }

  private call<T>(payload: DistributiveOmit<WorkerRequest, "id">): Promise<T> {
    const id = this.nextId++;
    const worker = this.ensureWorker();
    return new Promise<T>((resolve, reject) => {
      this.pending.set(id, {
        resolve: resolve as (v: unknown) => void,
        reject,
      });
      worker.postMessage({ ...payload, id });
    });
  }

  unlockDecryption(privHex: string): Promise<KeyStatus> {
    return this.call<KeyStatus>({ op: "unlock_decryption", privHex });
  }

  unlockSigning(seedHex: string): Promise<KeyStatus> {
    return this.call<KeyStatus>({ op: "unlock_signing", seedHex });
  }

  async lockAndReset(): Promise<KeyStatus> {
    if (this.worker) {
      try {
        await this.call<KeyStatus>({ op: "lock_all" });
      } catch {
        // Still terminate the worker unconditionally.
      }
      this.worker.terminate();
      this.worker = null;
    }
    for (const [, entry] of this.pending) {
      entry.reject(new Error("Keys locked"));
    }
    this.pending.clear();
    return {
      decryptionUnlocked: false,
      encKeyIdHex: null,
      signingUnlocked: false,
      signKeyIdHex: null,
    };
  }

  decryptBatch(
    items: Array<{ id: string; frameB64: string }>,
    minPowBits: number,
  ): Promise<WorkerDecryptOutcome[]> {
    return this.call<WorkerDecryptOutcome[]>({ op: "decrypt_batch", items, minPowBits });
  }

  signAlert(
    draft: AlertDraft,
  ): Promise<{ frameB64: string; dedupHashHex: string; keyIdHex: string }> {
    return this.call({ op: "sign_alert", draft });
  }

  signAck(
    draft: AckDraft,
  ): Promise<{ frameB64: string; dedupHashHex: string; keyIdHex: string }> {
    return this.call({ op: "sign_ack", draft });
  }
}
