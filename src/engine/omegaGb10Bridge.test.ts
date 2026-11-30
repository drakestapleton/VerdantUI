import assert from 'node:assert/strict';
import { afterEach, describe, it } from 'node:test';
import { probeOmegaVq05, resetOmegaVq05Cache, streamOmegaVq05Turn } from './omegaGb10Bridge';

const originalFetch = globalThis.fetch;

afterEach(() => {
  globalThis.fetch = originalFetch;
  resetOmegaVq05Cache();
});

describe('omegaGb10Bridge', () => {
  it('returns null gracefully when no local Omega GB10 daemon is running', async () => {
    globalThis.fetch = (async () => {
      throw new Error('ECONNREFUSED');
    }) as typeof fetch;

    const status = await probeOmegaVq05();
    assert.equal(status, null);

    const chunks = [];
    for await (const c of streamOmegaVq05Turn('hello', [], new AbortController().signal)) {
      chunks.push(c);
    }
    assert.equal(chunks.length, 0);
  });

  it('streams SSE chat chunks when local Omega GB10 daemon advertises chat_ready', async () => {
    const encoder = new TextEncoder();
    const ssePayload = [
      'data: {"choices":[{"delta":{"content":"Hello"}}]}\n\n',
      'data: {"choices":[{"delta":{"content":" GB10"}}]}\n\n',
      'data: [DONE]\n\n',
    ].join('');

    globalThis.fetch = (async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url.endsWith('/health')) {
        return new Response(
          JSON.stringify({
            ok: true,
            chat_ready: true,
            model: 'ternary-bonsai-2.5-27b-vq05-s64',
            engine: 'omz-vq05-s64',
            hardware: 'DGX-Spark-Blackwell-GB10-SM121-VFIO',
            layers: 64,
            tensors_run: 401,
            active_params: 25598525440,
            slab_bytes: 2099265536,
            bpw: 0.625,
            compression_vs_bf16: '25.6x',
            elastic_rows: 16,
            dispatches: 1,
            gpu_us: 71640,
            wall_us: 160000,
            lm_head_us: 2840,
            eff_tflops_x100: 1143,
            bf16_eq_gbps: 714,
            agg16_toks_x10: 2233,
            lm_c0: '0x3e320000',
            lm_c248319: '0xbe020000',
            fault: '0x00000000',
            nvidia_mods: 0,
            xid_delta: 0,
          }),
          { status: 200, headers: { 'content-type': 'application/json' } },
        );
      }
      if (url.endsWith('/v1/chat/completions')) {
        const stream = new ReadableStream<Uint8Array>({
          start(controller) {
            controller.enqueue(encoder.encode(ssePayload));
            controller.close();
          },
        });
        return new Response(stream, {
          status: 200,
          headers: { 'content-type': 'text/event-stream' },
        });
      }
      return new Response('not found', { status: 404 });
    }) as typeof fetch;

    const chunks = [];
    for await (const c of streamOmegaVq05Turn('hi', [], new AbortController().signal)) {
      chunks.push(c);
    }
    assert.equal(chunks.length, 2);
    assert.equal(chunks[0]?.text, 'Hello');
    assert.equal(chunks[1]?.text, 'Hello GB10');
  });
});
