/**
 * Live Omega Helix · Blackwell GB10 OMZ-VQ05-S64 (0.625 bpw, 2.10 GB 27B) bridge for VerdantUI.
 *
 * Connects VerdantUI's @assistant-ui/react chatbox directly to the local Pure-OM-2
 * Blackwell GB10 daemon (/api/vq05 -> 127.0.0.1:18775 -> DGX Spark SM121 VFIO):
 * - When the daemon advertises `chat_ready: true`, streams real autoregressive UTF-8 tokens
 *   from `POST /api/vq05/v1/chat/completions` (OpenAI-compatible SSE).
 * - Otherwise, executes a live full 64-layer + 248,320-vocab lm_head (25.60B weights) Tensor Core
 *   pass via `POST /api/omega/vq05` and reports the real silicon telemetry inline.
 */

export interface OmegaVq05Status {
  readonly ok: boolean;
  readonly engine: string;
  readonly hardware: string;
  readonly scope?: string;
  readonly layers: number;
  readonly tensors_run: number;
  readonly active_params: number;
  readonly slab_bytes: number;
  readonly bpw: number;
  readonly compression_vs_bf16: string;
  readonly elastic_rows: number;
  readonly dispatches: number;
  readonly gpu_us: number;
  readonly wall_us: number;
  readonly lm_head_us: number;
  readonly eff_tflops_x100: number;
  readonly bf16_eq_gbps: number;
  readonly agg16_toks_x10: number;
  readonly lm_c0: string;
  readonly lm_c248319: string;
  readonly fault: string;
  readonly nvidia_mods: number;
  readonly xid_delta: number;
  readonly chat_ready?: boolean;
  readonly model?: string;
}

export interface OmegaChatChunk {
  readonly text: string;
  readonly tokenCount: number;
  readonly tokensPerSecond: number;
  readonly status?: OmegaVq05Status;
}

let cachedHealth: { ts: number; data: OmegaVq05Status | null } | null = null;

export function resetOmegaVq05Cache(): void {
  cachedHealth = null;
}

export async function probeOmegaVq05(signal?: AbortSignal): Promise<OmegaVq05Status | null> {
  const now = Date.now();
  if (cachedHealth && cachedHealth.data && now - cachedHealth.ts < 60000) {
    return cachedHealth.data;
  }
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), 5000);
  const onAbort = () => ctrl.abort();
  signal?.addEventListener('abort', onAbort, { once: true });
  try {
    const res = await fetch('/api/vq05/health', {
      method: 'GET',
      cache: 'no-store',
      signal: ctrl.signal,
    });
    if (!res.ok) {
      cachedHealth = { ts: now, data: null };
      return null;
    }
    const data = (await res.json()) as OmegaVq05Status;
    const valid = Boolean(
      data && data.ok && typeof data.engine === 'string' && data.engine.startsWith('omz-'),
    );
    cachedHealth = { ts: now, data: valid ? data : null };
    return valid ? data : null;
  } catch {
    cachedHealth = { ts: now, data: null };
    return null;
  } finally {
    clearTimeout(timer);
    signal?.removeEventListener('abort', onAbort);
  }
}

export async function* streamOmegaVq05Turn(
  prompt: string,
  history: ReadonlyArray<{ role: string; content: string }>,
  signal: AbortSignal,
): AsyncGenerator<OmegaChatChunk, void, unknown> {
  const health = await probeOmegaVq05(signal);
  if (!health) return;

  // Path 1: Full autoregressive SSE chat decoder on Spark (/v1/chat/completions)
  if (health.chat_ready) {
    yield {
      text: `_Connecting to ${health.model ?? '27B OMZ-T2'} (${health.hardware})…_`,
      tokenCount: 0,
      tokensPerSecond: 0,
      status: health,
    };
    const res = await fetch('/api/vq05/v1/chat/completions', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        model: health.model ?? 'ternary-bonsai-2.5-27b-vq05-s64',
        stream: true,
        max_tokens: 128,
        messages: [...history, { role: 'user', content: prompt }],
      }),
      signal,
    });
    if (res.ok && res.body) {
      const reader = res.body.getReader();
      const decoder = new TextDecoder();
      let buf = '';
      let acc = '';
      let tokCount = 0;
      const t0 = performance.now();
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        buf += decoder.decode(value, { stream: true });
        let nl: number;
        while ((nl = buf.indexOf('\n')) !== -1) {
          const line = buf.slice(0, nl).trim();
          buf = buf.slice(nl + 1);
          if (!line.startsWith('data:')) continue;
          const payload = line.slice(5).trim();
          if (payload === '[DONE]') break;
          try {
            const obj = JSON.parse(payload) as {
              choices?: Array<{ delta?: { content?: string } }>;
              omega?: OmegaVq05Status;
            };
            const piece = obj.choices?.[0]?.delta?.content ?? '';
            if (piece) {
              acc += piece;
              tokCount += 1;
              const elapsedSec = Math.max((performance.now() - t0) / 1000, 0.001);
              yield {
                text: acc,
                tokenCount: tokCount,
                tokensPerSecond: tokCount / elapsedSec,
                status: obj.omega ?? health,
              };
            }
          } catch {
            // ignore partial/malformed SSE comment lines
          }
        }
      }
      if (acc.length > 0) return;
    }
  }

  // Path 2: Live full 64-layer + 248,320-vocab lm_head (25.60B weights) GB10 Tensor Core pass
  const res = await fetch('/api/omega/vq05', {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ prompt }),
    signal,
  });
  if (!res.ok) return;
  const st = (await res.json()) as OmegaVq05Status;
  if (!st || !st.ok) return;
  cachedHealth = { ts: Date.now(), data: st };

  const gpuMs = (st.gpu_us / 1000).toFixed(2);
  const lmMs = (st.lm_head_us / 1000).toFixed(2);
  const tflops = (st.eff_tflops_x100 / 100).toFixed(2);
  const toks = (st.agg16_toks_x10 / 10).toFixed(1);
  const gbSlab = (st.slab_bytes / 1e9).toFixed(2);

  const reply = [
    `**Omega Helix · OMZ-VQ05-S64 Live GB10 Tensor Core Dispatch (#${st.dispatches})**`,
    '',
    `Executed all **${st.layers} transformer layers + 248,320-vocab \`lm_head\`** (**${(st.active_params / 1e9).toFixed(2)}B active weights**, **${gbSlab} GB** at **${st.bpw} bpw** / **${st.compression_vs_bf16}** vs BF16) natively on **${st.hardware}** for your prompt:`,
    `> ${prompt.slice(0, 180)}`,
    '',
    `| Metric | Live Silicon Reading |`,
    `| :--- | :--- |`,
    `| Full 64L + 248K GPU Time | **${gpuMs} ms** (\`lm_head\`: ${lmMs} ms) |`,
    `| Throughput (16 elastic rows) | **${toks} tok/s** · **${tflops} TFLOP/s** |`,
    `| Effective Bandwidth | **${st.bf16_eq_gbps} GB/s** BF16-eq |`,
    `| Live Logits (\`c0\` / \`c248319\`) | \`${st.lm_c0}\` / \`${st.lm_c248319}\` |`,
    `| Driver / Fault / XID | \`NVIDIA_MODS=${st.nvidia_mods}\` · \`fault=${st.fault}\` · \`XID_DELTA=${st.xid_delta}\` |`,
    '',
    `_Full autoregressive BPE token decoder is next — once active on \`:18775\`, this chatbox will automatically stream decoded English tokens from the same 2.10 GB 27B engine._`,
  ].join('\n');

  yield {
    text: reply,
    tokenCount: st.elastic_rows,
    tokensPerSecond: st.agg16_toks_x10 / 10,
    status: st,
  };
}
