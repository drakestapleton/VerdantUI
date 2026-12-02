import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { ObserverStreamBus } from './observerStreamBus';
import { VerdantHoloHost } from '../host/verdantHoloHost';
import { GgmlType } from './gguf';
import {
  GgmlOp,
  VTensorBackendRegistry,
  type VTensorTelemetrySnapshot,
} from './vtensorProvider';
import {
  observeCatalogScaling,
  type ObserverRuntimeInput,
} from './verdantObserver';
import { INTERNAL_BOOTSTRAP_MODEL } from './modelCatalog';
import { DEFAULT_SAMPLING_CONFIG } from './llamaRuntime';

const EXPECTED_CONTRIB_RESPONSE =
  'ok\troute\tcontributor\tContribute to VerdantUI via Space Proposals and Stewards using verdant\\tcontributor\\tstanding|coordinate|approve.';
const EXPECTED_REFUSED = 'refused: unknown verdant command';

function assertHonestTelemetryInvariant(snap: Pick<VTensorTelemetrySnapshot, 'wasmCalls' | 'observedBackend' | 'kernelAcceleration'>): void {
  if (snap.wasmCalls === 0) {
    if (snap.observedBackend === 'wasm-simd128' || snap.observedBackend === 'wasm-relaxed-vnni') {
      throw new Error(`refused: claimed active ${snap.observedBackend} with wasmCalls === 0`);
    }
    if (/^WASM /i.test(snap.kernelAcceleration)) {
      throw new Error(`refused: claimed active "${snap.kernelAcceleration}" with wasmCalls === 0`);
    }
  }
}

test('Root guest LanguageRoute dispatches contributor guidance and refuses unknown inputs via single LexLean source', async () => {
  const bus = new ObserverStreamBus();
  const holoHost = new VerdantHoloHost(bus);
  const holoBytes = new Uint8Array(
    readFileSync(join(process.cwd(), 'app/.prism/build/verdant-ui.holo')),
  );
  const snap = await holoHost.loadFromBytes(holoBytes);
  assert.equal(snap.verified, true);
  assert.equal(snap.vectorsPassed, snap.vectorCount);

  const direct = await holoHost.dispatchRaw('Understand how to contribute to VerdantUI');
  assert.equal(direct.refused, false);
  assert.equal(direct.raw, EXPECTED_CONTRIB_RESPONSE);

  const folded = await holoHost.dispatchRaw('  understand how to contribute to verdantui? ');
  assert.equal(folded.refused, false);
  assert.equal(folded.raw, EXPECTED_CONTRIB_RESPONSE);

  const observerRoute = await holoHost.dispatchRaw(
    'verdant\tobserver\troute\tUnderstand how to contribute to VerdantUI',
  );
  assert.equal(observerRoute.refused, false);
  assert.equal(observerRoute.raw, EXPECTED_CONTRIB_RESPONSE);

  const invalidRoot = await holoHost.dispatchRaw('invalid-route');
  assert.equal(invalidRoot.refused, true);
  assert.equal(invalidRoot.raw, EXPECTED_REFUSED);

  const unknownDomain = await holoHost.dispatchRaw('verdant\tunknown-domain');
  assert.equal(unknownDomain.refused, true);
  assert.equal(unknownDomain.raw, EXPECTED_REFUSED);

  const invalidObserverRoute = await holoHost.dispatchRaw(
    'verdant\tobserver\troute\tinvalid-route',
  );
  assert.equal(invalidObserverRoute.refused, true);
  assert.equal(invalidObserverRoute.raw, EXPECTED_REFUSED);

  const nestedCommandInRoute = await holoHost.dispatchRaw(
    'verdant\tobserver\troute\tverdant\tcontributor\tstanding',
  );
  assert.equal(nestedCommandInRoute.refused, true);
  assert.equal(nestedCommandInRoute.raw, EXPECTED_REFUSED);
});

test('VTensorBackendRegistry gates active WASM backend labels on actual kernel execution', () => {
  const registry = new VTensorBackendRegistry({ enableWasmSimd: true });

  // 1. Before any op runs: wasmCalls === 0 must never claim active WASM SIMD128
  const before = registry.getTelemetry();
  assert.equal(before.wasmCalls, 0);
  assert.equal(before.jsFallbackCalls, 0);
  assert.equal(before.observedBackend, 'unexecuted');
  assert.equal(before.kernelAcceleration, 'Scalar JS');
  assertHonestTelemetryInvariant(before);

  // 2. Scalar JS fallback op (GgmlOp.MUL) must report scalar-js, never WASM SIMD128
  const buf = registry.allocBuffer('test-compute', 'compute', 4096);
  const a = buf.allocTensor('a', GgmlType.F32, [4]);
  const b = buf.allocTensor('b', GgmlType.F32, [4]);
  const outMul = buf.allocTensor('outMul', GgmlType.F32, [4]);
  buf.f32View(a).set([1, 2, 3, 4]);
  buf.f32View(b).set([2, 3, 4, 5]);

  registry.graphCompute({
    nodes: [registry.nodeMul('mul-scalar-test', a, b, outMul)],
  });

  const afterMul = registry.getTelemetry();
  assert.equal(afterMul.wasmCalls, 0);
  assert.equal(afterMul.jsFallbackCalls, 1);
  assert.equal(afterMul.observedBackend, 'scalar-js');
  assert.equal(afterMul.kernelAcceleration, 'Scalar JS');
  assertHonestTelemetryInvariant(afterMul);

  const mulMetric = afterMul.opMetrics.find((m) => m.op === GgmlOp.MUL);
  assert.ok(mulMetric, 'Expected GgmlOp.MUL metric row');
  assert.equal(mulMetric.wasmCalls, 0);
  assert.equal(mulMetric.jsFallbackCalls, 1);
  assert.equal(mulMetric.observedBackend, 'scalar-js');
  assert.equal(mulMetric.substrate, 'Verdant Tensor');

  // 3. After a real WASM SIMD kernel executes (GgmlOp.ADD), global & ADD report WASM while MUL stays scalar-js
  if (before.wasmCapable) {
    const outAdd = buf.allocTensor('outAdd', GgmlType.F32, [4]);
    registry.graphCompute({
      nodes: [registry.nodeAdd('add-wasm-test', a, b, outAdd)],
    });

    const afterAdd = registry.getTelemetry();
    assert.equal(afterAdd.wasmCalls, 1);
    assert.equal(afterAdd.jsFallbackCalls, 1);
    assert.ok(
      afterAdd.observedBackend === 'wasm-simd128' ||
        afterAdd.observedBackend === 'wasm-relaxed-vnni',
    );
    assert.match(afterAdd.kernelAcceleration, /^WASM (Relaxed SIMD \(VNNI\)|SIMD128 \(Int8\))$/);

    const addMetric = afterAdd.opMetrics.find((m) => m.op === GgmlOp.ADD);
    const mulMetricAfter = afterAdd.opMetrics.find((m) => m.op === GgmlOp.MUL);
    assert.ok(addMetric && mulMetricAfter);
    assert.equal(addMetric.wasmCalls, 1);
    assert.equal(mulMetricAfter.observedBackend, 'scalar-js');
    assert.equal(mulMetricAfter.substrate, 'Verdant Tensor');
  }

  // 4. Planted negative control: capability-only labeling with wasmCalls === 0 must be rejected
  assert.throws(
    () =>
      assertHonestTelemetryInvariant({
        wasmCalls: 0,
        observedBackend: 'wasm-simd128',
        kernelAcceleration: 'WASM SIMD128 (Int8)',
      }),
    /refused: claimed active wasm-simd128 with wasmCalls === 0/,
  );
  assert.throws(
    () =>
      assertHonestTelemetryInvariant({
        wasmCalls: 0,
        observedBackend: 'unexecuted',
        kernelAcceleration: 'WASM SIMD128 (Int8)',
      }),
    /refused: claimed active "WASM SIMD128 \(Int8\)" with wasmCalls === 0/,
  );

  registry.freeAllBuffers();
});

test('ObserverHostEnvelope separates simdCapabilityLabel from observedBackend when observedWasmCalls === 0', () => {
  const GIB = 1024 * 1024 * 1024;
  const baseInput: ObserverRuntimeInput = {
    activeModelId: INTERNAL_BOOTSTRAP_MODEL.id,
    activeModelName: INTERNAL_BOOTSTRAP_MODEL.name,
    env: {
      simdTier: 'simd128-int8',
      relaxedSimdSupported: false,
      hardwareConcurrency: 4,
      sharedMemorySupported: true,
      effectiveWorkers: 4,
      memoryBandwidthGBs: 28,
      computeGops: 240,
      ridgeIntensityOpsPerByte: 240 / 28,
      workerSyncLatencyUs: 20,
      memoryBudgetBytes: Math.floor(3.25 * GIB),
      calibrationMs: 8,
    },
    sampling: DEFAULT_SAMPLING_CONFIG,
    precisionMode: 'q8-vnni',
    weightResidencyPolicy: 'auto',
    opfsStorage: {
      supported: true,
      usageBytes: 0,
      quotaBytes: 64 * GIB,
      storedModels: [],
      partialModels: [],
    },
    backingBandwidthMBs: 3200,
  };

  // Default Observer Q10 makes 0 Wasm calls -> must report scalar-js observedBackend
  const zeroWasmReport = observeCatalogScaling(baseInput, 'all');
  assert.equal(zeroWasmReport.envelope.simdCapabilityLabel, 'WASM SIMD128 Int8');
  assert.equal(zeroWasmReport.envelope.observedWasmCalls, 0);
  assert.equal(zeroWasmReport.envelope.observedBackend, 'scalar-js');
  assert.equal(zeroWasmReport.envelope.simdTierLabel, 'Scalar JS');

  // Once real Wasm calls are observed (> 0), observedBackend promotes to wasm-simd128
  const activeWasmReport = observeCatalogScaling(
    { ...baseInput, observedWasmCalls: 17 },
    'all',
  );
  assert.equal(activeWasmReport.envelope.simdCapabilityLabel, 'WASM SIMD128 Int8');
  assert.equal(activeWasmReport.envelope.observedWasmCalls, 17);
  assert.equal(activeWasmReport.envelope.observedBackend, 'wasm-simd128');
  assert.equal(activeWasmReport.envelope.simdTierLabel, 'WASM SIMD128 Int8');
});
