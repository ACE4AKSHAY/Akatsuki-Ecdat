import { renderToStaticMarkup } from 'react-dom/server';
import { describe, expect, it } from 'vitest';
import { AssetDetailPage } from './AssetDetailPage';
import { mapBackendAssetToFrontend } from '../api';

describe('source misuse detail', () => {
  it('shows certainty and source limits alongside remediation', () => {
    const asset = mapBackendAssetToFrontend({ name: 'Embedded key material', cryptoProperties: { assetType: 'related-crypto-material' },
      ecdatEnrichment: { moscaRiskTier: 'High', evidence: { misuse: {
        ruleId: 'hardcoded-key', certainty: 'observed', cwe: 'CWE-321', title: 'Hardcoded cryptographic key',
        explanation: 'A source constant reaches a recognized key parameter.', sourceLine: 2, sinkLine: 5, traceDepth: 2,
        remediation: 'Rotate the deployed key and store it securely.',
        limitation: 'Static source evidence only; runtime reuse is not established.',
      } } } });
    const html = renderToStaticMarkup(<AssetDetailPage asset={asset} z={50} />);
    expect(html).toContain('Source misuse');
    expect(html).toContain('Observed source pattern');
    expect(html).toContain('CWE-321');
    expect(html).toContain('runtime reuse is not established');
    expect(html).toContain('Rotate the deployed key');
    expect(html).toContain('Secret values are redacted');
    expect(html).not.toContain('within safety threshold');
  });
});
