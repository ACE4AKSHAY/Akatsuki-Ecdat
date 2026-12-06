import { renderToStaticMarkup } from 'react-dom/server';
import { describe, expect, it } from 'vitest';
import { NetworkEvidence } from './NetworkEvidence';

describe('network evidence', () => {
  it('shows completed support and explicit drift without calling an untested protocol rejected', () => {
    const html = renderToStaticMarkup(<NetworkEvidence facts={{ sensor: 'testssl.sh', endpoint: 'edge.example:443',
      resolvedAddress: '192.0.2.10', sni: 'edge-sni.example',
      report: 'report.json', observationKind: 'supported', testedProtocols: { TLSv1: true, 'TLSv1.2': false },
      configuration: { source: 'nginx.conf', status: 'drift', unexpectedProtocols: ['TLSv1'],
        configuredButRejectedProtocols: ['TLSv1.2'], untestedProtocols: ['TLSv1.3'] },
    }} />);
    expect(html).toContain('edge.example:443');
    expect(html).toContain('192.0.2.10');
    expect(html).toContain('edge-sni.example');
    expect(html).toContain('testssl.sh');
    expect(html).toContain('Supported but not configured');
    expect(html).toContain('Configured but explicitly rejected');
    expect(html).toContain('Configured but untested');
    expect(html).toContain('Observation time unavailable');
  });
  it('keeps a normal source asset free of network labels', () => {
    expect(renderToStaticMarkup(<NetworkEvidence />)).toBe('');
  });
});
