import { renderToStaticMarkup } from 'react-dom/server';
import { describe, expect, it } from 'vitest';
import { TransitionReference } from './TransitionReference';

const posture = { status: 'scheduled', referenceOnly: true, profile: 'NIST-general',
  assessedOn: '2026-12-06', registryVersion: '2026.12.1', scope: 'NIST standards; applicability requires review.',
  note: 'Earlier organization-specific requirements may apply.', deprecationOn: '2031-01-01',
  disallowedOn: '2036-01-01', sourceTitle: 'NIST IR 8547', sourceStatus: 'final',
  sourceUrl: 'https://csrc.nist.gov/pubs/ir/8547/final',
};

describe('transition references', () => {
  it('shows exact dates, source status, assessment date and reference scope', () => {
    const html = renderToStaticMarkup(<TransitionReference posture={posture} />);
    for (const text of ['2031-01-01', '2036-01-01', '2026-12-06', 'final', 'applicability requires review', posture.sourceUrl]) {
      expect(html).toContain(text);
    }
    expect(html).not.toContain('Compliant');
  });
  it('keeps legacy scans explicitly unassessed', () => {
    const html = renderToStaticMarkup(<TransitionReference />);
    expect(html).toContain('Not assessed for this scan');
    expect(html).not.toContain('2036');
  });
  it('does not invent dates for a scope that needs review', () => {
    const html = renderToStaticMarkup(<TransitionReference posture={{ ...posture, status: 'needs-context',
      deprecationOn: null, disallowedOn: null, note: 'Confirm key purpose.' }} />);
    expect(html).toContain('Needs context');
    expect(html).toContain('Confirm key purpose.');
    expect(html).not.toContain('2036');
  });
  it('labels draft references independently of passed calendar dates', () => {
    const html = renderToStaticMarkup(<TransitionReference posture={{ ...posture, status: 'draft-reference',
      sourceStatus: 'draft', deprecationOn: null, disallowedOn: null }} />);
    expect(html).toContain('Draft reference');
    expect(html).not.toContain('Past NIST disallowance');
  });
});
