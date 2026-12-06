import React from 'react';
import { TransitionPosture } from '../types';
import { Badge } from './AssessmentBadges';

const LABELS: Record<string, string> = {
  scheduled: 'Scheduled reference', 'deprecation-window': 'NIST deprecation window',
  'past-disallowance': 'Past NIST disallowance', 'needs-context': 'Needs context',
  'not-covered': 'No mapped horizon', 'profile-not-covered': 'Profile not covered',
  'draft-reference': 'Draft reference', 'source-not-current': 'Source not current',
};

export const TransitionReference: React.FC<{ posture?: TransitionPosture | null; compact?: boolean }> = ({ posture, compact }) => {
  if (!posture) return <p className="text-xs text-ink-soft">Not assessed for this scan. Rescan or confirm asset context to create a dated reference.</p>;
  const tone = posture.status === 'past-disallowance' ? 'bad' : posture.status === 'deprecation-window' ? 'warn' : 'neutral';
  return <div className={compact ? 'text-xs space-y-1 min-w-[235px]' : 'border border-border rounded-md p-5 bg-surface my-5 text-sm space-y-2'}>
    <p className="font-medium">NIST transition reference</p>
    <Badge label={LABELS[posture.status] || 'Unknown reference status'} tone={tone} />
    {posture.deprecationOn && <p>Deprecation starts: <strong>{posture.deprecationOn}</strong></p>}
    {posture.disallowedOn && <p>Disallowance starts: <strong>{posture.disallowedOn}</strong></p>}
    <p className="text-ink-soft">Assessed {posture.assessedOn} · Policy {posture.registryVersion}</p>
    {posture.sourceUrl && <p><a className="underline" href={posture.sourceUrl} target="_blank" rel="noopener noreferrer" onClick={e => e.stopPropagation()}>{posture.sourceTitle || 'Policy source'}</a> ({posture.sourceStatus}) {posture.sourceSection}</p>}
    <p className="text-ink-soft">{posture.scope}</p>
    <p className="text-ink-soft">{posture.note}</p>
  </div>;
};
