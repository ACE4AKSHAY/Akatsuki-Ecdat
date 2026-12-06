import React from 'react';
import { NetworkFacts } from '../types';

export const NetworkEvidence: React.FC<{ facts?: NetworkFacts }> = ({ facts }) => {
  if (!facts) return null;
  const configuration = facts.configuration;
  return <section className="border border-border rounded-md p-5 bg-surface my-5">
    <h3 className="text-sm font-semibold">Network observation</h3>
    <dl className="grid grid-cols-1 md:grid-cols-2 gap-3 text-sm mt-3">
      <div><dt className="text-ink-faint">Endpoint</dt><dd className="font-mono break-all">{facts.endpoint}</dd></div>
      {facts.resolvedAddress ? <div><dt className="text-ink-faint">Resolved address</dt><dd className="font-mono break-all">{facts.resolvedAddress}</dd></div> : null}
      {facts.sni ? <div><dt className="text-ink-faint">TLS server name (SNI)</dt><dd className="font-mono break-all">{facts.sni}</dd></div> : null}
      <div><dt className="text-ink-faint">Sensor</dt><dd>{facts.sensor}{facts.sensorVersion ? ` ${facts.sensorVersion}` : ''}</dd></div>
      <div><dt className="text-ink-faint">Observation</dt><dd>{facts.observationKind || 'Imported evidence'}</dd></div>
      <div><dt className="text-ink-faint">Source report</dt><dd className="break-all">{facts.report || 'Unavailable'}</dd></div>
      <div><dt className="text-ink-faint">Sensor observation time</dt><dd>{facts.observedAt || 'Observation time unavailable'}</dd></div>
      {facts.cipherSuite ? <div><dt className="text-ink-faint">Advertised or supported suite</dt><dd className="font-mono break-all">{facts.cipherSuite}</dd></div> : null}
    </dl>
    <p className="text-xs text-ink-soft mt-3">Imported sensor evidence describes capabilities at the reported time. It does not establish current reachability, client compatibility, business lifetime, or a chosen session key exchange.</p>
    {Object.keys(facts.testedProtocols || {}).length > 0 ? <div className="mt-4">
      <h4 className="text-sm font-medium">Completed protocol tests</h4>
      <ul className="text-sm mt-2 space-y-1">{Object.entries(facts.testedProtocols || {}).map(([protocol, supported]) =>
        <li key={protocol}>{protocol}: {supported ? 'supported' : 'explicitly rejected'}</li>)}</ul>
    </div> : null}
    {configuration ? <div className="mt-4 border-t border-border pt-4">
      <h4 className="text-sm font-medium">Configuration comparison: {configuration.status === 'drift' ? 'drift detected' : 'consistent for tested protocols'}</h4>
      <p className="text-xs text-ink-soft mt-1 break-all">Explicit binding: {configuration.source}</p>
      {configuration.unexpectedProtocols?.length ? <p className="text-sm mt-2">Supported but not configured: {configuration.unexpectedProtocols.join(', ')}</p> : null}
      {configuration.configuredButRejectedProtocols?.length ? <p className="text-sm mt-2">Configured but explicitly rejected: {configuration.configuredButRejectedProtocols.join(', ')}</p> : null}
      {configuration.untestedProtocols?.length ? <p className="text-sm mt-2">Configured but untested: {configuration.untestedProtocols.join(', ')}</p> : null}
    </div> : null}
  </section>;
};
