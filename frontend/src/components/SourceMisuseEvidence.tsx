import { MisuseFacts } from '../types';

export function SourceMisuseEvidence({ facts }: { facts?: MisuseFacts }) {
  if (!facts) return null;
  const cweNumber = /^CWE-(\d+)$/.exec(facts.cwe)?.[1];
  return <section className="border border-border rounded-md p-5 bg-surface my-5">
    <h3 className="text-sm font-semibold">Source misuse: {facts.title}</h3>
    <p className="text-sm mt-2">{facts.certainty === 'observed' ? 'Observed source pattern' : 'Potential secret — review required'}
      {cweNumber ? <> · <a className="text-qubit underline" href={`https://cwe.mitre.org/data/definitions/${cweNumber}.html`} target="_blank" rel="noreferrer">{facts.cwe}</a></> : null}</p>
    <p className="text-sm mt-3">{facts.explanation}</p>
    <p className="text-xs text-ink-soft mt-2">Definition line {facts.sourceLine}{facts.sinkLine ? ` · Use line ${facts.sinkLine}` : ''} · {facts.traceDepth} local alias steps</p>
    <p className="text-sm mt-3">{facts.remediation}</p>
    <p className="text-xs text-ink-soft mt-3">{facts.limitation}</p>
    <p className="text-xs text-ink-soft mt-2">Secret values are redacted. This source finding is assessed separately from algorithm strength and quantum migration dates. Confirm fixes with a rescan.</p>
  </section>;
}
