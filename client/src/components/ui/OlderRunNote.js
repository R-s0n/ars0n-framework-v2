import React from 'react';
import Callout from './Callout';
import { newerRunSentence } from '../../scan/resultRun';

/** Says that a results window shows an older run because the newest one has nothing to show yet. */
export default function OlderRunNote({ run }) {
  const text = newerRunSentence(run);
  return text ? <Callout tone="info" compact className="mb-3">{text}</Callout> : null;
}
