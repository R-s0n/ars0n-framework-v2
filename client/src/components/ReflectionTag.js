import { reflectionBadge } from '../data/reflectionGrades';

// What the reflection probe found for one input, as the quiet tag of the tables.
const ReflectionTag = ({ vector }) => {
  const badge = reflectionBadge(vector);
  return (
    <span className={`af-tag is-${badge.tone}`} title={badge.why} data-reflection-badge="true">{badge.label}</span>
  );
};

export default ReflectionTag;
