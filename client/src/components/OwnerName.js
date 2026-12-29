const words = (text) => (text || '').toLowerCase().split(/[^\p{L}\p{N}]+/u).filter(Boolean);
const LEGAL_FORMS = new Set(['inc', 'llc', 'ltd', 'limited', 'corp', 'corporation', 'co', 'company', 'plc', 'gmbh']);

// Tools that search by name find it anywhere, so "Acme" also finds "Bigacme". Such an owner can be a part of
// the company or somebody else. "ACMESHOP-AS" and "Acme Shop, Inc." are the same name.
export const isDoubtfulOwner = (owner, company) => {
  const name = words(company);
  while (name.length > 1 && LEGAL_FORMS.has(name[name.length - 1])) name.pop();
  const ownerWords = words(owner);
  if (!name.length || !ownerWords.length) return false;
  return !ownerWords.some((_, i) => ownerWords.slice(i).join('').startsWith(name.join('')));
};

export default function OwnerName({ owner, company }) {
  if (!isDoubtfulOwner(owner, company)) return owner || '';
  return (
    <>
      {owner}{' '}
      <span className="af-a2-badge is-warning" title={`No word in this name starts with "${company}"`}>
        Check the owner
      </span>
    </>
  );
}
