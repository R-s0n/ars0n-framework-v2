const PROVIDERS = [['aws_domains', 'AWS'], ['azure_domains', 'Azure'], ['gcp_domains', 'GCP']];

// The api groups the cloud domains of an Amass run by provider; the card and the results window want one list.
export const cloudDomainList = (byProvider) =>
  PROVIDERS.flatMap(([key, type]) => (byProvider?.[key] || []).map((name) => ({ type, name })));

export default cloudDomainList;
