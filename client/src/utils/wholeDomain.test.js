import { wholeDomainChoice } from './wholeDomain';
import { PRACTICE_TARGETS } from '../data/practiceTargets';

describe('wholeDomainChoice', () => {
  it('names the domain when the address makes it certain', () => {
    expect(wholeDomainChoice('https://app.northwind.example/login')).toEqual({ host: 'app.northwind.example', domain: 'northwind.example' });
    expect(wholeDomainChoice('API.Example.com:8443')).toEqual({ host: 'api.example.com', domain: 'example.com' });
    expect(wholeDomainChoice('https://example.de')).toEqual({ host: 'example.de', domain: 'example.de' });
  });

  it('leaves the name to the server when the ending can have two parts', () => {
    expect(wholeDomainChoice('https://app.example.co.uk')).toEqual({ host: 'app.example.co.uk', domain: '' });
    expect(wholeDomainChoice('https://app.example.de')).toEqual({ host: 'app.example.de', domain: '' });
  });

  it('offers nothing for an address without a domain or for a practice site', () => {
    for (const typed of ['', 'https://', 'http://192.0.2.10:8080', 'http://[2001:db8::1]/', 'http://localhost:3000', 'https://app.', 'https://a b.example', PRACTICE_TARGETS[0].target]) {
      expect([typed, wholeDomainChoice(typed)]).toEqual([typed, null]);
    }
  });
});
