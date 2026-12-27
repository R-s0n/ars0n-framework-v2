import { threatControls, threatSteps } from './threatLists';

test('JSON lists are read as they were saved', () => {
  expect(threatSteps('["one","two"]')).toEqual(['one', 'two']);
  expect(threatControls('[{"control":"CSP","explanation":"blocks inline scripts"}]'))
    .toEqual([{ control: 'CSP', explanation: 'blocks inline scripts' }]);
});

test('text that is not a JSON list is shown and not lost', () => {
  expect(threatSteps('Log in\r\n\n  Change the id')).toEqual(['Log in', 'Change the id']);
  expect(threatControls('none')).toEqual([{ control: 'none', explanation: '' }]);
  expect(threatSteps('42')).toEqual(['42']);
});

test('nothing saved is an empty list', () => {
  expect([threatSteps(null), threatSteps(''), threatSteps('null'), threatControls(undefined)]).toEqual([[], [], [], []]);
});
