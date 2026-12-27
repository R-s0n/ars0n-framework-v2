/**
 * Reads one path of the HackerOne API through the server. Throws the server's reason when there is no
 * answer: `status` is HackerOne's own status and `waitMs` how long it asked to wait.
 */
export async function askHackerOne(path, apiKey) {
  const response = await fetch(`/api/api/hackerone/${path}`, { headers: { 'X-HackerOne-API-Key': apiKey } });
  const answer = await response.json().catch(() => null);
  if (response.ok && answer) return answer;
  const error = new Error(answer?.message || `The server answered with HTTP ${response.status}. Try again.`);
  error.status = answer?.hackerone_status || response.status;
  error.waitMs = (Number(response.headers?.get?.('Retry-After')) || 0) * 1000;
  throw error;
}

/** Tests a key. Answers { success, message }. */
export async function testHackerOneKey(apiKey) {
  try {
    const response = await fetch('/api/api/hackerone/test-key', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ api_key: apiKey }),
    });
    const answer = await response.json().catch(() => null);
    return {
      success: response.ok && answer?.success === true,
      message: answer?.message || `The server answered with HTTP ${response.status}. Try again.`,
    };
  } catch (error) {
    return { success: false, message: `Could not reach the server: ${error.message}` };
  }
}

const PAGE_SIZE = 100;

export function hackerOnePage(apiKey, page) {
  return askHackerOne(`programs?page[size]=${PAGE_SIZE}&page[number]=${page}`, apiKey);
}

export const isLastPage = (programs) => programs.length < PAGE_SIZE;

export const readProgram = (handle, apiKey) => askHackerOne(`program?handle=${encodeURIComponent(handle)}`, apiKey);

/** Finds a program by its handle, or else by its name in the whole program list. Null when there is none. */
export async function findProgram(name, apiKey) {
  try {
    return await readProgram(name, apiKey);
  } catch (error) {
    if (error.status !== 404 && error.status !== 400) throw error;
  }
  const wanted = name.toLowerCase();
  for (let page = 1; ; page += 1) {
    // eslint-disable-next-line no-await-in-loop
    const programs = (await hackerOnePage(apiKey, page)).data;
    const found = programs.find(({ attributes = {} }) => (
      attributes.handle?.toLowerCase() === wanted || attributes.name?.toLowerCase() === wanted));
    if (found) return readProgram(found.attributes.handle, apiKey);
    if (isLastPage(programs)) return null;
  }
}
