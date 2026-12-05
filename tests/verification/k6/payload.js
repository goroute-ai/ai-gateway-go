import { check, sleep } from 'k6';
import http from 'k6/http';
import { BASE, MODEL, headers } from './common.js';

export const options = {
  vus: 1,
  iterations: 3,
  thresholds: {
    checks: ['rate>0.99'],
  },
};

function bodyOfSize(bytes) {
  const filler = 'x'.repeat(bytes);
  return JSON.stringify({
    model: MODEL,
    max_tokens: 8,
    messages: [{ role: 'user', content: filler }],
  });
}

export default function () {
  for (const bytes of [1024, 4 * 1024 * 1024, 12 * 1024 * 1024]) {
    const res = http.post(`${BASE}/v1/chat/completions`, bodyOfSize(bytes), {
      headers: headers(),
      tags: { endpoint: '/v1/chat/completions', size: String(bytes) },
    });
    check(res, {
      [`payload ${bytes}: no 5xx`]: (r) => r.status < 500,
      [`payload ${bytes}: accepted or bounded`]: (r) => r.status === 200 || r.status === 400 || r.status === 413,
    });
  }
  sleep(0.2);
}
