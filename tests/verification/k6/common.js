import http from 'k6/http';
import { check } from 'k6';

export const BASE = __ENV.K6_BASE_URL || 'https://gateway.prod.test:18443';
export const API_KEY = __ENV.K6_API_KEY || '';
export const MODEL = __ENV.K6_MODEL || 'verify-load';

export function headers() {
  return {
    Authorization: `Bearer ${API_KEY}`,
    'Content-Type': 'application/json',
    'X-Gateway-Cache-Control': 'bypass',
  };
}

export function chatBody(prompt) {
  return JSON.stringify({
    model: MODEL,
    max_tokens: 32,
    messages: [{ role: 'user', content: prompt }],
  });
}

export function streamBody(prompt) {
  return JSON.stringify({
    model: MODEL,
    max_tokens: 32,
    stream: true,
    messages: [{ role: 'user', content: prompt }],
  });
}

export function checkChat(res, label) {
  const ok = check(res, {
    [`${label}: status is 200`]: (r) => r.status === 200,
    [`${label}: has choices`]: (r) => typeof r.body === 'string' && r.body.includes('"choices"'),
    [`${label}: has request id`]: (r) => !!r.headers['X-Gateway-Request-Id'],
  });
  return ok;
}

export function post(body) {
  return http.post(`${BASE}/v1/chat/completions`, body, {
    headers: headers(),
    tags: { endpoint: '/v1/chat/completions' },
  });
}
