import { check, sleep } from 'k6';
import { headers, streamBody, BASE } from './common.js';
import http from 'k6/http';

export const options = {
  scenarios: {
    streaming: {
      executor: 'constant-vus',
      vus: Number(__ENV.K6_STREAM_VUS || 25),
      duration: __ENV.K6_STREAM_DURATION || '1m',
    },
  },
  thresholds: {
    checks: ['rate>0.995'],
    http_req_failed: ['rate<0.005'],
    http_req_duration: ['p(95)<5000'],
  },
};

export default function () {
  const res = http.post(`${BASE}/v1/chat/completions`, streamBody(`verification stream ${__VU}-${__ITER}`), {
    headers: headers(),
    tags: { endpoint: '/v1/chat/completions', mode: 'stream' },
  });
  check(res, {
    'stream: status is 200': (r) => r.status === 200,
    'stream: has [DONE]': (r) => typeof r.body === 'string' && r.body.includes('data: [DONE]'),
    'stream: has delta frame': (r) => typeof r.body === 'string' && r.body.includes('"delta"'),
  });
  sleep(0.1);
}
