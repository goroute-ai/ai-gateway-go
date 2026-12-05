import { sleep } from 'k6';
import { checkChat, chatBody, post } from './common.js';

export const options = {
  scenarios: {
    soak: {
      executor: 'constant-vus',
      vus: Number(__ENV.K6_SOAK_VUS || 50),
      duration: __ENV.K6_SOAK_DURATION || '10m',
    },
  },
  thresholds: {
    checks: ['rate>0.995'],
    http_req_failed: ['rate<0.005'],
    http_req_duration: ['p(95)<2000', 'p(99)<4000'],
  },
};

export default function () {
  checkChat(post(chatBody(`verification soak ${__VU}-${__ITER}`)), 'soak');
  sleep(0.1);
}
